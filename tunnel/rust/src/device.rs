//! Port of `device/device.go` (with the queue plumbing from `channels.go` and
//! `pools.go`). Every field of the Go `Device` struct has a counterpart here,
//! and the routines are spawned in `Device::new` exactly like `NewDevice`.
//!
//! The one structural difference is dictated by Rust: `Peer` holds a `Weak`
//! reference back to the device instead of a raw pointer, and the queues hold
//! `Arc`s so the worker threads can be `'static`.

use crate::allowedips::AllowedIps;
use crate::bind::{Bind, UdpSock};
use crate::constants::*;
use crate::cookie::CookieChecker;
use crate::index_table::IndexTable;
use crate::keypair::Keypair;
use crate::noise_proto::{
    HeaderKind, HandshakeDevice, MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_TYPE,
    MESSAGE_TRANSPORT_TYPE,
};
use crate::types::NoisePublicKey as Npk;
use crate::obf::ObfChain;
use crate::peer::Peer;
use crate::queue::{
    Channel, MessageBuffer, WaitPool, PREALLOCATED_BUFFERS_PER_POOL, QUEUE_HANDSHAKE_SIZE, QUEUE_INBOUND_SIZE,
    QUEUE_OUTBOUND_SIZE,
};
use crate::timers::Timings;
use crate::tun::TunDevice;
use crate::types::*;
use crate::uapi;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

pub const VERSION: &str = "3.1.4-rust";

// ---------------------------------------------------------------------------
// Queues of elements (types from send.go / receive.go)
// ---------------------------------------------------------------------------

/// `sync.Mutex` semantics of `QueueOutboundElementsContainer` / `QueueInbound-
/// ElementsContainer`.
///
/// Go pushes the container into the worker queue *locked* and the worker
/// `Unlock()`s it, which is how the encrypted batch is handed to
/// `RoutineSequentialSender`. `std::sync::MutexGuard` cannot travel between
/// threads, so the "locked until the worker releases it" contract is modelled by
/// this gate; the elements themselves live behind a separate mutex.
pub struct ReadyGate {
    ready: Mutex<bool>,
    cv: std::sync::Condvar,
}

impl Default for ReadyGate {
    fn default() -> Self {
        ReadyGate { ready: Mutex::new(true), cv: std::sync::Condvar::new() }
    }
}

impl ReadyGate {
    /// `elemsContainer.Lock()` — block until the worker releases the batch.
    pub fn wait(&self) {
        let mut ready = self.ready.lock().unwrap();
        while !*ready {
            ready = self.cv.wait(ready).unwrap();
        }
    }

    /// `elemsContainer.Unlock()`
    pub fn mark(&self) {
        *self.ready.lock().unwrap() = true;
        self.cv.notify_all();
    }

    /// `Container` enters the queue locked.
    pub fn reset(&self) {
        *self.ready.lock().unwrap() = false;
    }
}

#[derive(Default)]
pub struct OutboundContainer {
    /// `elems []*QueueOutboundElement`
    pub elems: Vec<Arc<Mutex<QueueOutboundElement>>>,
    pub gate: Arc<ReadyGate>,
}

#[derive(Default)]
pub struct InboundContainer {
    pub elems: Vec<Arc<Mutex<InboundElement>>>,
    /// `elems []*QueueInboundElement`
    pub gate: Arc<ReadyGate>,
}

impl OutboundContainer {
    pub fn wait_ready(&self) {
        self.gate.wait();
    }
    pub fn mark_ready(&self) {
        self.gate.mark();
    }
    pub fn reset_ready(&self) {
        self.gate.reset();
    }
}

impl InboundContainer {
    pub fn wait_ready(&self) {
        self.gate.wait();
    }
    pub fn mark_ready(&self) {
        self.gate.mark();
    }
    pub fn reset_ready(&self) {
        self.gate.reset();
    }
}

/// Element type of `QueueOutboundElementsContainer.elems`
/// (`type QueueOutboundElement struct { buffer; packet; nonce; keypair; peer;
/// padding; isKeepalive }`).
#[derive(Default)]
pub struct QueueOutboundElement {
    pub buffer: Option<MessageBuffer>,
    pub packet: Option<Vec<u8>>,
    pub nonce: u64,
    pub keypair: Option<Arc<Keypair>>,
    pub peer: Option<Arc<Peer>>,
    pub padding: u32,
    pub is_keepalive: bool,
}

/// `type QueueOutboundElementsContainer struct { sync.Mutex; elems []*QueueOutboundElement }`
pub type QueueOutboundElementsContainer = Arc<Mutex<OutboundContainer>>;

/// `type QueueInboundElementsContainer struct { sync.Mutex; elems []*QueueInboundElement }`
pub type QueueInboundElementsContainer = Arc<Mutex<InboundContainer>>;

/// Element type of `QueueInboundElementsContainer.elems`
/// (`type QueueInboundElement struct { buffer; packet; counter; keypair; endpoint; padding }`).
pub type QueueInboundElement = Arc<Mutex<InboundElement>>;

#[derive(Default)]
pub struct InboundElement {
    pub buffer: Option<MessageBuffer>,
    pub packet: Option<Vec<u8>>,
    pub counter: u64,
    pub keypair: Option<Arc<Keypair>>,
    pub endpoint: Option<SocketAddr>,
    pub padding: u32,
}

/// `type QueueHandshakeElement struct { msgType; packet; endpoint; buffer }`
#[derive(Clone)]
pub struct QueueHandshakeElement {
    pub msg_type: u32,
    pub packet: Vec<u8>,
    pub endpoint: SocketAddr,
    pub buffer: Option<MessageBuffer>,
}

/// `type outboundQueue struct { c; wg }`
pub struct OutboundQueue {
    pub c: Channel<Option<QueueOutboundElementsContainer>>,
    pub wg: crate::queue::WaitGroup,
}

/// `type inboundQueue struct { c; wg }`
pub struct InboundQueue {
    pub c: Channel<Option<QueueInboundElementsContainer>>,
    pub wg: crate::queue::WaitGroup,
}

/// `type handshakeQueue struct { c; wg }`
pub struct HandshakeQueue {
    pub c: Channel<QueueHandshakeElement>,
    pub wg: crate::queue::WaitGroup,
}

impl OutboundQueue {
    /// `device.queue.encryption.c <- v`
    pub fn send(&self, v: Option<QueueOutboundElementsContainer>) {
        self.c.send(v);
    }
    /// `<-device.queue.encryption.c`
    pub fn recv(&self) -> Option<Option<QueueOutboundElementsContainer>> {
        self.c.recv()
    }
}

impl InboundQueue {
    /// `device.queue.decryption.c <- v`
    pub fn send(&self, v: Option<QueueInboundElementsContainer>) {
        self.c.send(v);
    }
    /// `<-device.queue.decryption.c`
    pub fn recv(&self) -> Option<Option<QueueInboundElementsContainer>> {
        self.c.recv()
    }
}

impl HandshakeQueue {
    /// `device.queue.handshake.c <- v`
    pub fn send(&self, v: QueueHandshakeElement) {
        self.c.send(v);
    }
    /// `select { case device.queue.handshake.c <- v: default: }`
    pub fn try_send(&self, v: QueueHandshakeElement) -> bool {
        self.c.try_send(v).is_ok()
    }
    /// `<-device.queue.handshake.c`
    pub fn recv(&self) -> Option<QueueHandshakeElement> {
        self.c.recv()
    }
}

/// Pools from `pools.go`.
pub struct Pools {
    pub inbound_elements_container: WaitPool<InboundContainer>,
    pub outbound_elements_container: WaitPool<OutboundContainer>,
    pub message_buffers: WaitPool<MessageBuffer>,
    pub inbound_elements: WaitPool<InboundElement>,
    pub outbound_elements: WaitPool<QueueOutboundElement>,
}

/// `type deviceState uint32` — down, up, closed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeviceState {
    Down,
    Up,
    Closed,
}

pub struct Device {
    // state
    pub state: AtomicU32,
    pub state_mutex: Mutex<()>,

    // net
    pub net: Net,

    // staticIdentity
    pub static_identity: RwLock<StaticIdentity>,

    // peers
    pub peers: RwLock<HashMap<Npk, Arc<Peer>>>,
    pub peer_ids: RwLock<HashMap<u64, Arc<Peer>>>,

    // rate
    pub under_load_until: AtomicI64,
    pub rate: Mutex<HashMap<IpAddr, (Instant, i64)>>,

    pub allowedips: RwLock<AllowedIps>,
    pub index_table: IndexTable,
    pub cookie_checker: CookieChecker,

    pub pool: Pools,

    /// Tracks the encryption/decryption/handshake workers so `Close` can wait
    /// for them to drain their queues (`device.queue.*.wg` in device.go).
    pub workers: crate::queue::WaitGroup,

    pub queue: Queues,

    pub tun: Arc<TunDevice>,
    pub mtu_cell: AtomicI32,
    pub ifname: String,

    pub ipc_mutex: Mutex<()>,
    pub closed: AtomicBool,

    pub junk: Junk,
    pub headers_init: AtomicUintRange,
    pub headers_cookie: AtomicUintRange,
    pub headers_response: AtomicUintRange,
    pub headers_transport: AtomicUintRange,
    pub paddings_init: AtomicU32,
    pub paddings_response: AtomicU32,
    pub paddings_cookie: AtomicU32,
    pub paddings_transport: AtomicU32,
    pub ipackets: Mutex<[Option<ObfChain>; 5]>,
    pub header_protection: RwLock<Option<[u8; HEADER_CIPHER_KEY_SIZE]>>,
    pub content_padding_addition: AtomicUintRange,
    pub timings: Timings,
    pub random_trailers: AtomicBool,
    pub disable_cookies: AtomicBool,

    // fwmark (device.net.fwmark)
    pub fwmark: AtomicU32,

    // runtime bits that have no Go counterpart but are needed on Android
    pub listen_port: AtomicU32,
    /// `TransportMode` / "TCP-over-UDP" / "UDP-over-TCP" switches.
    pub transport: Mutex<crate::transport::TransportConfig>,

    pub broken_roaming: AtomicBool,
    pub next_peer_id: AtomicU64,

    pub threads: Mutex<Vec<std::thread::JoinHandle<()>>>,

    /// `Arc::new_cyclic` hands every routine the same `Weak<Device>` that the
    /// Go code gets by capturing the device pointer.
    pub self_weak: Mutex<Weak<Device>>,
}

pub struct Net {
    pub bind: RwLock<Option<Arc<Bind>>>,
    /// Set only in `TransportMode::Tcp`: frames carry the datagrams instead of
    /// the UDP sockets above (see `crate::transport`).
    pub tcp: RwLock<Option<Arc<crate::transport::TcpTransport>>>,
}

pub struct StaticIdentity {
    pub private_key: [u8; 32],
    pub public_key: Npk,
}

pub struct Queues {
    pub encryption: OutboundQueue,
    pub decryption: InboundQueue,
    pub handshake: HandshakeQueue,
}

pub struct Junk {
    pub min: AtomicU32,
    pub max: AtomicU32,
    pub count: AtomicU32,
}

impl DeviceState {
    fn from_u32(v: u32) -> DeviceState {
        match v {
            1 => DeviceState::Up,
            2 => DeviceState::Closed,
            _ => DeviceState::Down,
        }
    }
}

impl Device {
    // -- state helpers ------------------------------------------------------

    /// `(device *Device) deviceState()`
    pub fn device_state(&self) -> DeviceState {
        DeviceState::from_u32(self.state.load(Ordering::Relaxed))
    }

    /// `(device *Device) isClosed()`
    pub fn is_closed(&self) -> bool {
        self.device_state() == DeviceState::Closed
    }

    /// `(device *Device) isUp()`
    pub fn is_up(&self) -> bool {
        self.device_state() == DeviceState::Up
    }

    /// `peer.device` / the captured `device` pointer in the Go routines.
    pub fn self_ref(&self) -> Weak<Device> {
        self.self_weak.lock().unwrap().clone()
    }

    pub fn mtu(&self) -> usize {
        self.mtu_cell.load(Ordering::Relaxed).max(0) as usize
    }

    // -- logging -----------------------------------------------------------

    pub fn log_verbosef(&self, msg: &str) {
        if std::env::var_os("AWG_TRACE").is_some() {
            eprintln!("[awg] {msg}");
        }
        crate::jni::log_debug(msg);
    }

    pub fn log_errorf(&self, msg: &str) {
        eprintln!("[awg] ERROR {msg}");
        crate::jni::log_error(msg);
    }

    // -- construction ------------------------------------------------------

    /// `func NewDevice(tunDevice tun.Device, bind conn.Bind, logger *Logger) *Device`
    ///
    /// The Android entry point: the TUN fd and the initial UAPI settings come
    /// from `VpnService`.
    pub fn new(tun_fd: RawFd, ifname: &str, settings: &str) -> Result<Arc<Device>, String> {
        let device = Self::new_bare(tun_fd, ifname)?;
        device.apply_uapi(settings)?;
        device.up()?;
        Ok(device)
    }

    /// The `Arc` the routines and peers hold on to (Go's bare `*Device`).
    pub fn arc(&self) -> Arc<Device> {
        self.self_ref().upgrade().expect("device dropped while running")
    }

    fn new_bare(tun_fd: RawFd, ifname: &str) -> Result<Arc<Device>, String> {
        let tun = TunDevice::from_fd(tun_fd, DEFAULT_MTU).map_err(|e| format!("tun: {e}"))?;
        let mtu = tun.mtu;
        let device = Arc::new_cyclic(|weak| Device {
            self_weak: Mutex::new(weak.clone()),
            state: AtomicU32::new(0),
            state_mutex: Mutex::new(()),
            net: Net { bind: RwLock::new(None), tcp: RwLock::new(None) },
            static_identity: RwLock::new(StaticIdentity { private_key: [0u8; 32], public_key: Npk::default() }),
            peers: RwLock::new(HashMap::new()),
            peer_ids: RwLock::new(HashMap::new()),
            under_load_until: AtomicI64::new(0),
            rate: Mutex::new(HashMap::new()),
            allowedips: RwLock::new(AllowedIps::default()),
            index_table: IndexTable::default(),
            cookie_checker: CookieChecker::default(),
            pool: Pools {
                inbound_elements_container: WaitPool::new(PREALLOCATED_BUFFERS_PER_POOL as u32, InboundContainer::default),
                outbound_elements_container: WaitPool::new(PREALLOCATED_BUFFERS_PER_POOL as u32, OutboundContainer::default),
                message_buffers: WaitPool::new(PREALLOCATED_BUFFERS_PER_POOL as u32, crate::queue::new_message_buffer),
                inbound_elements: WaitPool::new(PREALLOCATED_BUFFERS_PER_POOL as u32, InboundElement::default),
                outbound_elements: WaitPool::new(PREALLOCATED_BUFFERS_PER_POOL as u32, QueueOutboundElement::default),
            },
            workers: crate::queue::WaitGroup::new(),
            transport: Mutex::new(crate::transport::TransportConfig::default()),
            queue: Queues {
                encryption: OutboundQueue { c: Channel::new(QUEUE_OUTBOUND_SIZE), wg: crate::queue::WaitGroup::new() },
                decryption: InboundQueue { c: Channel::new(QUEUE_INBOUND_SIZE), wg: crate::queue::WaitGroup::new() },
                handshake: HandshakeQueue { c: Channel::new(QUEUE_HANDSHAKE_SIZE), wg: crate::queue::WaitGroup::new() },
            },
            tun: Arc::new(tun),
            mtu_cell: AtomicI32::new(mtu as i32),
            ifname: ifname.to_string(),
            ipc_mutex: Mutex::new(()),
            closed: AtomicBool::new(false),
            junk: Junk { min: AtomicU32::new(0), max: AtomicU32::new(0), count: AtomicU32::new(0) },
            headers_init: AtomicUintRange::default(),
            headers_cookie: AtomicUintRange::default(),
            headers_response: AtomicUintRange::default(),
            headers_transport: AtomicUintRange::default(),
            paddings_init: AtomicU32::new(0),
            paddings_response: AtomicU32::new(0),
            paddings_cookie: AtomicU32::new(0),
            paddings_transport: AtomicU32::new(0),
            ipackets: Mutex::new(Default::default()),
            header_protection: RwLock::new(None),
            content_padding_addition: AtomicUintRange::default(),
            timings: Timings::default(),
            random_trailers: AtomicBool::new(false),
            disable_cookies: AtomicBool::new(false),
            fwmark: AtomicU32::new(0),
            listen_port: AtomicU32::new(0),
            broken_roaming: AtomicBool::new(false),
            next_peer_id: AtomicU64::new(1),
            threads: Mutex::new(Vec::new()),
        });

        // `rang.FromUint32(MessageInitiationType, MessageInitiationType)` etc.
        device.headers_init.store(UintRange::from_u32(MESSAGE_INITIATION_TYPE, MESSAGE_INITIATION_TYPE));
        device.headers_response.store(UintRange::from_u32(MESSAGE_RESPONSE_TYPE, MESSAGE_RESPONSE_TYPE));
        device.headers_cookie.store(UintRange::from_u32(MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_COOKIE_REPLY_TYPE));
        device.headers_transport.store(UintRange::from_u32(MESSAGE_TRANSPORT_TYPE, MESSAGE_TRANSPORT_TYPE));
        device.index_table.init();

        // start workers (`NewDevice`): NumCPU encryption/decryption/handshake
        // workers, the TUN reader and the TUN event reader.
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        device.workers.add(cpus * 3);
        for i in 0..cpus {
            let dev = device.clone();
            spawn_named(&format!("awg-enc{}", i + 1), move || crate::send::routine_encryption(dev));
            let dev = device.clone();
            spawn_named(&format!("awg-dec{}", i + 1), move || crate::receive::routine_decryption(dev));
            let dev = device.clone();
            spawn_named(&format!("awg-hs{}", i + 1), move || crate::receive::routine_handshake(dev));
        }
        let dev = device.clone();
        spawn_named("awg-tun", move || routine_read_from_tun(dev));

        Ok(device)
    }

    // -- queues / pools ----------------------------------------------------

    /// `(device *Device) BatchSize()`
    pub fn batch_size(&self) -> usize {
        crate::queue::QUEUE_STAGED_SIZE
    }

    pub fn new_outbound_element(&self) -> Arc<Mutex<QueueOutboundElement>> {
        let elem = self.get_outbound_element();
        {
            let mut e = elem.lock().unwrap();
            e.buffer = Some(self.get_message_buffer());
            e.nonce = 0;
            e.padding = self.paddings_transport.load(Ordering::Relaxed);
            e.is_keepalive = false;
        }
        elem
    }

    pub fn get_inbound_elements_container(&self) -> QueueInboundElementsContainer {
        Arc::new(Mutex::new(self.pool.inbound_elements_container.get()))
    }
    pub fn put_inbound_elements_container(&self, c: QueueInboundElementsContainer) {
        let mut inner = c.lock().unwrap();
        for e in inner.elems.drain(..) {
            self.put_inbound_element(e);
        }
        drop(inner);
        let taken = std::mem::take(&mut *c.lock().unwrap());
        self.pool.inbound_elements_container.put(taken);
    }
    pub fn get_outbound_elements_container(&self) -> QueueOutboundElementsContainer {
        Arc::new(Mutex::new(self.pool.outbound_elements_container.get()))
    }
    pub fn put_outbound_elements_container(&self, c: QueueOutboundElementsContainer) {
        let mut inner = c.lock().unwrap();
        for e in inner.elems.drain(..) {
            self.put_outbound_element(e);
        }
        drop(inner);
        let taken = std::mem::take(&mut *c.lock().unwrap());
        self.pool.outbound_elements_container.put(taken);
    }
    pub fn get_message_buffer(&self) -> MessageBuffer {
        self.pool.message_buffers.get()
    }
    pub fn put_message_buffer(&self, b: MessageBuffer) {
        self.pool.message_buffers.put(b);
    }
    pub fn get_inbound_element(&self) -> QueueInboundElement {
        Arc::new(Mutex::new(self.pool.inbound_elements.get()))
    }
    pub fn put_inbound_element(&self, e: QueueInboundElement) {
        let mut inner = e.lock().unwrap();
        if let Some(buf) = inner.buffer.take() {
            self.put_message_buffer(buf);
        }
        *inner = InboundElement::default();
        drop(inner);
        let taken = std::mem::take(&mut *e.lock().unwrap());
        self.pool.inbound_elements.put(taken);
    }
    pub fn get_outbound_element(&self) -> Arc<Mutex<QueueOutboundElement>> {
        Arc::new(Mutex::new(self.pool.outbound_elements.get()))
    }
    pub fn put_outbound_element(&self, e: Arc<Mutex<QueueOutboundElement>>) {
        let mut inner = e.lock().unwrap();
        if let Some(buf) = inner.buffer.take() {
            self.put_message_buffer(buf);
        }
        *inner = QueueOutboundElement::default();
        drop(inner);
        let taken = std::mem::take(&mut *e.lock().unwrap());
        self.pool.outbound_elements.put(taken);
    }

    // -- peers -------------------------------------------------------------

    /// `(device *Device) LookupPeer(pk NoisePublicKey) *Peer`
    pub fn lookup_peer(&self, pk: &Npk) -> Option<Arc<Peer>> {
        self.peers.read().unwrap().get(pk).cloned()
    }

    pub fn peer_by_id(&self, id: u64) -> Option<Arc<Peer>> {
        self.peer_ids.read().unwrap().get(&id).cloned()
    }

    /// `(device *Device) NewPeer(pk NoisePublicKey) (*Peer, error)`
    pub fn new_peer(&self, pk: Npk) -> Result<Arc<Peer>, String> {
        if self.is_closed() {
            return Err("device closed".into());
        }
        let mut peers = self.peers.write().unwrap();
        if peers.len() >= MAX_PEERS {
            return Err("too many peers".into());
        }
        if peers.contains_key(&pk) {
            return Err("adding existing peer".into());
        }
        let id = self.next_peer_id.fetch_add(1, Ordering::Relaxed);
        let peer = Arc::new(Peer::new(self.self_ref(), pk, id));
        {
            let weak = Arc::downgrade(&peer);
            *peer.self_weak.lock().unwrap() = Some(weak);
        }
        {
            let private = self.static_identity.read().unwrap().private_key;
            let ss = crate::curve25519::shared_secret(private, pk.0).unwrap_or([0u8; 32]);
            let mut hs = peer.handshake.lock().unwrap();
            hs.precomputed_static_static = ss;
            hs.remote_static = pk;
        }
        peer.timers_init();
        peers.insert(pk, peer.clone());
        self.peer_ids.write().unwrap().insert(id, peer.clone());
        Ok(peer)
    }

    /// `(device *Device) RemovePeer(key NoisePublicKey)`
    pub fn remove_peer(&self, pk: &Npk) {
        let peer = self.peers.write().unwrap().remove(pk);
        if let Some(peer) = peer {
            self.allowedips.write().unwrap().remove_peer(peer.id);
            peer.stop();
            self.peer_ids.write().unwrap().remove(&peer.id);
        }
    }

    /// `(device *Device) RemoveAllPeers()`
    pub fn remove_all_peers(&self) {
        let peers: Vec<(Npk, Arc<Peer>)> = self.peers.write().unwrap().drain().collect();
        for (_, peer) in peers {
            self.allowedips.write().unwrap().remove_peer(peer.id);
            peer.stop();
        }
        self.peer_ids.write().unwrap().clear();
    }

    /// `(device *Device) DeleteKeypair(key *Keypair)`
    pub fn delete_keypair(&self, key: &Arc<Keypair>) {
        self.index_table.delete(key.local_index);
    }

    /// `(device *Device) SetPrivateKey(sk NoisePrivateKey) error`
    pub fn set_private_key(&self, sk: [u8; 32]) -> Result<(), String> {
        {
            let ident = self.static_identity.read().unwrap();
            if ident.private_key == sk {
                return Ok(());
            }
        }
        let public = crate::curve25519::public_key(sk);
        {
            let mut ident = self.static_identity.write().unwrap();
            ident.private_key = sk;
            ident.public_key = Npk(public);
        }
        self.cookie_checker.init(&Npk(public));

        // remove peers with matching public keys
        let peers: Vec<(Npk, Arc<Peer>)> = self.peers.read().unwrap().iter().map(|(k, p)| (*k, p.clone())).collect();
        for (key, peer) in &peers {
            if peer.handshake.lock().unwrap().remote_static.0 == public {
                self.remove_peer(key);
            }
        }

        // do static-static DH pre-computations
        for (_, peer) in &peers {
            let ss = crate::curve25519::shared_secret(sk, peer.public_key.0).unwrap_or([0u8; 32]);
            peer.handshake.lock().unwrap().precomputed_static_static = ss;
        }
        for (_, peer) in &peers {
            peer.expire_current_keypairs();
        }
        Ok(())
    }

    // -- bind --------------------------------------------------------------

    /// `(device *Device) BindUpdate() error`
    /// Effective transport mode from the configuration switches.
    pub fn transport_mode(&self) -> crate::transport::TransportMode {
        self.transport.lock().unwrap().mode()
    }

    /// `false` when the transport cannot roam: a TCP link is bound to the
    /// endpoint we dialled, and the source address of a received frame is the
    /// peer's ephemeral port, not its listen port. Letting that overwrite the
    /// endpoint would make us dial ourselves.
    pub fn endpoint_roaming_allowed(&self) -> bool {
        self.transport_mode() == crate::transport::TransportMode::Udp
    }

    pub fn bind_update(&self) -> Result<(), String> {
        // close existing sockets
        self.bind_close();

        if !self.is_up() {
            return Ok(());
        }

        if self.transport_mode() == crate::transport::TransportMode::Tcp {
            return self.bind_update_tcp();
        }

        let port = self.listen_port.load(Ordering::Relaxed) as u16;
        let bind = Bind::open(port).map_err(|e| e.to_string())?;
        let actual = bind.port();
        self.listen_port.store(actual as u32, Ordering::Relaxed);
        let mark = self.fwmark.load(Ordering::Relaxed);
        if mark != 0 {
            let _ = bind.set_mark(mark);
        }
        let bind = Arc::new(bind);

        // clear cached source addresses
        for peer in self.peers.read().unwrap().values() {
            peer.mark_endpoint_src_for_clearing();
        }

        *self.net.bind.write().unwrap() = Some(bind.clone());
        let mut threads = self.threads.lock().unwrap();
        let me = self.arc();
        if let Some(sock) = bind.v4.clone() {
            let dev = me.clone();
            if let Ok(h) = std::thread::Builder::new().name("awg-recv4".into()).spawn(move || routine_receive_incoming(dev, sock)) {
                threads.push(h);
            }
        }
        if let Some(sock) = bind.v6.clone() {
            let dev = me.clone();
            if let Ok(h) = std::thread::Builder::new().name("awg-recv6".into()).spawn(move || routine_receive_incoming(dev, sock)) {
                threads.push(h);
            }
        }
        self.log_verbosef("UDP bind has been updated");
        Ok(())
    }

    /// `(device *Device) BindClose() error`
    pub fn bind_close(&self) {
        *self.net.bind.write().unwrap() = None;
        if let Some(tcp) = self.net.tcp.write().unwrap().take() {
            tcp.close();
        }
    }

    /// `TransportMode::Tcp`: one listener plus a framed link per peer. The
    /// handshake/data pipeline is unchanged - `send_buffers` writes frames and
    /// the reader threads hand complete datagrams back to the receive path.
    fn bind_update_tcp(&self) -> Result<(), String> {
        let port = self.listen_port.load(Ordering::Relaxed) as u16;
        let tcp = crate::transport::TcpTransport::open(port).map_err(|e| e.to_string())?;
        let actual = tcp.port;
        self.listen_port.store(actual as u32, Ordering::Relaxed);
        let mark = self.fwmark.load(Ordering::Relaxed);
        if mark != 0 {
            let _ = tcp.set_mark(mark);
        }
        // Roaming cannot work over a connected stream, so keep the configured
        // endpoint pinned; the tunnel still re-authenticates every packet.
        for peer in self.peers.read().unwrap().values() {
            peer.mark_endpoint_src_for_clearing();
        }
        self.log_verbosef(&format!(
            "UDP-over-TCP transport: listening on {} (TCP_NODELAY enabled)",
            actual
        ));
        *self.net.tcp.write().unwrap() = Some(tcp.clone());
        tcp.start(self.arc());
        Ok(())
    }

    /// Transport-level socket for `poll()`: the UDP socket in datagram mode,
    /// the trace socket in TCP mode.
    fn transport_wait_readable(&self, timeout_ms: i32) -> bool {
        if let Some(tcp) = self.net.tcp.read().unwrap().as_ref() {
            return tcp.wait_readable(timeout_ms).unwrap_or(false);
        }
        false
    }

    /// Send one datagram on the active transport.
    pub fn transport_send(&self, buf: &[u8], endpoint: SocketAddr) -> Result<(), String> {
        if let Some(tcp) = self.net.tcp.read().unwrap().as_ref().cloned() {
            return tcp.send(buf, endpoint).map(|_| ()).map_err(|e| e.to_string());
        }
        let guard = self.net.bind.read().unwrap();
        let bind = guard.as_ref().ok_or("no bind")?;
        bind.send(buf, endpoint).map(|_| ()).map_err(|e| e.to_string())
    }

    /// `(device *Device) BindSetMark(mark uint32) error`
    pub fn bind_set_mark(&self, mark: u32) -> Result<(), String> {
        if self.fwmark.load(Ordering::Relaxed) == mark {
            return Ok(());
        }
        self.fwmark.store(mark, Ordering::Relaxed);
        if self.is_up() {
            if let Some(bind) = self.net.bind.read().unwrap().as_ref() {
                bind.set_mark(mark).map_err(|e| e.to_string())?;
            }
        }
        for peer in self.peers.read().unwrap().values() {
            peer.mark_endpoint_src_for_clearing();
        }
        Ok(())
    }

    // -- up / down ---------------------------------------------------------

    /// `(device *Device) Up() error`
    pub fn up(&self) -> Result<(), String> {
        self.change_state(DeviceState::Up)
    }

    /// `(device *Device) Down() error`
    pub fn down(&self) -> Result<(), String> {
        self.change_state(DeviceState::Down)
    }

    fn change_state(&self, want: DeviceState) -> Result<(), String> {
        let _guard = self.state_mutex.lock().unwrap();
        let old = self.device_state();
        if old == DeviceState::Closed {
            self.log_verbosef("Interface closed, ignored requested state");
            return Ok(());
        }
        match want {
            w if w == old => Ok(()),
            DeviceState::Up => {
                self.state.store(DeviceState::Up as u32, Ordering::Relaxed);
                match self.up_locked() {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        self.state.store(DeviceState::Down as u32, Ordering::Relaxed);
                        let _ = self.down_locked();
                        Err(e)
                    }
                }
            }
            _ => {
                self.state.store(DeviceState::Down as u32, Ordering::Relaxed);
                self.down_locked()
            }
        }
    }

    fn up_locked(&self) -> Result<(), String> {
        if let Err(e) = self.bind_update() {
            self.log_errorf(&format!("Unable to update bind: {e}"));
            return Err(e);
        }
        let _ipc = self.ipc_mutex.lock().unwrap();
        for peer in self.peers.read().unwrap().values() {
            peer.start();
            if !peer.persistent_keepalive_interval.load().is_zero() {
                crate::send::send_keepalive(peer);
            }
        }
        Ok(())
    }

    fn down_locked(&self) -> Result<(), String> {
        self.bind_close();
        for peer in self.peers.read().unwrap().values() {
            peer.stop();
        }
        Ok(())
    }

    /// `(device *Device) IsUnderLoad() bool`
    pub fn is_under_load(&self) -> bool {
        let queued = self.queue.handshake.c.len();
        if queued >= QUEUE_HANDSHAKE_SIZE / 8 {
            let until = crate::peer::now_unix_nanos() + UNDER_LOAD_AFTER_TIME.as_nanos() as i64;
            self.under_load_until.store(until, Ordering::Relaxed);
            return true;
        }
        self.under_load_until.load(Ordering::Relaxed) > crate::peer::now_unix_nanos()
    }

    /// `ratelimiter.Ratelimiter.Allow` — 20 packets/s with a burst of 5.
    /// `(rate *Ratelimiter) Allow(ip)` — a token bucket that gains one second's
    /// worth of allowance per second, capped at 5 packets' worth. A brand new
    /// entry is created with `maxTokens - packetCost` and is always allowed.
    pub fn rate_allow(&self, ip: IpAddr) -> bool {
        // `packetsPerSecond = 20`, `packetsBurstable = 5`
        const PACKET_COST: i64 = 1_000_000_000 / 20;
        const MAX_TOKENS: i64 = PACKET_COST * 5;
        let now = Instant::now();
        let mut table = self.rate.lock().unwrap();
        let entry = match table.get_mut(&ip) {
            Some(entry) => entry,
            None => {
                table.insert(ip, (now, MAX_TOKENS - PACKET_COST));
                return true;
            }
        };
        entry.1 += now.duration_since(entry.0).as_nanos() as i64;
        entry.0 = now;
        if entry.1 > MAX_TOKENS {
            entry.1 = MAX_TOKENS;
        }
        if entry.1 > PACKET_COST {
            entry.1 -= PACKET_COST;
            true
        } else {
            false
        }
    }

    // -- obfuscation / header helpers --------------------------------------

    /// `(device *Device) HeaderProtectionCipher(nonce []byte) cipher.Stream`
    pub fn header_protection_cipher(&self, nonce: &[u8]) -> Option<crate::chacha::ChaCha20Keystream> {
        let key = *self.header_protection.read().unwrap();
        let key = key?;
        let salt: [u8; 12] = nonce.try_into().ok()?;
        Some(crate::chacha::ChaCha20Keystream::new(&key, &salt))
    }

    /// `noise::UintRange` and `types::UintRange` describe the same wire value;
    /// this bridges the two modules without leaking either type.
    fn range_from_noise(r: crate::noise::UintRange) -> UintRange {
        UintRange::from_u32(r.lo, r.hi)
    }

    /// `device.headers.<kind>` lookup by message type.
    pub fn header_range(&self, msg_type: u32) -> UintRange {
        match msg_type {
            MESSAGE_INITIATION_TYPE => self.headers_init.load(),
            MESSAGE_RESPONSE_TYPE => self.headers_response.load(),
            MESSAGE_COOKIE_REPLY_TYPE => self.headers_cookie.load(),
            MESSAGE_TRANSPORT_TYPE => self.headers_transport.load(),
            _ => UintRange::default(),
        }
    }

    /// `(device *Device) JunkPackets()`
    pub fn junk_packets(&self) -> Vec<Vec<u8>> {
        let count = self.junk.count.load(Ordering::Relaxed);
        let min = self.junk.min.load(Ordering::Relaxed);
        let max = self.junk.max.load(Ordering::Relaxed);
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let len = if max > min { min + crate::rand::u32() % (max - min) } else { min };
            let mut buf = vec![0u8; len as usize];
            crate::rand::fill(&mut buf);
            out.push(buf);
        }
        out
    }

    // -- key derivation ----------------------------------------------------

    /// `(device *Device) CreateMessageInitiation` / `ConsumeMessageInitiation` /
    /// `CreateMessageResponse` / `ConsumeMessageResponse` need the device's
    /// identity; `HandshakeDevice` supplies it.
    pub fn consume_message_initiation(&self, msg: &crate::noise_proto::MessageInitiation) -> Option<Arc<Peer>> {
        let pre = crate::noise_proto::initiation_preamble(self, msg)?;
        let peer = self.lookup_peer(&pre.peer_pk)?;
        if !peer.is_running.load(Ordering::Relaxed) {
            return None;
        }
        let mut hs = peer.handshake.lock().unwrap();
        if crate::noise_proto::consume_message_initiation_from(self, msg, &mut hs, pre) {
            Some(peer.clone())
        } else {
            None
        }
    }

    pub fn create_message_response(&self, peer: &Arc<Peer>) -> Result<crate::noise_proto::MessageResponse, String> {
        let mut hs = peer.handshake.lock().unwrap();
        if hs.state != crate::noise_proto::HandshakeState::InitiationConsumed {
            return Err("handshake initiation must be consumed first".into());
        }
        self.index_table.delete(hs.local_index);
        let local_index = self.index_table.new_index_for_handshake(
            crate::index_table::PeerRef::Weak(Arc::downgrade(peer)),
            peer.handshake.clone(),
        )?;
        hs.local_index = local_index;
        crate::noise_proto::create_message_response(self, &mut hs, local_index)
    }

    pub fn consume_message_response(&self, msg: &crate::noise_proto::MessageResponse) -> Option<Arc<Peer>> {
        let entry = self.index_table.lookup(msg.receiver);
        let peer = entry.peer?;
        let ok = {
            let mut hs = peer.handshake.lock().unwrap();
            crate::noise_proto::consume_message_response(self, msg, &mut hs)
        };
        if ok {
            Some(peer)
        } else {
            None
        }
    }

    /// `(peer *Peer) BeginSymmetricSession() error`
    pub fn begin_symmetric_session(&self, peer: &Arc<Peer>) -> Result<(), String> {
        let mut hs = peer.handshake.lock().unwrap();
        let index = hs.local_index;
        let keys = crate::noise_proto::begin_symmetric_session(&mut hs)?;
        hs.local_index = 0;
        drop(hs);
        let keypair = Arc::new(Keypair::new(keys.send_key, keys.recv_key, keys.is_initiator, keys.local_index, keys.remote_index));
        // `SwapIndexForKeypair` only rewrites an existing entry; when the entry
        // was removed (e.g. `DeleteKeypair` on rotation) the keypair would stay
        // unreachable for the receive path, so re-insert it.
        self.index_table.swap_index_for_keypair_or_insert(index, keypair.clone(), peer.clone());

        let mut kp = peer.keypairs.lock().unwrap();
        let previous = kp.previous.take();
        let next = kp.next.take();
        let current = kp.current.take();
        if keys.is_initiator {
            if let Some(n) = next {
                kp.previous = Some(n.clone());
                if let Some(c) = &current {
                    self.delete_keypair(c);
                }
            } else {
                kp.previous = current.clone();
            }
            if let Some(p) = &previous {
                self.delete_keypair(p);
            }
            kp.current = Some(keypair);
        } else {
            kp.next = Some(keypair);
            if let Some(n) = &next {
                self.delete_keypair(n);
            }
            kp.previous = None;
            if let Some(p) = &previous {
                self.delete_keypair(p);
            }
        }
        Ok(())
    }

    // -- timing helpers (timers.go) ----------------------------------------

    /// `(device *Device) keyRefreshTimeoutSending()`
    pub fn key_refresh_timeout_sending(&self) -> Duration {
        let t = self.timings.rekey_after_time_sec.load();
        if t.is_zero() {
            REKEY_AFTER_TIME
        } else {
            Duration::from_secs(t.pick_one() as u64)
        }
    }

    /// `(device *Device) keyRefreshTimeoutReceiving()`
    pub fn key_refresh_timeout_receiving(&self) -> Duration {
        let mut reject = REJECT_AFTER_TIME;
        let mut keepalive = KEEPALIVE_TIMEOUT;
        let mut rekey = REKEY_TIMEOUT;
        let t = self.timings.reject_after_time_sec.load();
        if !t.is_zero() {
            reject = Duration::from_secs(t.pick_one() as u64);
        }
        let t = self.timings.keepalive_timeout_sec.load();
        if !t.is_zero() {
            keepalive = Duration::from_secs(t.lo() as u64);
        }
        let t = self.timings.rekey_timeout_sec.load();
        if !t.is_zero() {
            rekey = Duration::from_secs(t.lo() as u64);
        }
        reject.saturating_sub(keepalive + rekey)
    }

    /// `(device *Device) keychainExpireTime()`
    pub fn keychain_expire_time(&self) -> Duration {
        let t = self.timings.reject_after_time_sec.load();
        if t.is_zero() {
            REJECT_AFTER_TIME
        } else {
            Duration::from_secs(t.hi() as u64)
        }
    }

    /// `(device *Device) rekeyMinTimeout()`
    pub fn rekey_min_timeout(&self) -> Duration {
        let t = self.timings.rekey_timeout_sec.load();
        if t.is_zero() {
            REKEY_TIMEOUT
        } else {
            Duration::from_secs(t.lo() as u64)
        }
    }

    /// `(device *Device) maxHandshakeAttemps()`
    pub fn max_handshake_attemps(&self) -> u32 {
        let t = self.timings.max_handshake_attemps.load();
        if t.is_zero() {
            MAX_TIMER_HANDSHAKES
        } else {
            t.pick_one()
        }
    }

    // -- close / status ----------------------------------------------------

    /// `(device *Device) Close()`
    pub fn close(&self) {
        let _state = self.state_mutex.lock().unwrap();
        let _ipc = self.ipc_mutex.lock().unwrap();
        if self.is_closed() {
            return;
        }
        self.state.store(DeviceState::Closed as u32, Ordering::Relaxed);
        self.log_verbosef("Device closing");

        let _ = self.down_locked();
        self.remove_all_peers();

        // Unblock the workers and wait for them to drain, like
        // `device.queue.{encryption,decryption,handshake}.wg.Done()` followed by
        // `device.state.stopping.Wait()` in device.go's Close().
        self.queue.encryption.c.close();
        self.queue.decryption.c.close();
        self.queue.handshake.c.close();
        self.workers.wait();
        self.closed.store(true, Ordering::Relaxed);
        self.log_verbosef("Device closed");
    }

    pub fn wait(&self) {
        while !self.closed.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// `(device *Device) SendKeepalivesToPeersWithCurrentKeypair()`
    pub fn send_keepalives_to_peers_with_current_keypair(&self) {
        if !self.is_up() {
            return;
        }
        let timeout = self.keychain_expire_time();
        for peer in self.peers.read().unwrap().values() {
            let kp = peer.keypairs.lock().unwrap();
            let send = kp.current.as_ref().map(|k| k.created.elapsed() < timeout).unwrap_or(false);
            drop(kp);
            if send {
                crate::send::send_keepalive(peer);
            }
        }
    }

    /// `(device *Device) DisableSomeRoamingForBrokenMobileSemantics()`
    pub fn disable_some_roaming_for_broken_mobile_semantics(&self) {
        self.broken_roaming.store(true, Ordering::Relaxed);
        for peer in self.peers.read().unwrap().values() {
            let mut ep = peer.endpoint.lock().unwrap();
            ep.disable_roaming = ep.val.is_some();
        }
    }

    // -- UAPI --------------------------------------------------------------

    /// `IpcSetOperation` — applied line by line, merging into the live config.
    pub fn apply_uapi(&self, settings: &str) -> Result<(), String> {
        let cfg = uapi::parse_set(settings)?;
        let _ipc = self.ipc_mutex.lock().unwrap();

        if let Some(pk) = cfg.private_key {
            self.set_private_key(pk)?;
        }
        if let Some(port) = cfg.listen_port {
            self.listen_port.store(port as u32, Ordering::Relaxed);
        }
        if let Some(mark) = cfg.fwmark {
            self.bind_set_mark(mark)?;
        }

        let obf = cfg.obfuscation;
        if let Some(v) = obf.s1 {
            self.paddings_init.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.s2 {
            self.paddings_response.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.s3 {
            self.paddings_cookie.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.s4 {
            self.paddings_transport.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.h1 {
            self.headers_init.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.h2 {
            self.headers_response.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.h3 {
            self.headers_cookie.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.h4 {
            self.headers_transport.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.junk_min {
            self.junk.min.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.junk_max {
            self.junk.max.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.junk_count {
            self.junk.count.store(v, Ordering::Relaxed);
        }
        {
            let mut ipackets = self.ipackets.lock().unwrap();
            for (i, p) in obf.ipackets.iter().enumerate() {
                if let Some(chain) = p {
                    ipackets[i] = chain.clone();
                }
            }
        }
        if let Some(key) = obf.header_protection_key {
            *self.header_protection.write().unwrap() = if key.iter().all(|&b| b == 0) { None } else { Some(key) };
        }
        if let Some(v) = obf.content_padding_addition {
            self.content_padding_addition.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.random_trailers {
            self.random_trailers.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.disable_cookies {
            self.disable_cookies.store(v, Ordering::Relaxed);
        }
        if let Some(v) = obf.rekey_after_time {
            self.timings.rekey_after_time_sec.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.rekey_timeout {
            self.timings.rekey_timeout_sec.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.reject_after_time {
            self.timings.reject_after_time_sec.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.keepalive_timeout {
            self.timings.keepalive_timeout_sec.store(Self::range_from_noise(v));
        }
        if let Some(v) = obf.max_handshake_attempts {
            self.timings.max_handshake_attemps.store(Self::range_from_noise(v));
        }

        // Transport switches: validate before touching anything else, then
        // rebind if the effective mode changed (TCP <-> UDP are different
        // socket families, so a live switch must restart the listener).
        cfg.transport.validate()?;
        let old_mode = self.transport_mode();
        *self.transport.lock().unwrap() = cfg.transport;
        let new_mode = self.transport_mode();
        if new_mode != old_mode {
            if new_mode == crate::transport::TransportMode::Tcp {
                self.log_verbosef("Transport mode: UDP-over-TCP (frames in TCP, TCP_NODELAY on)");
            } else {
                self.log_verbosef("Transport mode: datagrams over UDP");
            }
            if self.is_up() {
                self.bind_update()?;
            }
        }

        if cfg.replace_peers {
            self.remove_all_peers();
        }
        for peer_cfg in cfg.peers {
            self.upsert_peer(peer_cfg)?;
        }
        if self.broken_roaming.load(Ordering::Relaxed) {
            self.disable_some_roaming_for_broken_mobile_semantics();
        }
        Ok(())
    }

    fn upsert_peer(&self, cfg: uapi::PeerConfig) -> Result<(), String> {
        let pk = Npk(cfg.public_key);
        let created = self.lookup_peer(&pk).is_none();
        let peer = match self.lookup_peer(&pk) {
            Some(p) => p,
            None => self.new_peer(pk)?,
        };
        {
            let mut hs = peer.handshake.lock().unwrap();
            if let Some(psk) = cfg.preshared_key {
                hs.preshared_key = psk;
            }
        }
        if let Some(ep) = cfg.endpoint {
            let mut e = peer.endpoint.lock().unwrap();
            e.val = Some(ep);
        }
        let keepalive = Self::range_from_noise(cfg.persistent_keepalive_interval);
        peer.persistent_keepalive_interval.store(keepalive);
        {
            let mut allowed = self.allowedips.write().unwrap();
            for (prefix, add) in &cfg.allowed_ips {
                if *add {
                    allowed.insert(*prefix, peer.id);
                } else {
                    allowed.remove(*prefix, peer.id);
                }
            }
        }
        // `handlePostConfig`: peers created while the device is up start
        // immediately, and turning PKA on sends one keepalive right away.
        if created {
            let mut ep = peer.endpoint.lock().unwrap();
            ep.disable_roaming = self.broken_roaming.load(Ordering::Relaxed) && ep.val.is_some();
        }
        if self.is_up() {
            peer.start();
            if cfg.pka_on {
                // Go calls this synchronously from `handlePostConfig`, while the
                // ipc mutex is held; the encryption workers are already running.
                crate::send::send_keepalive(&peer);
            }
            crate::send::send_staged_packets(&peer);
        }
        Ok(())
    }

    /// `IpcGetOperation`
    pub fn ipc_get(&self) -> String {
        self.stats()
    }

    /// `IpcGetOperation` output (identical key order to `uapi.go`).
    pub fn stats(&self) -> String {
        let mut out = String::new();
        let ident = self.static_identity.read().unwrap();
        if !ident.private_key.iter().all(|&b| b == 0) {
            out.push_str(&format!("private_key={}\n", uapi::hex_encode(&ident.private_key)));
        }
        drop(ident);
        let port = self.listen_port.load(Ordering::Relaxed);
        if port != 0 {
            out.push_str(&format!("listen_port={port}\n"));
        }
        let fwmark = self.fwmark.load(Ordering::Relaxed);
        if fwmark != 0 {
            out.push_str(&format!("fwmark={fwmark}\n"));
        }
        let s = |v: &AtomicU32| v.load(Ordering::Relaxed);
        if s(&self.junk.count) != 0 {
            out.push_str(&format!("jc={}\n", s(&self.junk.count)));
        }
        if s(&self.junk.min) != 0 {
            out.push_str(&format!("jmin={}\n", s(&self.junk.min)));
        }
        if s(&self.junk.max) != 0 {
            out.push_str(&format!("jmax={}\n", s(&self.junk.max)));
        }
        for (name, v) in [("s1", &self.paddings_init), ("s2", &self.paddings_response), ("s3", &self.paddings_cookie), ("s4", &self.paddings_transport)] {
            if s(v) != 0 {
                out.push_str(&format!("{name}={}\n", s(v)));
            }
        }
        {
            let cfg = *self.transport.lock().unwrap();
            out.push_str(&format!("transport_mode={}\n", cfg.mode().as_uapi()));
            if cfg.tcp_over_udp {
                out.push_str("tcp_over_udp=1\n");
            }
            if cfg.udp_over_tcp {
                out.push_str("udp_over_tcp=1\n");
            }
        }
        for (name, r) in [
            ("h1", self.headers_init.load()),
            ("h2", self.headers_response.load()),
            ("h3", self.headers_cookie.load()),
            ("h4", self.headers_transport.load()),
        ] {
            if !r.is_zero() {
                out.push_str(&format!("{name}={}\n", r.to_string_range()));
            }
        }
        {
            let ipackets = self.ipackets.lock().unwrap();
            for (i, chain) in ipackets.iter().enumerate() {
                if let Some(chain) = chain {
                    out.push_str(&format!("i{}={}\n", i + 1, chain.spec));
                }
            }
        }
        if let Some(key) = *self.header_protection.read().unwrap() {
            if key.iter().any(|&b| b != 0) {
                out.push_str(&format!("header_protection_key={}\n", uapi::hex_encode(&key)));
            }
        }
        if !self.content_padding_addition.load().is_zero() {
            out.push_str(&format!("content_padding_addition={}\n", self.content_padding_addition.load().to_string_range()));
        }
        for (name, r) in [
            ("rekey_after_time", self.timings.rekey_after_time_sec.load()),
            ("rekey_timeout", self.timings.rekey_timeout_sec.load()),
            ("reject_after_time", self.timings.reject_after_time_sec.load()),
            ("keepalive_timeout", self.timings.keepalive_timeout_sec.load()),
            ("max_handshake_attempts", self.timings.max_handshake_attemps.load()),
        ] {
            if !r.is_zero() {
                out.push_str(&format!("{name}={}\n", r.to_string_range()));
            }
        }
        // Go's `boolf` always emits a value (0 or 1), unlike the `!= 0` guards.
        out.push_str(&format!("random_trailers={}\n", u8::from(self.random_trailers.load(Ordering::Relaxed))));
        out.push_str(&format!("disable_cookies={}\n", u8::from(self.disable_cookies.load(Ordering::Relaxed))));

        let peers: Vec<Arc<Peer>> = self.peers.read().unwrap().values().cloned().collect();
        let allowed = self.allowedips.read().unwrap();
        for peer in peers {
            out.push_str(&format!("public_key={}\n", uapi::hex_encode(&peer.public_key.0)));
            // Go always serialises `preshared_key`, even when it is all zeroes.
            let psk = peer.handshake.lock().unwrap().preshared_key;
            out.push_str(&format!("preshared_key={}\n", uapi::hex_encode(&psk)));
            out.push_str("protocol_version=1\n");
            let ep = peer.endpoint.lock().unwrap().val;
            if let Some(ep) = ep {
                out.push_str(&format!("endpoint={ep}\n"));
            }
            let (secs, nsecs) = peer.last_handshake_secs();
            out.push_str(&format!("last_handshake_time_sec={secs}\n"));
            out.push_str(&format!("last_handshake_time_nsec={nsecs}\n"));
            out.push_str(&format!("tx_bytes={}\n", peer.tx_bytes.load(Ordering::Relaxed)));
            out.push_str(&format!("rx_bytes={}\n", peer.rx_bytes.load(Ordering::Relaxed)));
            let pka = peer.persistent_keepalive_interval.load();
            if !pka.is_zero() {
                out.push_str(&format!("persistent_keepalive_interval={}\n", pka.to_string_range()));
            }
            for prefix in allowed.prefixes_for(peer.id) {
                out.push_str(&format!("allowed_ip={prefix}\n"));
            }
        }
        out
    }

    // -- Android / host helpers -------------------------------------------

    pub fn socket_v4(&self) -> i32 {
        self.net
            .bind
            .read()
            .unwrap()
            .as_ref()
            .and_then(|b| b.v4.as_ref())
            .map(|s| s.raw_fd())
            .unwrap_or(-1)
    }

    pub fn socket_v6(&self) -> i32 {
        self.net
            .bind
            .read()
            .unwrap()
            .as_ref()
            .and_then(|b| b.v6.as_ref())
            .map(|s| s.raw_fd())
            .unwrap_or(-1)
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port.load(Ordering::Relaxed) as u16
    }

    pub fn set_mark(&self, mark: u32) -> Result<(), String> {
        self.bind_set_mark(mark)
    }

    pub fn tun_name(&self) -> &str {
        &self.ifname
    }

    pub fn set_peer_endpoint(&self, peer_pk: &Npk, endpoint: SocketAddr) -> Result<(), String> {
        let peer = self.lookup_peer(peer_pk).ok_or_else(|| "unknown peer".to_string())?;
        {
            let mut ep = peer.endpoint.lock().unwrap();
            ep.val = Some(endpoint);
        }
        // Go's UAPI path never rewrites an endpoint after the peer started, so
        // the rekey suppression does not need resetting there. This helper is
        // used by the native host/tests right after creation, so allow the next
        // packet to start a handshake immediately.
        peer.handshake.lock().unwrap().last_sent_handshake = None;
        Ok(())
    }

    pub fn peer_endpoint(&self, peer_pk: &Npk) -> Option<SocketAddr> {
        self.lookup_peer(peer_pk).and_then(|p| p.endpoint.lock().unwrap().val)
    }

    /// `DeviceHandle` compatibility (`device.rs` used to expose `ipc_set`).
    pub fn ipc_set(&self, settings: &str) -> Result<(), String> {
        self.apply_uapi(settings)
    }
}



fn spawn_named(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name(name.into()).spawn(f);
}

/// `(device *Device) RoutineReadFromTUN()`
fn routine_read_from_tun(device: Arc<Device>) {
    device.log_verbosef("Routine: TUN reader - started");
    let mut buf = vec![0u8; MAX_SEGMENT_SIZE + 128];
    loop {
        if device.is_closed() {
            break;
        }
        match device.tun.read(&mut buf) {
            Ok(0) => {
                if device.tun.wait_readable(100).is_err() {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            Ok(n) => {
                let data = buf[..n].to_vec();
                crate::send::read_from_tun(&device, &data);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if device.tun.wait_readable(100).is_err() {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            Err(_) => {
                if device.is_closed() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    device.log_verbosef("Routine: TUN reader - stopped");
}

/// `(device *Device) RoutineReceiveIncoming(maxBatchSize, recv)` — one socket.
fn routine_receive_incoming(device: Arc<Device>, sock: Arc<UdpSock>) {
    device.log_verbosef("Routine: receive incoming - started");
    let mut buf = vec![0u8; MAX_SEGMENT_SIZE];
    loop {
        if device.is_closed() {
            break;
        }
        match sock.recv(&mut buf) {
            Ok(Some((n, from))) => {
                let mut packet = buf[..n].to_vec();
                crate::receive::receive_incoming_packet(&device, &mut packet, n, from);
            }
            Ok(None) => {
                if crate::bind::wait_readable(sock.raw_fd(), 100).is_err() {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            Err(_) => {
                if device.is_closed() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    device.log_verbosef("Routine: receive incoming - stopped");
}

/// `HandshakeDevice` implementation: the identity half of `noise-protocol.go`.
impl HandshakeDevice for Device {
    fn static_private_key(&self) -> crate::types::NoisePrivateKey {
        self.static_identity.read().unwrap().private_key
    }
    fn static_public_key(&self) -> Npk {
        self.static_identity.read().unwrap().public_key
    }
    fn pick_header(&self, kind: HeaderKind) -> u32 {
        let range = match kind {
            HeaderKind::Init => self.headers_init.load(),
            HeaderKind::Response => self.headers_response.load(),
            HeaderKind::Cookie => self.headers_cookie.load(),
            HeaderKind::Transport => self.headers_transport.load(),
        };
        range.pick_one()
    }
}

/// Public wrapper that keeps the `Arc<Device>` alive for the JNI layer.
pub struct DeviceHandle {
    pub device: Arc<Device>,
}

impl DeviceHandle {
    pub fn new(tun_fd: RawFd, ifname: &str, settings: &str) -> Result<DeviceHandle, String> {
        let device = Device::new(tun_fd, ifname, settings)?;
        Ok(DeviceHandle { device })
    }
}
