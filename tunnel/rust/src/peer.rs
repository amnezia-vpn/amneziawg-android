//! Port of `device/peer.go`.
//!
//! The Go struct has a `*Device` back-pointer, which Rust cannot express
//! directly (it would form an `Arc` cycle). `device: Weak<Device>` replaces it;
//! every method that needs the device upgrades the weak pointer first, exactly
//! where the Go code reads `peer.device`.

use crate::constants::DEFAULT_UDP_WINDOW;
use crate::cookie::CookieGenerator;
use crate::keypair::{Keypair, Keypairs};
use crate::noise_proto::Handshake;
use crate::queue::Channel;
use crate::timers::{Timer, *};
use crate::types::{AtomicUintRange, NoisePublicKey};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub struct PeerEndpoint {
    pub val: Option<SocketAddr>,
    /// `signal to val.ClearSrc() prior to next packet transmission`
    pub clear_src_on_tx: bool,
    pub disable_roaming: bool,
}

pub struct PeerTimers {
    pub retransmit_handshake: Arc<Timer>,
    pub send_keepalive: Arc<Timer>,
    pub new_handshake: Arc<Timer>,
    pub zero_key_material: Arc<Timer>,
    pub persistent_keepalive: Arc<Timer>,
    pub handshake_attempts: AtomicU32,
    pub max_handshake_attempts: AtomicU32,
    pub need_another_keepalive: AtomicBool,
    pub sent_last_minute_handshake: AtomicBool,
}

impl Default for PeerTimers {
    fn default() -> Self {
        PeerTimers {
            retransmit_handshake: Timer::new(),
            send_keepalive: Timer::new(),
            new_handshake: Timer::new(),
            zero_key_material: Timer::new(),
            persistent_keepalive: Timer::new(),
            handshake_attempts: AtomicU32::new(0),
            max_handshake_attempts: AtomicU32::new(0),
            need_another_keepalive: AtomicBool::new(false),
            sent_last_minute_handshake: AtomicBool::new(false),
        }
    }
}

/// Go's `chan *QueueOutboundElementsContainer` with a `len()`.
pub struct StagedQueue {
    pub elems: Mutex<std::collections::VecDeque<crate::device::QueueOutboundElementsContainer>>,
    pub capacity: usize,
}

impl StagedQueue {
    pub fn new(capacity: usize) -> StagedQueue {
        StagedQueue { elems: Mutex::new(std::collections::VecDeque::with_capacity(capacity)), capacity }
    }
    pub fn len(&self) -> usize {
        self.elems.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct Peer {
    pub is_running: AtomicBool,
    pub keypairs: Mutex<Keypairs>,
    pub handshake: Arc<Mutex<Handshake>>,
    pub device: Weak<crate::device::Device>,
    /// `peer.txBytes` / `peer.rxBytes`
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    /// `peer.lastHandshakeNano`
    pub last_handshake_nano: AtomicI64,

    /// `peer.endpoint`
    pub endpoint: Mutex<PeerEndpoint>,

    /// `peer.timers`
    pub timers: PeerTimers,

    /// `peer.queue.staged` / `peer.queue.outbound` / `peer.queue.inbound`
    pub staged: StagedQueue,
    pub outbound: Channel<Option<crate::device::QueueOutboundElementsContainer>>,
    pub inbound: Channel<Option<crate::device::QueueInboundElementsContainer>>,

    pub cookie_generator: CookieGenerator,
    pub persistent_keepalive_interval: AtomicUintRange,
    pub udp_window: AtomicU32,

    /// `peer.state` mutex protecting Start/Stop, plus `peer.stopping`.
    pub state: Mutex<()>,
    pub stopping: crate::queue::WaitGroup,

    /// Identity: `pk` and the id used by `allowedips`.
    pub public_key: NoisePublicKey,
    pub id: u64,

    /// Rust-only: `Weak<Peer>` for the timer callbacks (`self_weak`).
    pub self_weak: Mutex<Option<Weak<Peer>>>,
}

impl Peer {
    /// `device.NewPeer(pk)` — the peer is created by the device, which owns the
    /// `Arc`; all queue sizes come from `queueconstants_android.go`.
    pub fn new(device: Weak<crate::device::Device>, public_key: NoisePublicKey, id: u64) -> Peer {
        let cookie_generator = CookieGenerator::default();
        cookie_generator.init(&public_key);
        Peer {
            is_running: AtomicBool::new(false),
            keypairs: Mutex::new(Keypairs::default()),
            handshake: Arc::new(Mutex::new(Handshake::new())),
            device,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake_nano: AtomicI64::new(0),
            endpoint: Mutex::new(PeerEndpoint { val: None, clear_src_on_tx: false, disable_roaming: false }),
            timers: PeerTimers::default(),
            staged: StagedQueue::new(crate::queue::QUEUE_STAGED_SIZE),
            outbound: Channel::new(crate::queue::QUEUE_OUTBOUND_SIZE),
            inbound: Channel::new(crate::queue::QUEUE_INBOUND_SIZE),
            cookie_generator,
            persistent_keepalive_interval: AtomicUintRange::default(),
            udp_window: AtomicU32::new(DEFAULT_UDP_WINDOW),
            state: Mutex::new(()),
            stopping: crate::queue::WaitGroup::new(),
            public_key,
            id,
            self_weak: Mutex::new(None),
        }
    }

    pub fn device(&self) -> Arc<crate::device::Device> {
        self.device.upgrade().expect("peer used after device was dropped")
    }

    pub fn try_device(&self) -> Option<Arc<crate::device::Device>> {
        self.device.upgrade()
    }

    /// Upgrade helper used by the timer callbacks (`timers.go` passes `peer`).
    pub fn arc_for_timers(&self) -> Arc<Peer> {
        self.arc()
    }

    pub fn arc(&self) -> Arc<Peer> {
        self.self_weak.lock().unwrap().as_ref().expect("peer weak not set").upgrade().expect("peer dropped")
    }

    /// `func (peer *Peer) String()` — `peer(abcd…wxyz)` from the remote key.
    pub fn name(&self) -> String {
        let src = self.handshake.lock().unwrap().remote_static.0;
        let b64 = crate::uapi::base64_encode(&src);
        format!("peer({}…{})", &b64[..4], &b64[39..43])
    }

    // -- packet queues (send.go / receive.go entry points) -----------------

    pub fn send_keepalive(&self) {
        crate::send::send_keepalive(&self.arc());
    }

    pub fn send_handshake_initiation(&self, is_retry: bool) {
        let _ = crate::send::send_handshake_initiation(&self.arc(), is_retry);
    }

    pub fn send_handshake_response(&self) {
        let device = self.device();
        let _ = crate::send::send_handshake_response(&device, &self.arc());
    }

    pub fn stage_packets(&self, c: crate::device::QueueOutboundElementsContainer) {
        crate::send::stage_packets(&self.arc(), c);
    }

    pub fn send_staged_packets(&self) {
        crate::send::send_staged_packets(&self.arc());
    }

    pub fn flush_staged_packets(&self) {
        crate::send::flush_staged_packets(&self.arc());
    }

    /// `func (peer *Peer) randomTrailer(packetSize int) int`
    pub fn random_trailer(&self, packet_size: usize) -> usize {
        let device = self.device();
        if !device.random_trailers.load(Ordering::Relaxed) {
            return 0;
        }
        let udp_window = self.udp_window.load(Ordering::Relaxed) as usize;
        if udp_window < packet_size {
            return 0;
        }
        crate::rand::u32() as usize % (udp_window - packet_size)
    }

    /// `func (peer *Peer) SendBuffers(buffers [][]byte) error`
    pub fn send_buffers(&self, buffers: &[&[u8]]) -> Result<(), String> {
        let device = self.device();
        if device.is_closed() {
            return Ok(());
        }
        let endpoint = {
            let mut ep = self.endpoint.lock().unwrap();
            let val = match ep.val {
                Some(v) => v,
                None => return Err("no known endpoint for peer".into()),
            };
            ep.clear_src_on_tx = false;
            val
        };
        {
            let guard = device.net.bind.read().unwrap();
            let bind = guard.as_ref().ok_or("no bind")?;
            let mut total = 0u64;
            for b in buffers {
                bind.send(b, endpoint).map_err(|e| e.to_string())?;
                total += b.len() as u64;
            }
            self.tx_bytes.fetch_add(total, Ordering::Relaxed);
        }
        Ok(())
    }

    // -- endpoint ---------------------------------------------------------

    /// `(peer *Peer) SetEndpointFromPacket(endpoint)`
    pub fn set_endpoint_from_packet(&self, endpoint: SocketAddr) {
        let mut ep = self.endpoint.lock().unwrap();
        if ep.disable_roaming {
            return;
        }
        if ep.val != Some(endpoint) {
            self.udp_window.store(DEFAULT_UDP_WINDOW, Ordering::Relaxed);
        }
        ep.clear_src_on_tx = false;
        ep.val = Some(endpoint);
    }

    /// `(peer *Peer) markEndpointSrcForClearing()`
    pub fn mark_endpoint_src_for_clearing(&self) {
        let mut ep = self.endpoint.lock().unwrap();
        if ep.val.is_none() {
            return;
        }
        ep.clear_src_on_tx = true;
    }

    // -- lifecycle --------------------------------------------------------

    /// `(peer *Peer) Start()`
    pub fn start(&self) {
        let device = match self.try_device() {
            Some(d) => d,
            None => return,
        };
        if device.is_closed() {
            return;
        }
        let _state = self.state.lock().unwrap();
        if self.is_running.load(Ordering::Relaxed) {
            return;
        }
        device.log_verbosef(&format!("{} - Starting", self.name()));

        self.stopping.wait();
        self.stopping.add(2);

        {
            let mut hs = self.handshake.lock().unwrap();
            hs.last_sent_handshake = Some(Instant::now() - (device.rekey_min_timeout() + Duration::from_secs(1)));
        }

        self.timers_start();

        // Drain anything the previous run left behind.
        crate::receive::flush_inbound_queue(&device, &self.arc());
        crate::send::flush_outbound_queue(&device, &self.arc());

        let peer = self.arc();
        let dev = device.clone();
        let p = peer.clone();
        if let Ok(h) = std::thread::Builder::new().name("awg-sender".into()).spawn(move || {
            crate::send::routine_sequential_sender(p);
        }) {
            let _ = h;
        }
        let p = peer.clone();
        let dev2 = dev.clone();
        if let Ok(h) = std::thread::Builder::new().name("awg-receiver".into()).spawn(move || {
            crate::receive::routine_sequential_receiver(dev2, p);
        }) {
            let _ = h;
        }

        self.is_running.store(true, Ordering::Relaxed);
    }

    /// `(peer *Peer) Stop()`
    pub fn stop(&self) {
        let _state = self.state.lock().unwrap();
        if !self.is_running.swap(false, Ordering::Relaxed) {
            return;
        }
        if let Some(device) = self.try_device() {
            device.log_verbosef(&format!("{} - Stopping", self.name()));
        }
        self.timers_stop();
        // Signal RoutineSequentialSender / RoutineSequentialReceiver to exit.
        self.inbound.send(None);
        self.outbound.send(None);
        self.stopping.wait();
        self.zero_and_flush_all();
    }

    // -- key material -----------------------------------------------------

    /// `(peer *Peer) ZeroAndFlushAll()`
    pub fn zero_and_flush_all(&self) {
        let device = match self.try_device() {
            Some(d) => d,
            None => return,
        };
        {
            let mut kp = self.keypairs.lock().unwrap();
            if let Some(prev) = kp.previous.clone() {
                device.delete_keypair(&prev);
            }
            if let Some(cur) = kp.current.clone() {
                device.delete_keypair(&cur);
            }
            if let Some(next) = kp.next.clone() {
                device.delete_keypair(&next);
            }
            kp.previous = None;
            kp.current = None;
            kp.next = None;
        }
        {
            let mut hs = self.handshake.lock().unwrap();
            device.index_table.delete(hs.local_index);
            hs.clear();
        }
        self.flush_staged_packets();
    }

    /// `(peer *Peer) ExpireCurrentKeypairs()`
    pub fn expire_current_keypairs(&self) {
        let device = match self.try_device() {
            Some(d) => d,
            None => return,
        };
        {
            let mut hs = self.handshake.lock().unwrap();
            device.index_table.delete(hs.local_index);
            hs.clear();
            hs.last_sent_handshake = Some(Instant::now() - (device.rekey_min_timeout() + Duration::from_secs(1)));
        }
        let kp = self.keypairs.lock().unwrap();
        if let Some(cur) = &kp.current {
            cur.send_nonce.store(crate::constants::REJECT_AFTER_MESSAGES, Ordering::Relaxed);
        }
        if let Some(next) = &kp.next {
            next.send_nonce.store(crate::constants::REJECT_AFTER_MESSAGES, Ordering::Relaxed);
        }
    }

    /// `(peer *Peer) BeginSymmetricSession()` — implemented on `Device`.
    pub fn begin_symmetric_session(&self) -> Result<(), String> {
        self.device().begin_symmetric_session(&self.arc())
    }

    /// `(peer *Peer) ReceivedWithKeypair(receivedKeypair) bool`
    pub fn received_with_keypair(&self, received: &Arc<Keypair>) -> bool {
        let mut kp = self.keypairs.lock().unwrap();
        match &kp.next {
            Some(next) if Arc::ptr_eq(next, received) => {}
            _ => return false,
        }
        let old = kp.previous.take();
        kp.previous = kp.current.take();
        kp.current = kp.next.take();
        if let Some(device) = self.try_device() {
            if let Some(o) = old {
                device.delete_keypair(&o);
            }
        }
        true
    }

    // -- timers ----------------------------------------------------------

    pub fn timers_active(&self) -> bool {
        match self.try_device() {
            Some(d) => self.is_running.load(Ordering::Relaxed) && d.is_up(),
            None => false,
        }
    }

    pub fn timers_init(&self) {
        self.timers.retransmit_handshake.attach(self.weak(), expired_retransmit_handshake);
        self.timers.send_keepalive.attach(self.weak(), expired_send_keepalive);
        self.timers.new_handshake.attach(self.weak(), expired_new_handshake);
        self.timers.zero_key_material.attach(self.weak(), expired_zero_key_material);
        self.timers.persistent_keepalive.attach(self.weak(), expired_persistent_keepalive);
    }

    pub fn timers_start(&self) {
        self.timers.handshake_attempts.store(0, Ordering::Relaxed);
        if let Some(d) = self.try_device() {
            self.timers.max_handshake_attempts.store(d.max_handshake_attemps(), Ordering::Relaxed);
        }
        self.timers.sent_last_minute_handshake.store(false, Ordering::Relaxed);
        self.timers.need_another_keepalive.store(false, Ordering::Relaxed);
    }

    pub fn timers_stop(&self) {
        self.timers.retransmit_handshake.del_sync();
        self.timers.send_keepalive.del_sync();
        self.timers.new_handshake.del_sync();
        self.timers.zero_key_material.del_sync();
        self.timers.persistent_keepalive.del_sync();
    }

    /// `timersDataSent()`
    pub fn timers_data_sent(&self) {
        if self.timers_active() && !self.timers.new_handshake.is_pending() {
            let jitter = Duration::from_millis(crate::rand::fastrandn(crate::constants::REKEY_TIMEOUT_JITTER_MAX_MS) as u64);
            self.timers.new_handshake.mod_(self.new_handshake_timeout() + jitter);
        }
    }

    /// `timersDataReceived()`
    pub fn timers_data_received(&self) {
        if self.timers_active() {
            if !self.timers.send_keepalive.is_pending() {
                self.timers.send_keepalive.mod_(self.send_keepalive_timeout());
            } else {
                self.timers.need_another_keepalive.store(true, Ordering::Relaxed);
            }
        }
    }

    /// `timersAnyAuthenticatedPacketSent()`
    pub fn timers_any_authenticated_packet_sent(&self) {
        if self.timers_active() {
            self.timers.send_keepalive.del();
        }
    }

    /// `timersAnyAuthenticatedPacketReceived()`
    pub fn timers_any_authenticated_packet_received(&self) {
        if self.timers_active() {
            self.timers.new_handshake.del();
        }
    }

    /// `timersHandshakeInitiated()`
    pub fn timers_handshake_initiated(&self) {
        if self.timers_active() {
            let jitter = Duration::from_millis(crate::rand::fastrandn(crate::constants::REKEY_TIMEOUT_JITTER_MAX_MS) as u64);
            self.timers.retransmit_handshake.mod_(self.retransmit_handshake_timeout() + jitter);
        }
    }

    /// `timersHandshakeComplete()`
    pub fn timers_handshake_complete(&self) {
        if self.timers_active() {
            self.timers.retransmit_handshake.del();
        }
        self.timers.handshake_attempts.store(0, Ordering::Relaxed);
        if let Some(d) = self.try_device() {
            self.timers.max_handshake_attempts.store(d.max_handshake_attemps(), Ordering::Relaxed);
        }
        self.timers.sent_last_minute_handshake.store(false, Ordering::Relaxed);
        self.last_handshake_nano.store(now_unix_nanos(), Ordering::Relaxed);
    }

    /// `timersSessionDerived()`
    pub fn timers_session_derived(&self) {
        if self.timers_active() {
            if let Some(d) = self.try_device() {
                self.timers.zero_key_material.mod_(d.keychain_expire_time() * 3);
            }
        }
    }

    /// `timersAnyAuthenticatedPacketTraversal()`
    pub fn timers_any_authenticated_packet_traversal(&self) {
        let keepalive = self.persistent_keepalive_interval.load();
        if !keepalive.is_zero() && self.timers_active() {
            self.timers.persistent_keepalive.mod_(Duration::from_secs(keepalive.pick_one() as u64));
        }
    }

    pub fn retransmit_handshake_timeout(&self) -> Duration {
        let t = self.device().timings.rekey_timeout_sec.load();
        if t.is_zero() {
            crate::constants::REKEY_TIMEOUT
        } else {
            Duration::from_secs(t.pick_one() as u64)
        }
    }

    pub fn send_keepalive_timeout(&self) -> Duration {
        let t = self.device().timings.keepalive_timeout_sec.load();
        if t.is_zero() {
            crate::constants::KEEPALIVE_TIMEOUT
        } else {
            Duration::from_secs(t.pick_one() as u64)
        }
    }

    pub fn new_handshake_timeout(&self) -> Duration {
        let dev = self.device();
        let mut keepalive = crate::constants::KEEPALIVE_TIMEOUT;
        let mut rekey = crate::constants::REKEY_TIMEOUT;
        let t = dev.timings.keepalive_timeout_sec.load();
        if !t.is_zero() {
            keepalive = Duration::from_secs(t.hi() as u64);
        }
        let t = dev.timings.rekey_timeout_sec.load();
        if !t.is_zero() {
            rekey = Duration::from_secs(t.pick_one() as u64);
        }
        keepalive + rekey
    }

    pub fn handshake_attempts(&self) -> u32 {
        self.timers.handshake_attempts.load(Ordering::Relaxed)
    }
    pub fn add_handshake_attempt(&self) {
        self.timers.handshake_attempts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn max_handshake_attempts(&self) -> u32 {
        self.timers.max_handshake_attempts.load(Ordering::Relaxed)
    }
    pub fn need_another_keepalive(&self) -> bool {
        self.timers.need_another_keepalive.load(Ordering::Relaxed)
    }
    pub fn set_need_another_keepalive(&self, v: bool) {
        self.timers.need_another_keepalive.store(v, Ordering::Relaxed);
    }

    pub fn weak(&self) -> Weak<Peer> {
        self.self_weak.lock().unwrap().clone().expect("peer weak not set")
    }

    /// `timestamps` for `ipc_get`.
    pub fn last_handshake_secs(&self) -> (i64, i64) {
        let nano = self.last_handshake_nano.load(Ordering::Relaxed);
        (nano / 1_000_000_000, nano % 1_000_000_000)
    }
}

impl core::fmt::Display for Peer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.name())
    }
}

/// `now_unix_nanos()` helper matching Go's `time.Now().UnixNano()`.
pub fn now_unix_nanos() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}
