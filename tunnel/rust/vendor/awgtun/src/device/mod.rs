// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod allowed_ips;
pub mod api;
// Public so the embedder can assert the behaviour its teardown depends on;
// the engine's own test harness needs dev-dependencies the vendored copy does
// not carry.
pub mod dev_lock;
pub mod drop_privileges;
// Batched UDP receive; see the module docs for why GSO is not used.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod udp_batch;
// Connected sends and MSG_ZEROCOPY; see the module docs for when each is used.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod zerocopy;
#[cfg(test)]
mod integration_tests;
pub mod peer;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "kqueue.rs"]
pub mod poll;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "epoll.rs"]
pub mod poll;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "tun_darwin.rs"]
pub mod tun;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "tun_linux.rs"]
pub mod tun;

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;

use crate::amnezia::{Amnezia3Config, FastRandom, RandomSource as _, U32Range};
use crate::noise::errors::WireGuardError;
use crate::noise::handshake::parse_handshake_anon;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::{Packet, Tunn, TunnResult};
use crate::noise::{PacketClassifier, COOKIE_REPLY_SZ, TRANSPORT_HEADER_SZ};
use crate::x25519;
use allowed_ips::AllowedIps;
use parking_lot::Mutex;
use peer::{AllowedIP, Peer};
use poll::{EventPoll, EventRef, WaitResult};
use socket2::{Domain, Protocol, Type};
use tun::TunSocket;

use dev_lock::{Lock, LockReadGuard};

const HANDSHAKE_RATE_LIMIT: u64 = 100; // The number of handshakes per second we can tolerate before using cookies

const MAX_UDP_SIZE: usize = (1 << 16) - 1;
const MAX_ITR: usize = 100; // Number of packets to handle per handler call

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    IoError(#[from] io::Error),
    #[error("{0}")]
    Socket(io::Error),
    #[error("{0}")]
    Bind(String),
    #[error("{0}")]
    FCntl(io::Error),
    #[error("{0}")]
    EventQueue(io::Error),
    #[error("{0}")]
    IOCtl(io::Error),
    #[error("{0}")]
    Connect(String),
    #[error("{0}")]
    SetSockOpt(String),
    #[error("Invalid tunnel name")]
    InvalidTunnelName,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    #[error("{0}")]
    GetSockOpt(io::Error),
    #[error("{0}")]
    GetSockName(String),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[error("{0}")]
    Timer(io::Error),
    #[error("iface read: {0}")]
    IfaceRead(io::Error),
    #[error("{0}")]
    DropPrivileges(String),
    #[error("API socket error: {0}")]
    ApiSocket(io::Error),
}

// What the event loop should do after a handler returns
enum Action {
    Continue, // Continue the loop
    Yield,    // Yield the read lock and acquire it again
    Exit,     // Stop the loop
}

// Event handler function
type Handler = Box<dyn Fn(&mut LockReadGuard<Device>, &mut ThreadData) -> Action + Send + Sync>;

pub struct DeviceHandle {
    device: Arc<Lock<Device>>, // The interface this handle owns
    threads: Vec<JoinHandle<()>>,
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceConfig {
    pub n_threads: usize,
    pub use_connected_socket: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub use_multi_queue: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub uapi_fd: i32,
    /// MTU reported to the protocol layer. `None` reads it from the interface,
    /// which only works when the name resolves; a `VpnService` fd does not, so
    /// the Android embedder passes the value it configured on the builder.
    pub mtu: Option<usize>,
    /// Skip the wg-quick unix socket at `/var/run/wireguard`.
    ///
    /// Android configures the device through the JNI `apply_uapi` path and
    /// cannot create that directory, so the socket is pointless there. This is
    /// a config field rather than a `target_os` gate so that the Android code
    /// path is exercised by the host tests as well.
    pub skip_api_socket: bool,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        DeviceConfig {
            n_threads: 4,
            use_connected_socket: true,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            use_multi_queue: true,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            uapi_fd: -1,
            mtu: None,
            skip_api_socket: cfg!(target_os = "android"),
        }
    }
}

pub struct Device {
    key_pair: Option<(x25519::StaticSecret, x25519::PublicKey)>,
    queue: Arc<EventPoll<Handler>>,

    listen_port: u16,
    fwmark: Option<u32>,

    iface: Arc<TunSocket>,
    udp4: Option<socket2::Socket>,
    udp6: Option<socket2::Socket>,

    yield_notice: Option<EventRef>,
    exit_notice: Option<EventRef>,

    peers: HashMap<x25519::PublicKey, Arc<Mutex<Peer>>>,
    peers_by_ip: AllowedIps<Arc<Mutex<Peer>>>,
    peers_by_idx: HashMap<u32, Arc<Mutex<Peer>>>,
    next_index: IndexLfsr,

    config: DeviceConfig,

    /// AmneziaWG parameters for this interface. Device-scoped, as in
    /// amneziawg-go: every peer's `Tunn` is built from it, and inbound
    /// datagrams are classified with it before the peer is known.
    amnezia: Amnezia3Config,

    cleanup_paths: Vec<String>,

    mtu: AtomicUsize,

    rate_limiter: Option<Arc<RateLimiter>>,

    #[cfg(any(target_os = "linux", target_os = "android"))]
    uapi_fd: i32,
}

struct ThreadData {
    iface: Arc<TunSocket>,
    src_buf: [u8; MAX_UDP_SIZE],
    dst_buf: [u8; MAX_UDP_SIZE],
    /// One datagram per slot, filled by a single `recvmmsg`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    batch: Box<[[u8; udp_batch::SLOT]]>,
    /// Whether the batched syscall works on this platform. Probed on the first
    /// receive and latched, since a refusal does not become an acceptance.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    udp_mode: udp_batch::Mode,
    /// The `recvmmsg` argument arrays, allocated once and reused.
    ///
    /// Rebuilt per call, they came to about 6.5 KiB of structures for a batch
    /// that usually returns nothing — see [`udp_batch::RecvBatch`].
    #[cfg(any(target_os = "linux", target_os = "android"))]
    recv_batch: Box<udp_batch::RecvBatch>,
}

impl DeviceHandle {
    pub fn new(name: &str, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        let n_threads = config.n_threads;
        let mut wg_interface = Device::new(name, config)?;
        wg_interface.open_listen_socket(0)?; // Start listening on a random port

        let interface_lock = Arc::new(Lock::new(wg_interface));

        let mut threads = vec![];

        for i in 0..n_threads {
            threads.push({
                let dev = Arc::clone(&interface_lock);
                thread::spawn(move || DeviceHandle::event_loop(i, &dev))
            });
        }

        Ok(DeviceHandle {
            device: interface_lock,
            threads,
        })
    }

    pub fn wait(&mut self) {
        while let Some(thread) = self.threads.pop() {
            thread.join().unwrap();
        }
    }

    /// Android: mutate the device under the write lock the event loop honours.
    ///
    /// The worker threads hold read locks while they process events, so a
    /// configuration change goes through `try_writeable`: it asks them to
    /// yield, applies the change, and lets them resume.
    pub fn with_device_mut<R>(&self, f: impl FnOnce(&mut Device) -> R) -> R {
        // The workers hold a read lock for as long as they are parked in
        // `epoll_wait`, and the upgrade below needs them to let go of it.
        // Nothing releases it on their behalf: a parked worker only wakes on an
        // event, and the yield notification is that event. This call therefore
        // has to run *inside* the preparation step, where the writer intent is
        // already set and no worker can slip back in as a reader - exactly the
        // shape the UAPI path in `api.rs` uses. Without it the upgrade waits for
        // guards nobody is going to drop, which is a teardown that never
        // returns: `awgTurnOff` never finishes, so the service is never stopped
        // and the switch never sees a new state.
        self.device
            .read()
            .try_writeable(
                // This is the whole point: the workers hold a read lock while
                // they are parked in `epoll_wait`, and they only let go when
                // told to yield. Without this signal the upgrade below waits
                // for guards that nobody is going to drop.
                |device| device.trigger_yield(),
                |device| {
                    device.cancel_yield();
                    f(device)
                },
            )
            .expect("device is shutting down")
    }

    /// How many worker threads this handle started and that have not been
    /// joined. Test-support: a teardown test needs to know the workers exist,
    /// because a teardown of a device with no workers cannot deadlock and would
    /// therefore pass without proving anything.
    pub fn worker_count(&self) -> usize {
        self.threads.len()
    }

    /// Whether a writer currently holds or has asked for the device. Test
    /// support for the same reason.
    pub fn is_writer_pending(&self) -> bool {
        self.device.writer_pending()
    }

    /// Android: read-only access to the device.
    pub fn with_device<R>(&self, f: impl FnOnce(&Device) -> R) -> R {
        let guard = self.device.read();
        f(&guard)
    }

    /// Android: stop the workers and release the tun fd, then wait for them.
    ///
    /// This is the whole teardown. It has to run before the caller stops the
    /// `VpnService`: the kernel keeps the interface (and the status-bar key)
    /// alive while the tun fd is open, and the fd is only released here.
    pub fn shutdown(&mut self) {
        // Two stages, and the order matters. `stop` only signals the workers
        // and drops the sockets; the tun descriptor stays open until they are
        // joined, because they are still polling it. Closing it first would
        // both race the epoll set and leave `join` waiting on threads that
        // cannot wake up, which is exactly a hang on the caller's thread.
        self.with_device_mut(|d| d.stop());
        while let Some(thread) = self.threads.pop() {
            let _ = thread.join();
        }
        self.with_device_mut(|d| d.close_tun());
    }

    fn event_loop(_i: usize, device: &Lock<Device>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mut thread_local = ThreadData {
            src_buf: [0u8; MAX_UDP_SIZE],
            dst_buf: [0u8; MAX_UDP_SIZE],
            batch: udp_batch::new_slots(),
            udp_mode: udp_batch::Mode::new(),
            recv_batch: udp_batch::RecvBatch::new(),
            iface: if _i == 0 || !device.read().config.use_multi_queue {
                // For the first thread use the original iface
                Arc::clone(&device.read().iface)
            } else {
                // For for the rest create a new iface queue
                let iface_local = Arc::new(
                    TunSocket::new(&device.read().iface.name().unwrap())
                        .unwrap()
                        .set_non_blocking()
                        .unwrap(),
                );

                device
                    .read()
                    .register_iface_handler(Arc::clone(&iface_local))
                    .ok();

                iface_local
            },
        };

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let mut thread_local = ThreadData {
            src_buf: [0u8; MAX_UDP_SIZE],
            dst_buf: [0u8; MAX_UDP_SIZE],
            // The batched receive lives behind the Linux/Android cfg; the
            // fields stay so the struct has one definition, and nothing reads
            // them on the other platforms.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            batch: udp_batch::new_slots(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            udp_mode: udp_batch::Mode::new(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            recv_batch: udp_batch::RecvBatch::new(),
            iface: Arc::clone(&device.read().iface),
        };

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let uapi_fd = -1;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let uapi_fd = device.read().uapi_fd;

        loop {
            // The event loop keeps a read lock on the device, because we assume write access is rarely needed
            let mut device_lock = device.read();
            let queue = Arc::clone(&device_lock.queue);

            loop {
                match queue.wait() {
                    WaitResult::Ok(handler) => {
                        let action = (*handler)(&mut device_lock, &mut thread_local);
                        match action {
                            Action::Continue => {}
                            Action::Yield => break,
                            Action::Exit => {
                                device_lock.trigger_exit();
                                return;
                            }
                        }
                    }
                    WaitResult::EoF(handler) => {
                        if uapi_fd >= 0 && uapi_fd == handler.fd() {
                            device_lock.trigger_exit();
                            return;
                        }
                        handler.cancel();
                    }
                    WaitResult::Error(e) => tracing::error!(message = "Poll error", error = ?e),
                }
            }
        }
    }
}

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        // Best effort, and never a lock that can block: this runs on the JNI
        // thread after `shutdown`, when the workers may already be gone.
        if let Some(guard) = self.device.try_read() {
            guard.trigger_exit();
            for path in &guard.cleanup_paths {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

impl Device {
    fn next_index(&mut self) -> u32 {
        self.next_index.next()
    }

    fn remove_peer(&mut self, pub_key: &x25519::PublicKey) {
        if let Some(peer) = self.peers.remove(pub_key) {
            // Found a peer to remove, now purge all references to it:
            {
                let p = peer.lock();
                p.shutdown_endpoint(); // close open udp socket and free the closure
                self.peers_by_idx.remove(&p.index());
            }
            self.peers_by_ip
                .remove(&|p: &Arc<Mutex<Peer>>| Arc::ptr_eq(&peer, p));

            tracing::info!("Peer removed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_peer(
        &mut self,
        pub_key: x25519::PublicKey,
        remove: bool,
        _replace_ips: bool,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        keepalive: Option<u16>,
        keepalive_range: Option<U32Range>,
        preshared_key: Option<[u8; 32]>,
    ) {
        if remove {
            // Completely remove a peer
            return self.remove_peer(&pub_key);
        }

        // Update an existing peer
        if self.peers.contains_key(&pub_key) {
            // We already have a peer, we need to merge the existing config into the newly created one
            panic!("Modifying existing peers is not yet supported. Remove and add again instead.");
        }

        let next_index = self.next_index();
        let device_key_pair = self
            .key_pair
            .as_ref()
            .expect("Private key must be set first");

        // `persistent_keepalive_interval` is a peer key upstream, so an AWG 3.0
        // range form overrides just that field of the device config. The timers
        // give the range precedence over the fixed interval.
        let mut amnezia = self.peer_amnezia_config();
        if let Some(range) = keepalive_range {
            amnezia.timing_ranges.persistent_keepalive = range;
        }

        let tunn = match Tunn::new_with_amnezia3(
            device_key_pair.0.clone(),
            pub_key,
            preshared_key,
            keepalive,
            next_index,
            None,
            amnezia,
        ) {
            Ok(tunn) => tunn,
            Err(e) => {
                // The config was validated when it was set, so this is
                // unreachable in practice; refuse the peer rather than panic.
                tracing::error!(message = "Invalid AmneziaWG configuration", error = ?e);
                return;
            }
        };

        let peer = Peer::new(
            tunn,
            next_index,
            endpoint,
            allowed_ips,
            preshared_key,
            keepalive_range,
        );

        let peer = Arc::new(Mutex::new(peer));
        self.peers.insert(pub_key, Arc::clone(&peer));
        self.peers_by_idx.insert(next_index, Arc::clone(&peer));

        for AllowedIP { addr, cidr } in allowed_ips {
            self.peers_by_ip
                .insert(*addr, *cidr as _, Arc::clone(&peer));
        }

        tracing::info!("Peer added");
    }

    /// Adopt a new device-scoped AmneziaWG configuration.
    ///
    /// A `Tunn` captures its configuration at construction, so a device-level
    /// change has to be pushed into every existing peer, or the two halves of
    /// the device disagree: inbound datagrams would be classified with the new
    /// parameters while the peers still send with the old ones. amneziawg-go
    /// needs no equivalent step because its peers read the device config live.
    ///
    /// Rebuilding resets sessions, which is not a loss: the parameters that
    /// changed define the wire format, so any in-flight session was already
    /// unusable by the peer that prompted the change.
    pub(crate) fn set_amnezia_config(&mut self, amnezia: Amnezia3Config) {
        if self.amnezia == amnezia {
            return;
        }
        self.amnezia = amnezia;

        let base = self.peer_amnezia_config();
        let private_key = match self.key_pair.as_ref() {
            Some((private_key, _)) => private_key.clone(),
            // No key yet, so no peers either; they will be built from the new
            // config when it is set.
            None => return,
        };

        let peers: Vec<_> = self
            .peers
            .iter()
            .map(|(pub_key, peer)| (*pub_key, Arc::clone(peer)))
            .collect();

        for (pub_key, peer) in peers {
            let mut p = peer.lock();

            let mut config = base.clone();
            // Reapply the peer's own `persistent_keepalive_interval` range,
            // which overrides that one field of the device config.
            let keepalive_range = p.keepalive_range();
            if let Some(range) = keepalive_range {
                config.timing_ranges.persistent_keepalive = range;
            }
            // The fixed interval and the range are mutually exclusive at
            // configuration time; reading the armed interval back would turn a
            // range into a constant.
            let keepalive = match keepalive_range {
                Some(_) => None,
                None => p.persistent_keepalive(),
            };

            let index = self.next_index();
            let tunn = match Tunn::new_with_amnezia3(
                private_key.clone(),
                pub_key,
                p.preshared_key().copied(),
                keepalive,
                index,
                None,
                config,
            ) {
                Ok(tunn) => tunn,
                Err(e) => {
                    // The config was validated before it got here, so this is
                    // unreachable in practice. Leave the peer on its old tunnel
                    // rather than drop it.
                    tracing::error!(message = "Invalid AmneziaWG configuration", error = ?e);
                    continue;
                }
            };

            self.peers_by_idx.remove(&p.index());
            p.set_tunnel(tunn, index);
            drop(p);
            self.peers_by_idx.insert(index, peer);
        }

        tracing::info!("AmneziaWG configuration updated, peers rebuilt");
    }

    /// The device's AmneziaWG config as a peer's `Tunn` should see it.
    ///
    /// `Amnezia3Config::mtu` exists only because `Tunn` has no concept of an
    /// MTU; a device does, and it is authoritative, so the live interface MTU
    /// always wins here. The `mtu` config key is still accepted for the
    /// surfaces that have no interface (FFI, JNI).
    fn peer_amnezia_config(&self) -> Amnezia3Config {
        let mut amnezia = self.amnezia.clone();
        amnezia.mtu = self.mtu.load(Ordering::Relaxed) as u32;
        amnezia
    }

    pub fn new(name: &str, config: DeviceConfig) -> Result<Device, Error> {
        let poll = EventPoll::<Handler>::new()?;

        // Create a tunnel device
        let mut tun = TunSocket::new(name)?;
        if let Some(mtu) = config.mtu {
            tun.set_mtu(mtu);
        }
        let iface = Arc::new(tun.set_non_blocking()?);
        let mtu = iface.mtu()?;

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let uapi_fd = -1;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let uapi_fd = config.uapi_fd;

        let mut device = Device {
            queue: Arc::new(poll),
            iface,
            config,
            exit_notice: Default::default(),
            yield_notice: Default::default(),
            fwmark: Default::default(),
            key_pair: Default::default(),
            listen_port: Default::default(),
            next_index: Default::default(),
            peers: Default::default(),
            peers_by_idx: Default::default(),
            peers_by_ip: AllowedIps::new(),
            udp4: Default::default(),
            udp6: Default::default(),
            amnezia: Amnezia3Config::default(),
            cleanup_paths: Default::default(),
            mtu: AtomicUsize::new(mtu),
            rate_limiter: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            uapi_fd,
        };

        if uapi_fd >= 0 {
            device.register_api_fd(uapi_fd)?;
        } else {
            device.register_api_handler()?;
        }
        device.register_iface_handler(Arc::clone(&device.iface))?;
        device.register_notifiers()?;
        device.register_timers()?;

        #[cfg(target_os = "macos")]
        {
            // Only for macOS write the actual socket name into WG_TUN_NAME_FILE
            if let Ok(name_file) = std::env::var("WG_TUN_NAME_FILE") {
                if name == "utun" {
                    std::fs::write(&name_file, device.iface.name().unwrap().as_bytes()).unwrap();
                    device.cleanup_paths.push(name_file);
                }
            }
        }

        Ok(device)
    }

    /// Android: stop the device and release its resources.
    ///
    /// Without this the embedder only ever dropped the `Device`, and the TUN
    /// fd stayed open: the kernel then keeps the `VpnService` interface - and
    /// the VPN key in the status bar - alive for as long as the process lives.
    /// Signalling the event loop first makes the worker threads leave, then
    /// the TUN socket and the UDP sockets are dropped, which is what actually
    /// closes the descriptors.
    /// Ask the worker threads to exit and release everything except the tun
    /// descriptor.
    ///
    /// The descriptor is deliberately left open: the workers are still polling
    /// it, and `DeviceHandle::shutdown` closes it once they are joined. Use
    /// `close_tun` for that.
    pub fn stop(&mut self) {
        if let Some(notice) = self.exit_notice.as_ref() {
            self.queue.trigger_notification(notice);
        }
        // Dropping the sockets unblocks the workers that are waiting on them.
        self.udp4 = None;
        self.udp6 = None;
        self.peers.clear();
        self.peers_by_idx.clear();
        self.peers_by_ip.clear();
    }

    /// Release the tun descriptor, which takes Android's interface - and the
    /// status-bar key with it - down.
    ///
    /// Only valid once the workers have exited: they read and poll it.
    pub fn close_tun(&mut self) {
        // The device shares `iface` with the event loop through an `Arc`, so
        // waiting for the final `Drop` would postpone the close to whenever the
        // last reference happens to go away. Closing it here is what makes the
        // kernel drop the interface deterministically.
        self.iface.close_once();
    }

    /// Android: bind the UDP sockets so the embedder can `protect()` them.
    ///
    /// `Device::new` does this itself; this entry point exists because the JNI
    /// bridge needs the fds before it starts the event loop.
    pub fn open_udp_sockets(&mut self) -> Result<(), Error> {
        self.open_listen_socket(0)
    }

    /// Android: set the socket mark (`SO_MARK`) instead of `protect()`.
    pub fn set_mark(&mut self, mark: u32) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.set_fwmark(mark)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = mark;
            Ok(())
        }
    }

    /// Android: the UAPI `get=1` body, without a socket in the middle.
    ///
    /// The backend polls this for handshake status; `api_get` writes the same
    /// text to a socket, so both views stay in sync.
    pub fn uapi_get(&self) -> String {
        let mut out = Vec::new();
        if let Some(ref k) = self.key_pair {
            let _ = writeln!(out, "own_public_key={}", hex::encode(k.1.as_bytes()));
        }
        if self.listen_port != 0 {
            let _ = writeln!(out, "listen_port={}", self.listen_port);
        }
        if let Some(fwmark) = self.fwmark {
            let _ = writeln!(out, "fwmark={}", fwmark);
        }
        out.extend_from_slice(self.amnezia.to_uapi_block().as_bytes());
        for (k, p) in self.peers.iter() {
            let p = p.lock();
            let _ = writeln!(out, "public_key={}", hex::encode(k.as_bytes()));
            if let Some(ref key) = p.preshared_key() {
                let _ = writeln!(out, "preshared_key={}", hex::encode(key));
            }
            if let Some(range) = p.keepalive_range() {
                let _ = writeln!(out, "persistent_keepalive_interval={}", range);
            } else if let Some(keepalive) = p.persistent_keepalive() {
                let _ = writeln!(out, "persistent_keepalive_interval={}", keepalive);
            }
            if let Some(ref addr) = p.endpoint().addr {
                let _ = writeln!(out, "endpoint={}", addr);
            }
            for (ip, cidr) in p.allowed_ips() {
                let _ = writeln!(out, "allowed_ip={}/{}", ip, cidr);
            }
            if let Some(time) = p.time_since_last_handshake() {
                let _ = writeln!(out, "last_handshake_time_sec={}", time.as_secs());
                let _ = writeln!(out, "last_handshake_time_nsec={}", time.subsec_nanos());
            }
            let (tx_bytes, rx_bytes) = p.byte_counters();
            let _ = writeln!(out, "rx_bytes={}", rx_bytes);
            let _ = writeln!(out, "tx_bytes={}", tx_bytes);
        }
        String::from_utf8(out).unwrap_or_default()
    }

    fn open_listen_socket(&mut self, mut port: u16) -> Result<(), Error> {
        // Binds the network facing interfaces
        // First close any existing open socket, and remove them from the event loop
        if let Some(s) = self.udp4.take() {
            unsafe {
                // This is safe because the event loop is not running yet
                self.queue.clear_event_by_fd(s.as_raw_fd())
            }
        };

        if let Some(s) = self.udp6.take() {
            unsafe { self.queue.clear_event_by_fd(s.as_raw_fd()) };
        }

        for peer in self.peers.values() {
            peer.lock().shutdown_endpoint();
        }

        // Then open new sockets and bind to the port
        let udp_sock4 = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        udp_sock4.set_reuse_address(true)?;
        udp_sock4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
        udp_sock4.set_nonblocking(true)?;

        if port == 0 {
            // Random port was assigned
            port = udp_sock4.local_addr()?.as_socket().unwrap().port();
        }

        let udp_sock6 = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        udp_sock6.set_reuse_address(true)?;
        udp_sock6.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
        udp_sock6.set_nonblocking(true)?;

        self.register_udp_handler(udp_sock4.try_clone().unwrap())?;
        self.register_udp_handler(udp_sock6.try_clone().unwrap())?;
        self.udp4 = Some(udp_sock4);
        self.udp6 = Some(udp_sock6);

        self.listen_port = port;

        Ok(())
    }

    fn set_key(&mut self, private_key: x25519::StaticSecret) {
        let public_key = x25519::PublicKey::from(&private_key);
        let key_pair = Some((private_key.clone(), public_key));

        // x25519 (rightly) doesn't let us expose secret keys for comparison.
        // If the public keys are the same, then the private keys are the same.
        if Some(&public_key) == self.key_pair.as_ref().map(|p| &p.1) {
            return;
        }

        let rate_limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_RATE_LIMIT));

        for peer in self.peers.values_mut() {
            peer.lock().tunnel.set_static_private(
                private_key.clone(),
                public_key,
                Some(Arc::clone(&rate_limiter)),
            )
        }

        self.key_pair = key_pair;
        self.rate_limiter = Some(rate_limiter);
    }

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn set_fwmark(&mut self, mark: u32) -> Result<(), Error> {
        self.fwmark = Some(mark);

        // First set fwmark on listeners
        if let Some(ref sock) = self.udp4 {
            sock.set_mark(mark)?;
        }

        if let Some(ref sock) = self.udp6 {
            sock.set_mark(mark)?;
        }

        // Then on all currently connected sockets
        for peer in self.peers.values() {
            if let Some(ref sock) = peer.lock().endpoint().conn {
                sock.set_mark(mark)?
            }
        }

        Ok(())
    }

    fn clear_peers(&mut self) {
        self.peers.clear();
        self.peers_by_idx.clear();
        self.peers_by_ip.clear();
    }

    fn register_notifiers(&mut self) -> Result<(), Error> {
        let yield_ev = self
            .queue
            // The notification event handler simply returns Action::Yield
            .new_notifier(Box::new(|_, _| Action::Yield))?;
        self.yield_notice = Some(yield_ev);

        let exit_ev = self
            .queue
            // The exit event handler simply returns Action::Exit
            .new_notifier(Box::new(|_, _| Action::Exit))?;
        self.exit_notice = Some(exit_ev);
        Ok(())
    }

    fn register_timers(&self) -> Result<(), Error> {
        self.queue.new_periodic_event(
            // Reset the rate limiter every second give or take
            Box::new(|d, _| {
                if let Some(r) = d.rate_limiter.as_ref() {
                    r.reset_count()
                }

                // The interface MTU is read once when the device is built, but
                // it is not settled then: `wg-quick` brings the interface up
                // and sets its MTU *after* the device exists, so the startup
                // value is routinely wrong, and a user can change it later.
                // amneziawg-go reads `device.tun.mtu` live on every packet; a
                // `Tunn` holds a copy, so poll here and push any change down.
                // Content padding is clamped against this, and the interface
                // read buffer is sliced to it.
                if let Ok(mtu) = d.iface.mtu() {
                    if mtu != d.mtu.swap(mtu, Ordering::Relaxed) {
                        tracing::info!(mtu, "Interface MTU changed");
                        for peer in d.peers.values() {
                            peer.lock().tunnel.set_mtu(mtu as u32);
                        }
                    }
                }
                Action::Continue
            }),
            std::time::Duration::from_secs(1),
        )?;

        self.queue.new_periodic_event(
            // Execute the timed function of every peer in the list
            Box::new(|d, t| {
                let peer_map = &d.peers;

                let (udp4, udp6) = match (d.udp4.as_ref(), d.udp6.as_ref()) {
                    (Some(udp4), Some(udp6)) => (udp4, udp6),
                    _ => return Action::Continue,
                };

                // Go over each peer and invoke the timer function
                for peer in peer_map.values() {
                    let mut p = peer.lock();
                    let endpoint_addr = match p.endpoint().addr {
                        Some(addr) => addr,
                        None => continue,
                    };

                    let result = p.update_timers(&mut t.dst_buf[..]);

                    // A handshake initiation queues the AmneziaWG I-packets and
                    // junk that must precede it on the wire, so drain before
                    // sending whatever `update_timers` produced.
                    let queued = if matches!(result, TunnResult::WriteToNetwork(_)) {
                        p.drain_outgoing()
                    } else {
                        Vec::new()
                    };

                    match result {
                        TunnResult::Done => {}
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            p.shutdown_endpoint(); // close open udp socket
                        }
                        TunnResult::Err(e) => tracing::error!(message = "Timer error", error = ?e),
                        TunnResult::WriteToNetwork(packet) => {
                            let udp = match endpoint_addr {
                                SocketAddr::V4(_) => udp4,
                                SocketAddr::V6(_) => udp6,
                            };
                            for datagram in &queued {
                                udp.send_to(datagram, &endpoint_addr.into()).ok();
                            }
                            udp.send_to(packet, &endpoint_addr.into()).ok();
                        }
                        _ => panic!("Unexpected result from update_timers"),
                    };
                }
                Action::Continue
            }),
            std::time::Duration::from_millis(250),
        )?;
        Ok(())
    }

    // The notifiers are registered after the socket and interface handlers, so
    // a device whose construction failed half-way has neither. These are
    // reachable from `Drop` and from teardown, where a panic would abort the
    // process rather than unwind.
    pub(crate) fn trigger_yield(&self) {
        if let Some(notice) = self.yield_notice.as_ref() {
            self.queue.trigger_notification(notice);
        }
    }

    pub(crate) fn trigger_exit(&self) {
        if let Some(notice) = self.exit_notice.as_ref() {
            self.queue.trigger_notification(notice);
        }
    }

    pub(crate) fn cancel_yield(&self) {
        if let Some(notice) = self.yield_notice.as_ref() {
            self.queue.stop_notification(notice);
        }
    }

    fn register_udp_handler(&self, udp: socket2::Socket) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |d, t| {
                // Handler that handles anonymous packets over UDP
                let mut iter = MAX_ITR;
                let (private_key, public_key) = d.key_pair.as_ref().expect("Key not set");

                let rate_limiter = d.rate_limiter.as_ref().unwrap();

                // Loop while we have packets on the anonymous connection.
                //
                // Datagrams arrive up to `udp_batch::BATCH` at a time for a
                // single syscall; the per-datagram work below is unchanged and
                // still reads from `t.src_buf`, which each slot is copied into
                // just before it is handled. That copy is the price of batching
                // with a borrowed-and-returned `TunnResult`, which cannot be
                // held across the syscall.
                while iter > 0 {
                    let received = udp_batch::drain(
                        udp.as_raw_fd(),
                        &mut t.batch,
                        &t.udp_mode,
                        &mut t.recv_batch,
                        |slot| {
                            // Fallback and portable path: one datagram per
                            // syscall, into the slot the caller lends us.
                            // socket2 wants uninitialised bytes; the slot is
                            // the right length and fully owned here.
                            let buf = unsafe {
                                std::slice::from_raw_parts_mut(
                                    slot.as_mut_ptr() as *mut MaybeUninit<u8>,
                                    udp_batch::SLOT,
                                )
                            };
                            match udp.recv_from(buf) {
                                Ok((len, addr)) => Some((len, addr.as_socket().unwrap())),
                                Err(_) => None,
                            }
                        },
                    );
                    let received = match received {
                        Some(r) if r.count > 0 => r,
                        _ => break,
                    };
                    for slot in 0..received.count {
                        if received.truncated == Some(slot) {
                            // The slot is too small for this datagram, so its
                            // bytes are not what was sent; parse nothing.
                            continue;
                        }
                        let addr = received.addr[slot];
                        let packet_len = received.len[slot];
                        if packet_len > t.src_buf.len() {
                            continue;
                        }
                        t.src_buf[..packet_len].copy_from_slice(&t.batch[slot][..packet_len]);
                    // Strip the AmneziaWG padding prefix and, with AWG 3.0
                    // header protection, decrypt the protected span, before the
                    // packet can be parsed. This has to happen here rather than
                    // in `Tunn` because the peer is not known until the packet
                    // is parsed, which is also why amneziawg-go classifies on
                    // the device.
                    //
                    // Unlike `Tunn::decapsulate`, which only holds `&[u8]`, the
                    // device owns its receive buffer, so the decryption is done
                    // in place. The nonce is the padding prefix, which is not
                    // part of the mutated span.
                    let classified = PacketClassifier::from_config(&d.amnezia)
                        .classify(&t.src_buf[..packet_len]);
                    let (padding, protected_len) = classified
                        .map(|c| (c.padding, c.protected_len))
                        .unwrap_or((0, 0));

                    let protected = protected_len.min(packet_len - padding);
                    match classified.and_then(|c| c.header_mask) {
                        // A transport header is exactly the span `classify`
                        // already derived the keystream for, so decrypt it with
                        // an XOR instead of building the same cipher twice. This
                        // is the per-packet case.
                        Some(mask) if protected == TRANSPORT_HEADER_SZ => {
                            let message = &mut t.src_buf[padding..packet_len];
                            for (byte, mask_byte) in message.iter_mut().zip(mask.iter()) {
                                *byte ^= mask_byte;
                            }
                        }
                        // A handshake message is protected past those 16 bytes.
                        // Once per handshake, so the second cipher setup is not
                        // worth avoiding.
                        _ if protected > 0 => {
                            if let Some(hp) = d.amnezia.header_protection() {
                                let (prefix, message) =
                                    t.src_buf[..packet_len].split_at_mut(padding);
                                hp.apply(prefix, &mut message[..protected]);
                            }
                        }
                        _ => {}
                    }

                    // AWG 3.1: drop the random trailer before parsing, as
                    // `Tunn::decapsulate` does. The types that carry one have a
                    // fixed size, so anything past it is bytes the peer appended
                    // outside the MAC — and `parse_incoming_packet_config` tests
                    // those sizes with `==`, so leaving the trailer on makes
                    // every trailered handshake message parse as InvalidPacket
                    // and get dropped without a log line.
                    let msg_end = match classified.and_then(|c| c.msg_size) {
                        Some(size) if padding + size <= packet_len => padding + size,
                        _ => packet_len,
                    };
                    let packet = &t.src_buf[padding..msg_end];
                    // A cookie reply is built in a scratch buffer so the S3
                    // padding can be prepended around it, as in
                    // `Tunn::decapsulate`.
                    let mut cookie = [0u8; COOKIE_REPLY_SZ];
                    // The rate limiter initially checks mac1 and mac2, and optionally asks to send a cookie
                    let parsed_packet = match rate_limiter.verify_packet(
                        Some(addr.ip()),
                        packet,
                        &mut cookie,
                        &d.amnezia.headers,
                        d.amnezia.disable_cookies,
                    ) {
                        Ok(packet) => packet,
                        Err(TunnResult::WriteToNetwork(cookie_reply)) => {
                            let s3 = d.amnezia.paddings.s3 as usize;
                            let len = cookie_reply.len();
                            // A 16-bit S3 can exceed the fixed buffer; such
                            // a reply could never be sent, so drop it.
                            if s3 + len > t.dst_buf.len() {
                                break;
                            }
                            if s3 > 0 {
                                FastRandom.fill_bytes(&mut t.dst_buf[..s3]);
                            }
                            t.dst_buf[s3..s3 + len].copy_from_slice(cookie_reply);
                            if let Some(hp) = d.amnezia.header_protection() {
                                let (prefix, message) = t.dst_buf[..s3 + len].split_at_mut(s3);
                                hp.apply(prefix, message);
                            }
                            let _: Result<_, _> = udp.send_to(&t.dst_buf[..s3 + len], &socket2::SockAddr::from(addr));
                            break;
                        }
                        Err(_) => break,
                    };

                    let peer = match &parsed_packet {
                        Packet::HandshakeInit(p) => {
                            parse_handshake_anon(private_key, public_key, p)
                                .ok()
                                .and_then(|hh| {
                                    d.peers.get(&x25519::PublicKey::from(hh.peer_static_public))
                                })
                        }
                        Packet::HandshakeResponse(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                        Packet::PacketCookieReply(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                        Packet::PacketData(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                    };

                    let peer = match peer {
                        None => break,
                        Some(peer) => peer,
                    };

                    let mut p = peer.lock();

                    // We found a peer, use it to decapsulate the message+
                    let mut flush = false; // Are there packets to send from the queue?
                                           // No drain here: `handle_verified_packet` only ever answers
                                           // an inbound message, and a handshake initiation — the only
                                           // thing that queues I-packets and junk — is started from
                                           // `encapsulate` and `update_timers`. The flush loop below
                                           // reaches `encapsulate`, so it drains.
                    match p
                        .tunnel
                        .handle_verified_packet(parsed_packet, &mut t.dst_buf[..])
                    {
                        TunnResult::Done => {}
                        TunnResult::Err(_) => break,
                        TunnResult::WriteToNetwork(packet) => {
                            flush = true;
                            let _: Result<_, _> = udp.send_to(packet, &socket2::SockAddr::from(addr));
                        }
                        TunnResult::WriteToTunnelV4(packet, addr) => {
                            if p.is_allowed_ip(addr) {
                                t.iface.write4(packet);
                            }
                        }
                        TunnResult::WriteToTunnelV6(packet, addr) => {
                            if p.is_allowed_ip(addr) {
                                t.iface.write6(packet);
                            }
                        }
                    };

                    if flush {
                        // Flush pending queue. This re-enters `encapsulate`,
                        // which starts a handshake when the queued packet has
                        // no session — so drain the AmneziaWG I-packets and
                        // junk it queues and send them ahead of the initiation.
                        loop {
                            let result = p.tunnel.decapsulate(None, &[], &mut t.dst_buf[..]);
                            let queued = if matches!(result, TunnResult::WriteToNetwork(_)) {
                                p.drain_outgoing()
                            } else {
                                Vec::new()
                            };
                            match result {
                                TunnResult::WriteToNetwork(packet) => {
                                    for datagram in &queued {
                                        let _: Result<_, _> =
                                            udp.send_to(datagram, &socket2::SockAddr::from(addr));
                                    }
                                    let _: Result<_, _> =
                                        udp.send_to(packet, &socket2::SockAddr::from(addr));
                                }
                                _ => break,
                            }
                        }
                    }

                    // This packet was OK, that means we want to create a connected socket for this peer
                    let ip_addr = addr.ip();
                    if p.set_endpoint(addr) {
                        // AWG 3.1: the window is a property of the path, so a
                        // new endpoint starts over rather than inheriting the
                        // sizes learned from the old one.
                        p.tunnel.reset_udp_window();
                    }
                    if d.config.use_connected_socket {
                        if let Ok(sock) = p.connect_endpoint(d.listen_port, d.fwmark) {
                            d.register_conn_handler(Arc::clone(peer), sock, ip_addr)
                                .unwrap();
                        }
                    }

                    } // end of per-slot loop
                    // `iter` counts datagrams, not batches, so a batch of 32
                    // must not subtract past zero.

                    iter = iter.saturating_sub(received.count);
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    fn register_conn_handler(
        &self,
        peer: Arc<Mutex<Peer>>,
        udp: socket2::Socket,
        peer_addr: IpAddr,
    ) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |_, t| {
                // The conn_handler handles packet received from a connected UDP socket, associated
                // with a known peer, this saves us the hustle of finding the right peer. If another
                // peer gets the same ip, it will be ignored until the socket does not expire.
                let iface = &t.iface;
                let mut iter = MAX_ITR;

                // Same batched drain as the anonymous handler. A connected
                // socket leaves `msg_name` untouched, and the peer is fixed for
                // this event, so only the lengths matter here.
                while iter > 0 {
                    let received = udp_batch::drain(
                        udp.as_raw_fd(),
                        &mut t.batch,
                        &t.udp_mode,
                        &mut t.recv_batch,
                        |slot| {
                            // The peer of a connected socket is implicit, so
                            // the address this returns is a placeholder the
                            // caller does not use.
                            let buf = unsafe {
                                std::slice::from_raw_parts_mut(
                                    slot.as_mut_ptr() as *mut MaybeUninit<u8>,
                                    udp_batch::SLOT,
                                )
                            };
                            match udp.recv(buf) {
                                Ok(len) => Some((len, SocketAddr::from(([0, 0, 0, 0], 0)))),
                                Err(_) => None,
                            }
                        },
                    );
                    let received = match received {
                        Some(r) if r.count > 0 => r,
                        _ => break,
                    };
                    for slot in 0..received.count {
                        if received.truncated == Some(slot) {
                            continue;
                        }
                        let read_bytes = received.len[slot];
                        if read_bytes > t.src_buf.len() {
                            continue;
                        }
                        t.src_buf[..read_bytes].copy_from_slice(&t.batch[slot][..read_bytes]);
                    let mut flush = false;
                    let mut p = peer.lock();
                    match p.tunnel.decapsulate(
                        Some(peer_addr),
                        &t.src_buf[..read_bytes],
                        &mut t.dst_buf[..],
                    ) {
                        TunnResult::Done => {}
                        TunnResult::Err(e) => eprintln!("Decapsulate error {:?}", e),
                        TunnResult::WriteToNetwork(packet) => {
                            flush = true;
                            let _: Result<_, _> = udp.send(packet);
                        }
                        TunnResult::WriteToTunnelV4(packet, addr) => {
                            if p.is_allowed_ip(addr) {
                                iface.write4(packet);
                            }
                        }
                        TunnResult::WriteToTunnelV6(packet, addr) => {
                            if p.is_allowed_ip(addr) {
                                iface.write6(packet);
                            }
                        }
                    };

                    if flush {
                        // Flush pending queue. As in the anonymous handler,
                        // this re-enters `encapsulate` and can start a
                        // handshake, so drain the queued AmneziaWG datagrams
                        // and send them ahead of the initiation.
                        loop {
                            let result = p.tunnel.decapsulate(None, &[], &mut t.dst_buf[..]);
                            let queued = if matches!(result, TunnResult::WriteToNetwork(_)) {
                                p.drain_outgoing()
                            } else {
                                Vec::new()
                            };
                            match result {
                                TunnResult::WriteToNetwork(packet) => {
                                    // The queued datagrams and the packet all go
                                    // to the same peer, so they leave in one
                                    // syscall when the platform has one.
                                    let mut batch: [(&[u8], SocketAddr); udp_batch::BATCH] =
                                        [(&[], SocketAddr::from(([0, 0, 0, 0], 0)));
                                            udp_batch::BATCH];
                                    let mut count = 0;
                                    for datagram in &queued {
                                        if count == udp_batch::BATCH {
                                            break;
                                        }
                                        batch[count] = (
                                            datagram.as_slice(),
                                            SocketAddr::from(([0, 0, 0, 0], 0)),
                                        );
                                        count += 1;
                                    }
                                    if count < udp_batch::BATCH {
                                        batch[count] =
                                            (packet, SocketAddr::from(([0, 0, 0, 0], 0)));
                                        count += 1;
                                    }
                                    // This handler owns the socket directly,
                                    // so it carries its own zero-copy state
                                    // rather than the peer's.
                                    let flags = [0 as libc::c_int; udp_batch::BATCH];
                                    udp_batch::send_all(
                                        udp.as_raw_fd(),
                                        &mut batch[..count],
                                        &flags[..count],
                                        |bytes, _| udp.send(bytes),
                                    );
                                }
                                _ => break,
                            }
                        }
                    }

                    } // end of per-slot loop
                    // `iter` counts datagrams, not batches, so a batch of 32
                    // must not subtract past zero.

                    iter = iter.saturating_sub(received.count);
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    fn register_iface_handler(&self, iface: Arc<TunSocket>) -> Result<(), Error> {
        self.queue.new_event(
            iface.as_raw_fd(),
            Box::new(move |d, t| {
                // The iface_handler handles packets received from the WireGuard virtual network
                // interface. The flow is as follows:
                // * Read a packet
                // * Determine peer based on packet destination ip
                // * Encapsulate the packet for the given peer
                // * Send encapsulated packet to the peer's endpoint
                let mtu = d.mtu.load(Ordering::Relaxed);

                let udp4 = d.udp4.as_ref().expect("Not connected");
                let udp6 = d.udp6.as_ref().expect("Not connected");

                let peers = &d.peers_by_ip;
                for _ in 0..MAX_ITR {
                    let src = match iface.read(&mut t.src_buf[..mtu]) {
                        Ok(src) => src,
                        Err(Error::IfaceRead(e)) => {
                            let ek = e.kind();
                            if ek == io::ErrorKind::Interrupted || ek == io::ErrorKind::WouldBlock {
                                break;
                            }
                            eprintln!("Fatal read error on tun interface: {:?}", e);
                            return Action::Exit;
                        }
                        Err(e) => {
                            eprintln!("Unexpected error on tun interface: {:?}", e);
                            return Action::Exit;
                        }
                    };

                    let dst_addr = match Tunn::dst_address(src) {
                        Some(addr) => addr,
                        None => continue,
                    };

                    let mut peer = match peers.find(dst_addr) {
                        Some(peer) => peer.lock(),
                        None => continue,
                    };

                    let result = peer.tunnel.encapsulate(src, &mut t.dst_buf[..]);

                    // Encapsulating the first packet for an idle peer starts a
                    // handshake, which queues the AmneziaWG I-packets and junk
                    // that must precede it on the wire.
                    let queued = if matches!(result, TunnResult::WriteToNetwork(_)) {
                        peer.drain_outgoing()
                    } else {
                        Vec::new()
                    };

                    match result {
                        TunnResult::Done => {}
                        TunnResult::Err(e) => {
                            tracing::error!(message = "Encapsulate error", error = ?e)
                        }
                        TunnResult::WriteToNetwork(packet) => {
                            #[cfg(not(any(target_os = "linux", target_os = "android")))]
                            {
                                // No `sendmmsg` on this platform, so there is
                                // nothing to batch for: send in place, keeping
                                // the connected socket preferred over the
                                // listeners, as the old code did.
                                let endpoint = peer.endpoint_mut();
                                if let Some(conn) = endpoint.conn.as_ref() {
                                    for datagram in queued.iter().map(|d| d.as_slice()) {
                                        let _ = conn.write(datagram);
                                    }
                                    let _ = conn.write(packet);
                                } else if let Some(addr) = endpoint.addr {
                                    let udp = match addr {
                                        SocketAddr::V4(_) => udp4,
                                        SocketAddr::V6(_) => udp6,
                                    };
                                    // Same shape as the timer handler above:
                                    // `send_to` takes `&SockAddr`, and this
                                    // form is the one that infers there.
                                    for datagram in &queued {
                                        let _: Result<_, _> =
                                            udp.send_to(datagram, &socket2::SockAddr::from(addr));
                                    }
                                    let _: Result<_, _> =
                                        udp.send_to(packet, &socket2::SockAddr::from(addr));
                                } else {
                                    tracing::error!("No endpoint");
                                }
                            }
                            #[cfg(any(target_os = "linux", target_os = "android"))]
                            {
                                // Send these datagrams on the socket that
                                // belongs to this peer.
                                //
                                // The important case is the common one: the
                                // steady state produces exactly one datagram
                                // per tun packet, because `queued` only has
                                // entries while a handshake is being
                                // established. Batching a single message costs
                                // more than it saves — the previous code built
                                // a 32-entry array, filled one slot, and issued
                                // `sendmmsg` with `vlen = 1`, which measured
                                // about twice as slow as a plain `send` and
                                // copied 1.5 KiB of structs per packet for
                                // nothing. So: one datagram goes out with one
                                // `send`, and `sendmmsg` is used only when
                                // there is actually more than one.
                                let mut endpoint = peer.endpoint_mut();
                                let mut batch: [(&[u8], SocketAddr); udp_batch::BATCH] =
                                    [(&[], SocketAddr::from(([0, 0, 0, 0], 0)));
                                        udp_batch::BATCH];
                                let mut count = 0;
                                for datagram in queued.iter().map(|d| d.as_slice()) {
                                    if count == udp_batch::BATCH {
                                        break;
                                    }
                                    batch[count] =
                                        (datagram, SocketAddr::from(([0, 0, 0, 0], 0)));
                                    count += 1;
                                }
                                if count < udp_batch::BATCH {
                                    batch[count] = (packet, SocketAddr::from(([0, 0, 0, 0], 0)));
                                    count += 1;
                                }
                                let flags = [0 as libc::c_int; udp_batch::BATCH];
                                if let Some(conn) = endpoint.conn.as_mut() {
                                    if count == 1 {
                                        // One datagram, one `write`. This is
                                        // the case that carries the tunnel's
                                        // bulk traffic.
                                        let _ = conn.write(batch[0].0);
                                    } else {
                                        udp_batch::send_all(
                                            conn.as_raw_fd(),
                                            &mut batch[..count],
                                            &flags[..count],
                                            |bytes, _| conn.write(bytes),
                                        );
                                    }
                                } else if let Some(addr @ SocketAddr::V4(_)) = endpoint.addr {
                                    for entry in batch[..count].iter_mut() {
                                        entry.1 = addr;
                                    }
                                    if count == 1 {
                                        let _ = udp4.send_to(batch[0].0, &addr.into());
                                    } else {
                                        udp_batch::send_all(
                                            udp4.as_raw_fd(),
                                            &mut batch[..count],
                                            &flags[..count],
                                            |bytes, dest| udp4.send_to(bytes, &dest.into()),
                                        );
                                    }
                                } else if let Some(addr @ SocketAddr::V6(_)) = endpoint.addr {
                                    for entry in batch[..count].iter_mut() {
                                        entry.1 = addr;
                                    }
                                    if count == 1 {
                                        let _ = udp6.send_to(batch[0].0, &addr.into());
                                    } else {
                                        udp_batch::send_all(
                                            udp6.as_raw_fd(),
                                            &mut batch[..count],
                                            &flags[..count],
                                            |bytes, dest| udp6.send_to(bytes, &dest.into()),
                                        );
                                    }
                                } else {
                                    tracing::error!("No endpoint");
                                }
                            }
                        }
                        _ => panic!("Unexpected result from encapsulate"),
                    };
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }
}

/// A basic linear-feedback shift register implemented as xorshift, used to
/// distribute peer indexes across the 24-bit address space reserved for peer
/// identification.
/// The purpose is to obscure the total number of peers using the system and to
/// ensure it requires a non-trivial amount of processing power and/or samples
/// to guess other peers' indices. Anything more ambitious than this is wasted
/// with only 24 bits of space.
struct IndexLfsr {
    initial: u32,
    lfsr: u32,
    mask: u32,
}

impl IndexLfsr {
    /// Generate a random 24-bit nonzero integer
    fn random_index() -> u32 {
        const LFSR_MAX: u32 = 0xffffff; // 24-bit seed
        loop {
            let i = getrandom::u32().expect("getrandom failure") & LFSR_MAX;
            if i > 0 {
                // LFSR seed must be non-zero
                return i;
            }
        }
    }

    /// Generate the next value in the pseudorandom sequence
    fn next(&mut self) -> u32 {
        // 24-bit polynomial for randomness. This is arbitrarily chosen to
        // inject bitflips into the value.
        const LFSR_POLY: u32 = 0xd80000; // 24-bit polynomial
        let value = self.lfsr - 1; // lfsr will never have value of 0
        self.lfsr = (self.lfsr >> 1) ^ ((0u32.wrapping_sub(self.lfsr & 1u32)) & LFSR_POLY);
        assert!(self.lfsr != self.initial, "Too many peers created");
        value ^ self.mask
    }
}

impl Default for IndexLfsr {
    fn default() -> Self {
        let seed = Self::random_index();
        IndexLfsr {
            initial: seed,
            lfsr: seed,
            mask: Self::random_index(),
        }
    }
}
