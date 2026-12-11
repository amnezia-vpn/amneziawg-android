//! Port of `device/peer.go`.
//!
//! The Go struct has a `*Device` back-pointer, which Rust cannot express
//! directly (it would form an `Arc` cycle). `device: Weak<Device>` replaces it;
//! every method that needs the device upgrades the weak pointer first, exactly
//! where the Go code reads `peer.device`.

use crate::constants::{DEFAULT_UDP_WINDOW, MAX_PEERS};
use crate::cookie::CookieGenerator;
use crate::keypair::{Keypair, Keypairs};
use crate::noise_proto::Handshake;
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
    pub handshake: Mutex<Handshake>,
    pub device: Weak<crate::device::Device>,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub last_handshake_nano: AtomicI64,

    pub endpoint: Mutex<PeerEndpoint>,

    pub timers: PeerTimers,

    pub staged: StagedQueue,
    pub outbound: Mutex<std::collections::VecDeque<crate::device::QueueOutboundElementsContainer>>,
    pub inbound: Mutex<std::collections::VecDeque<crate::device::QueueInboundElementsContainer>>,

    pub cookie_generator: CookieGenerator,
    pub persistent_keepalive_interval: AtomicUintRange,
    pub udp_window: AtomicU32,

    /// Rust-only: `Weak<Peer>` for the timer callbacks (`self_weak`).
    pub self_weak: Mutex<Option<Weak<Peer>>>,
}

impl Default for Peer {
    fn default() -> Self {
        Peer {
            is_running: AtomicBool::new(false),
            keypairs: Mutex::new(Keypairs::default()),
            handshake: Mutex::new(Handshake::new()),
            device: Weak::new(),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake_nano: AtomicI64::new(0),
            endpoint: Mutex::new(PeerEndpoint { val: None, clear_src_on_tx: false, disable_roaming: false }),
            timers: PeerTimers::default(),
            staged: StagedQueue::new(crate::queue::QUEUE_STAGED_SIZE),
            outbound: Mutex::new(std::collections::VecDeque::new()),
            inbound: Mutex::new(std::collections::VecDeque::new()),
            cookie_generator: CookieGenerator::default(),
            persistent_keepalive_interval: AtomicUintRange::default(),
            udp_window: AtomicU32::new(DEFAULT_UDP_WINDOW),
            self_weak: Mutex::new(None),
        }
    }
}

impl Peer {
    /// The Go code reads `peer.device` freely; after `Stop()` the strong
    /// reference is gone, so callers must tolerate a missing upgrade.
    pub fn device(&self) -> Arc<crate::device::Device> {
        self.device.upgrade().expect("peer used after device was dropped")
    }

    pub fn try_device(&self) -> Option<Arc<crate::device::Device>> {
        self.device.upgrade()
    }

    /// `func (peer *Peer) String()` — `peer(abcd…wxyz)` from the remote key.
    pub fn name(&self) -> String {
        let src = self.handshake.lock().unwrap().remote_static.0;
        let b64 = crate::uapi::base64_encode(&src);
        format!("peer({}…{})", &b64[..4], &b64[39..43])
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
    pub fn expire_current_keypairs(&self, rekey_min_timeout: Duration) {
        let device = match self.try_device() {
            Some(d) => d,
            None => return,
        };
        {
            let mut hs = self.handshake.lock().unwrap();
            device.index_table.delete(hs.local_index);
            hs.clear();
            hs.last_sent_handshake = Some(Instant::now() - (rekey_min_timeout + Duration::from_secs(1)));
        }
        let kp = self.keypairs.lock().unwrap();
        if let Some(cur) = &kp.current {
            cur.send_nonce.store(crate::constants::REJECT_AFTER_MESSAGES, Ordering::Relaxed);
        }
        if let Some(next) = &kp.next {
            next.send_nonce.store(crate::constants::REJECT_AFTER_MESSAGES, Ordering::Relaxed);
        }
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
        self.timers.max_handshake_attempts.store(self.device().max_handshake_attemps(), Ordering::Relaxed);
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
        self.timers.max_handshake_attempts.store(self.device().max_handshake_attemps(), Ordering::Relaxed);
        self.timers.sent_last_minute_handshake.store(false, Ordering::Relaxed);
        self.last_handshake_nano.store(now_unix_nanos(), Ordering::Relaxed);
    }

    /// `timersSessionDerived()`
    pub fn timers_session_derived(&self) {
        if self.timers_active() {
            self.timers.zero_key_material.mod_(self.device().keychain_expire_time() * 3);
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
        // Set by `Device::new_peer` through `Arc::downgrade`.
        self.self_weak.lock().unwrap().clone().unwrap()
    }
}

/// `now_unix_nanos()` helper matching Go's `time.Now().UnixNano()`.
pub fn now_unix_nanos() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}

/// `MaxPeers` re-export for `Device::new_peer` error text.
pub const ERR_TOO_MANY_PEERS: &str = "too many peers";
pub const MAX_PEERS_LIMIT: usize = MAX_PEERS;
/// Placeholder so `Keypair` is referenced from this module (used by `device`).
pub type PeerKeypair = Keypair;
