//! The tunnel device: peers, key rotation, timers, packet processing and the
//! UAPI configuration surface. This is the Rust equivalent of `device/device.go`,
//! `send.go`, `receive.go`, `timers.go` and `peer.go` from amneziawg-go.
//!
//! Threading model (much simpler than the Go pool-based one, but equivalent in
//! behaviour):
//! * one thread reads the TUN fd and sends encrypted packets inline,
//! * one thread per UDP socket receives datagrams, decodes/decrypts and writes to TUN,
//! * one timer thread drives retransmissions, keepalives and key expiry.

use crate::allowedips::AllowedIps;
use crate::bind::{Bind, UdpSock};
use crate::chacha::{aead_open, aead_seal, ChaCha20Keystream};
use crate::noise::{
    determine_packet_type, CookieChecker, Handshake, Obfuscation, PublicKey, UintRange,
    COOKIE_REPLY_LEN, INITIATION_LEN, MAX_CONTENT, MSG_COOKIE_REPLY,
    MSG_INITIATION, MSG_RESPONSE, MSG_TRANSPORT, RESPONSE_LEN, TRANSPORT_HEADER_LEN,
};
use crate::obf::random_bytes;
use crate::rand;
use crate::replay::ReplayFilter;
use crate::tun::TunDevice;
use crate::uapi::{self, IpAddr, PeerConfig};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const VERSION: &str = "3.1.4-rust";

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const REKEY_TIMEOUT_JITTER_MS: u32 = 334;
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const PADDING_MULTIPLE: usize = 16;
pub const DEFAULT_UDP_WINDOW: usize = 500;
pub const MAX_TIMER_HANDSHAKES: u32 = (REKEY_ATTEMPT_TIME.as_secs() / REKEY_TIMEOUT.as_secs()) as u32;

// ---------------------------------------------------------------------------
// Keypairs
// ---------------------------------------------------------------------------

pub struct Keypair {
    pub send: [u8; 32],
    pub receive: [u8; 32],
    pub send_nonce: AtomicU64,
    pub replay: Mutex<ReplayFilter>,
    pub created: Instant,
    pub local_index: u32,
    pub remote_index: u32,
    pub is_initiator: bool,
}

impl Keypair {
    pub fn expired(&self) -> bool {
        self.created.elapsed() >= REJECT_AFTER_TIME
    }
}

#[derive(Default)]
pub struct Keypairs {
    pub current: Option<Arc<Keypair>>,
    pub previous: Option<Arc<Keypair>>,
    pub next: Option<Arc<Keypair>>,
}

impl Keypairs {
    pub fn current(&self) -> Option<Arc<Keypair>> {
        self.current.clone()
    }

    /// Rotate in a freshly derived keypair (the caller holds the write lock).
    pub fn install(&mut self, keypair: Arc<Keypair>) -> Vec<Arc<Keypair>> {
        let mut dropped = Vec::new();
        if keypair.is_initiator {
            // Same ordering as amneziawg-go's BeginSymmetricSession().
            if let Some(next) = self.next.take() {
                if let Some(prev) = self.previous.replace(next) {
                    dropped.push(prev);
                }
                if let Some(cur) = self.current.take() {
                    dropped.push(cur);
                }
            } else if let Some(cur) = self.current.take() {
                if let Some(prev) = self.previous.replace(cur) {
                    dropped.push(prev);
                }
            }
            self.current = Some(keypair);
        } else {
            if let Some(next) = self.next.replace(keypair) {
                dropped.push(next);
            }
            if let Some(prev) = self.previous.take() {
                dropped.push(prev);
            }
        }
        dropped
    }

    /// Responder side: move `next` (validated by the first authenticated packet) to `current`.
    pub fn promote_next(&mut self, expected: &Arc<Keypair>) -> Option<Arc<Keypair>> {
        if !self.next.as_ref().map(|n| Arc::ptr_eq(n, expected)).unwrap_or(false) {
            return None;
        }
        let old = self.previous.replace(self.current.take()?);
        self.current = self.next.take();
        old
    }
}

// ---------------------------------------------------------------------------
// Peers
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct EndpointState {
    pub addr: Option<SocketAddr>,
    pub disable_roaming: bool,
}

#[derive(Default)]
pub struct PeerTimers {
    pub handshake_attempts: u32,
    pub max_handshake_attempts: u32,
    pub retransmit_at: Option<Instant>,
    pub keepalive_deadline: Option<Instant>,
    pub persistent_keepalive_next: Option<Instant>,
    pub last_sent_any: Option<Instant>,
    pub data_sent_since_handshake: bool,
}

pub struct Peer {
    pub id: u64,
    pub public_key: PublicKey,
    pub handshake: Mutex<Handshake>,
    pub keypairs: RwLock<Keypairs>,
    pub endpoint: RwLock<EndpointState>,
    pub persistent_keepalive: RwLock<UintRange>,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub last_handshake_ns: AtomicI64,
    pub staged: Mutex<VecDeque<Vec<u8>>>,
    pub udp_window: AtomicU32,
    pub timers: Mutex<PeerTimers>,
}

impl Peer {
    fn new(id: u64, public_key: PublicKey, _obf: &Obfuscation) -> Arc<Peer> {
        Arc::new(Peer {
            id,
            public_key,
            handshake: Mutex::new(Handshake::new(public_key)),
            keypairs: RwLock::new(Keypairs::default()),
            endpoint: RwLock::new(EndpointState::default()),
            persistent_keepalive: RwLock::new(UintRange::default()),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake_ns: AtomicI64::new(0),
            staged: Mutex::new(VecDeque::new()),
            udp_window: AtomicU32::new(DEFAULT_UDP_WINDOW as u32),
            timers: Mutex::new(PeerTimers {
                max_handshake_attempts: MAX_TIMER_HANDSHAKES,
                ..Default::default()
            }),
        })
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.read().unwrap().addr
    }

    fn set_endpoint(&self, ep: SocketAddr) {
        let mut guard = self.endpoint.write().unwrap();
        if guard.disable_roaming && guard.addr.is_some() {
            return;
        }
        guard.addr = Some(ep);
    }

    fn backend_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.read().unwrap().addr
    }

    pub fn last_handshake_secs(&self) -> (i64, i64) {
        let ns = self.last_handshake_ns.load(Ordering::Relaxed);
        if ns == 0 {
            return (0, 0);
        }
        (ns / 1_000_000_000, ns % 1_000_000_000)
    }
}

// ---------------------------------------------------------------------------
// Index table
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub enum IndexSlot {
    Handshake,
    Keypair(Arc<Keypair>),
}

#[derive(Clone)]
pub struct IndexEntry {
    pub peer_id: u64,
    pub slot: IndexSlot,
}

// ---------------------------------------------------------------------------
// Device
// ---------------------------------------------------------------------------

struct RuntimeConfig {
    private_key: [u8; 32],
    listen_port: u16,
    fwmark: u32,
    obf: Obfuscation,
    disable_cookies: bool,
    broken_mobile_semantics: bool,
    rekey_after_time: UintRange,
    rekey_timeout: UintRange,
    reject_after_time: UintRange,
    keepalive_timeout: UintRange,
    max_handshake_attempts: UintRange,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        RuntimeConfig {
            private_key: [0u8; 32],
            listen_port: 0,
            fwmark: 0,
            obf: Obfuscation::awg_default(),
            disable_cookies: false,
            broken_mobile_semantics: true,
            rekey_after_time: UintRange::default(),
            rekey_timeout: UintRange::default(),
            reject_after_time: UintRange::default(),
            keepalive_timeout: UintRange::default(),
            max_handshake_attempts: UintRange::default(),
        }
    }
}

pub struct Device {
    inner: Arc<Inner>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

pub struct Inner {
    pub tun: Arc<TunDevice>,
    pub ifname: String,
    pub mtu: usize,
    closed: AtomicBool,
    up: AtomicBool,
    cfg: RwLock<RuntimeConfig>,
    bind: RwLock<Option<Arc<Bind>>>,
    peers: RwLock<HashMap<PublicKey, Arc<Peer>>>,
    peers_by_id: RwLock<HashMap<u64, Arc<Peer>>>,
    allowed: RwLock<AllowedIps>,
    index: RwLock<HashMap<u32, IndexEntry>>,
    cookie_checker: RwLock<CookieChecker>,
    rate: Mutex<HashMap<IpAddr, (Instant, i64)>>,
    load_window: Mutex<(Instant, u32)>,
    next_peer_id: AtomicU64,
}

const MAX_STAGED: usize = 256;

impl Inner {
    fn closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn private_key(&self) -> [u8; 32] {
        self.cfg.read().unwrap().private_key
    }

    fn obf(&self) -> Obfuscation {
        self.cfg.read().unwrap().obf.clone()
    }

    fn peer_by_key(&self, key: &PublicKey) -> Option<Arc<Peer>> {
        self.peers.read().unwrap().get(key).cloned()
    }

    fn peer_by_id(&self, id: u64) -> Option<Arc<Peer>> {
        self.peers_by_id.read().unwrap().get(&id).cloned()
    }

    fn index_insert(&self, index: u32, entry: IndexEntry) {
        self.index.write().unwrap().insert(index, entry);
    }

    fn index_lookup(&self, index: u32) -> Option<IndexEntry> {
        self.index.read().unwrap().get(&index).cloned()
    }

    fn index_remove_if_keypair(&self, index: u32, kp: *const Keypair) {
        let mut guard = self.index.write().unwrap();
        let remove = matches!(guard.get(&index), Some(IndexEntry { slot: IndexSlot::Keypair(k), .. }) if Arc::as_ptr(k) == kp);
        if remove {
            guard.remove(&index);
        }
    }

    fn new_index(&self, peer: &Arc<Peer>, spot: IndexSlot) -> u32 {
        loop {
            let idx = rand::u32();
            let mut guard = self.index.write().unwrap();
            if let std::collections::hash_map::Entry::Vacant(e) = guard.entry(idx) {
                e.insert(IndexEntry { peer_id: peer.id, slot: spot });
                return idx;
            }
        }
    }

    fn is_under_load(&self) -> bool {
        let mut w = self.load_window.lock().unwrap();
        if w.0.elapsed() > Duration::from_secs(1) {
            *w = (Instant::now(), 0);
        }
        w.1 += 1;
        w.1 >= 32
    }

    fn rate_allow(&self, ip: IpAddr) -> bool {
        // 20 packets/s, burst 5 (mirrors amneziawg-go's ratelimiter).
        const COST_NS: i64 = 50_000_000;
        const MAX_TOKENS: i64 = COST_NS * 5;
        let now = Instant::now();
        let mut table = self.rate.lock().unwrap();
        if table.len() > 1024 {
            let stale: Vec<IpAddr> = table
                .iter()
                .filter(|(_, (t, _))| now.duration_since(*t) > Duration::from_secs(10))
                .map(|(k, _)| *k)
                .collect();
            for k in stale {
                table.remove(&k);
            }
        }
        let entry = table.entry(ip).or_insert((now, MAX_TOKENS - COST_NS));
        entry.1 += now.duration_since(entry.0).as_nanos() as i64;
        entry.0 = now;
        if entry.1 > MAX_TOKENS {
            entry.1 = MAX_TOKENS;
        }
        if entry.1 > COST_NS {
            entry.1 -= COST_NS;
            true
        } else {
            false
        }
    }

    fn timings(&self) -> Timings {
        let cfg = self.cfg.read().unwrap();
        Timings {
            rekey_after_time: cfg.rekey_after_time,
            rekey_timeout: cfg.rekey_timeout,
            reject_after_time: cfg.reject_after_time,
            keepalive_timeout: cfg.keepalive_timeout,
            max_handshake_attempts: cfg.max_handshake_attempts,
        }
    }
}

#[derive(Clone, Copy)]
struct Timings {
    rekey_after_time: UintRange,
    rekey_timeout: UintRange,
    reject_after_time: UintRange,
    keepalive_timeout: UintRange,
    max_handshake_attempts: UintRange,
}

impl Timings {
    fn rekey_min_timeout(&self) -> Duration {
        if self.rekey_timeout.is_zero() {
            REKEY_TIMEOUT
        } else {
            Duration::from_secs(self.rekey_timeout.lo as u64)
        }
    }
    fn retransmit(&self) -> Duration {
        if self.rekey_timeout.is_zero() {
            REKEY_TIMEOUT
        } else {
            Duration::from_secs(self.rekey_timeout.pick() as u64)
        }
    }
    fn keepalive(&self) -> Duration {
        if self.keepalive_timeout.is_zero() {
            KEEPALIVE_TIMEOUT
        } else {
            Duration::from_secs(self.keepalive_timeout.pick() as u64)
        }
    }
    /// Re-handshake delay used when a handshake starts from scratch
    /// (`KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` in the reference implementation).
    #[allow(dead_code)]
    fn new_handshake(&self) -> Duration {
        self.keepalive() + self.retransmit()
    }
    fn rekey_after(&self) -> Duration {
        if self.rekey_after_time.is_zero() {
            REKEY_AFTER_TIME
        } else {
            Duration::from_secs(self.rekey_after_time.pick() as u64)
        }
    }
    /// Session expiry: `reject_after_time` UAPI knob, else the protocol default.
    fn reject_after(&self) -> Duration {
        if self.reject_after_time.is_zero() {
            REJECT_AFTER_TIME
        } else {
            Duration::from_secs(self.reject_after_time.hi as u64)
        }
    }
    fn max_handshakes(&self) -> u32 {
        if self.max_handshake_attempts.is_zero() {
            MAX_TIMER_HANDSHAKES
        } else {
            self.max_handshake_attempts.pick()
        }
    }
    fn jitter(&self) -> Duration {
        Duration::from_millis((rand::u32() % REKEY_TIMEOUT_JITTER_MS) as u64)
    }
}

impl Device {
    /// Create a device on an existing TUN fd (the Android `VpnService` path) and
    /// apply the initial UAPI settings.
    pub fn new(tun_fd: RawFd, ifname: &str, settings: &str) -> Result<Device, String> {
        let mtu = detect_mtu(ifname, parsed_private_mtu(settings));
        let tun = TunDevice::from_fd(tun_fd, mtu).map_err(|e| format!("tun: {e}"))?;
        let cfg = RuntimeConfig::default();
        let checker = CookieChecker::new(&[0u8; 32]);
        let inner = Arc::new(Inner {
            tun: Arc::new(tun),
            ifname: ifname.to_string(),
            mtu,
            closed: AtomicBool::new(false),
            up: AtomicBool::new(false),
            cfg: RwLock::new(cfg),
            bind: RwLock::new(None),
            peers: RwLock::new(HashMap::new()),
            peers_by_id: RwLock::new(HashMap::new()),
            allowed: RwLock::new(AllowedIps::default()),
            index: RwLock::new(HashMap::new()),
            cookie_checker: RwLock::new(checker),
            rate: Mutex::new(HashMap::new()),
            load_window: Mutex::new((Instant::now(), 0)),
            next_peer_id: AtomicU64::new(1),
        });
        let device = Device { inner: inner.clone(), threads: Mutex::new(Vec::new()) };

        trace(&format!("Device::new({ifname}, mtu={mtu}) created"));
        device.ipc_set(settings)?;
        device.open_bind()?;
        trace(&format!("device up on {} (tun {})", ifname, tun_fd));
        inner.up.store(true, Ordering::Relaxed);
        device.spawn_threads();
        Ok(device)
    }

    fn spawn_threads(&self) {
        let mut threads = self.threads.lock().unwrap();
        // TUN reader.
        let dev = self.inner.clone();
        if let Ok(h) = std::thread::Builder::new().name("awg-tun".into()).spawn(move || tun_reader(dev)) {
            trace(&format!("tun reader thread spawned ({:?})", h.thread().name()));
            threads.push(h);
        } else {
            trace("FAILED to spawn tun reader");
        }
        // UDP readers.
        if let Some(bind) = self.inner.bind.read().unwrap().clone() {
            for (sock, fam) in [(&bind.v4, 4), (&bind.v6, 6)] {
                if let Some(sock) = sock {
                    let dev = self.inner.clone();
                    let sock = sock.clone();
                    let name = format!("awg-udp{fam}");
                    if let Ok(h) = std::thread::Builder::new().name(name).spawn(move || udp_reader(dev, sock)) {
                        threads.push(h);
                    }
                }
            }
        }
        // Timer ticker.
        let dev = self.inner.clone();
        if let Ok(h) = std::thread::Builder::new().name("awg-timers".into()).spawn(move || timers_loop(dev)) {
            threads.push(h);
        }
    }

    fn open_bind(&self) -> Result<(), String> {
        let port = self.inner.cfg.read().unwrap().listen_port;
        let mark = self.inner.cfg.read().unwrap().fwmark;
        let bind = Bind::open(port).map_err(|e| format!("failed to bind UDP socket on port {port}: {e}"))?;
        if mark != 0 {
            let _ = bind.set_mark(mark);
        }
        let actual = bind.port();
        self.inner.cfg.write().unwrap().listen_port = actual;
        *self.inner.bind.write().unwrap() = Some(Arc::new(bind));
        Ok(())
    }

    pub fn tun_name(&self) -> &str {
        &self.inner.ifname
    }

    /// Set `SO_MARK` on the UDP sockets (the `protect()` substitute).
    pub fn set_mark(&self, mark: u32) -> Result<(), String> {
        self.inner.cfg.write().unwrap().fwmark = mark;
        match self.inner.bind.read().unwrap().as_ref() {
            Some(bind) => bind.set_mark(mark).map_err(|e| e.to_string()),
            None => Err("no bind".into()),
        }
    }

    /// Statistics in UAPI `get=1` format (same data as `ipc_get`).
    pub fn stats(&self) -> String {
        self.ipc_get()
    }

    pub fn socket_v4(&self) -> i32 {
        self.inner
            .bind
            .read()
            .unwrap()
            .as_ref()
            .and_then(|b| b.v4.as_ref())
            .map(|s| s.raw_fd())
            .unwrap_or(-1)
    }

    pub fn socket_v6(&self) -> i32 {
        self.inner
            .bind
            .read()
            .unwrap()
            .as_ref()
            .and_then(|b| b.v6.as_ref())
            .map(|s| s.raw_fd())
            .unwrap_or(-1)
    }

    pub fn listen_port(&self) -> u16 {
        self.inner.cfg.read().unwrap().listen_port
    }

    /// Pin the endpoint of an existing peer (native host/CLI and tests; the app
    /// configures peers purely through the UAPI `ipc_set` path).
    ///
    /// Roaming stays enabled, like amneziawg-go: once authenticated packets
    /// arrive from a new address the endpoint follows them.
    pub fn set_peer_endpoint(&self, peer_pk: &PublicKey, endpoint: SocketAddr) -> Result<(), String> {
        let peer = self
            .inner
            .peer_by_key(peer_pk)
            .ok_or_else(|| "unknown peer".to_string())?;
        if peer.endpoint().is_none() {
            peer.timers.lock().unwrap().last_sent_any = Some(Instant::now());
        }
        peer.endpoint.write().unwrap().addr = Some(endpoint);
        Ok(())
    }

    /// The endpoint currently used for a peer (test/diagnostic helper).
    pub fn peer_endpoint(&self, peer_pk: &PublicKey) -> Option<SocketAddr> {
        self.inner.peer_by_key(peer_pk).and_then(|p| p.endpoint())
    }

    // -- configuration ------------------------------------------------------

    pub fn ipc_set(&self, settings: &str) -> Result<(), String> {
        let cfg = uapi::parse_set(settings)?;
        let inner = &self.inner;

        if let Some(pk) = cfg.private_key {
            let mut w = inner.cfg.write().unwrap();
            w.private_key = pk;
            drop(w);
            let public = crate::curve25519::public_key(pk);
            *inner.cookie_checker.write().unwrap() = CookieChecker::new(&public);
            // Recompute static-static secrets and expire old sessions.
            let peers: Vec<Arc<Peer>> = inner.peers.read().unwrap().values().cloned().collect();
            for peer in peers {
                let ss = crate::curve25519::shared_secret(pk, peer.public_key);
                peer.handshake.lock().unwrap().precomputed_static_static = ss.unwrap_or([0u8; 32]);
                self.expire_peer_session(&peer);
            }
        }

        {
            let mut w = inner.cfg.write().unwrap();
            if let Some(port) = cfg.listen_port {
                if port != w.listen_port {
                    w.listen_port = port;
                    drop(w);
                    self.rebind(port)?;
                }
            }
        }
        if let Some(mark) = cfg.fwmark {
            inner.cfg.write().unwrap().fwmark = mark;
            if let Some(bind) = inner.bind.read().unwrap().as_ref() {
                let _ = bind.set_mark(mark);
            }
        }

        cfg.obfuscation.apply_to(&mut inner.cfg.write().unwrap().obf)?;
        {
            let mut w = inner.cfg.write().unwrap();
            if let Some(v) = cfg.obfuscation.random_trailers {
                w.obf.random_trailers = v;
            }
            if let Some(v) = cfg.obfuscation.disable_cookies {
                w.disable_cookies = v;
            }
            if let Some(v) = cfg.obfuscation.rekey_after_time {
                w.rekey_after_time = v;
            }
            if let Some(v) = cfg.obfuscation.rekey_timeout {
                w.rekey_timeout = v;
            }
            if let Some(v) = cfg.obfuscation.reject_after_time {
                w.reject_after_time = v;
            }
            if let Some(v) = cfg.obfuscation.keepalive_timeout {
                w.keepalive_timeout = v;
            }
            if let Some(v) = cfg.obfuscation.max_handshake_attempts {
                w.max_handshake_attempts = v;
            }
        }

        if cfg.replace_peers {
            self.remove_all_peers();
        }
        for peer_cfg in cfg.peers {
            self.upsert_peer(peer_cfg)?;
        }
        Ok(())
    }

    fn rebind(&self, port: u16) -> Result<(), String> {
        let mark = self.inner.cfg.read().unwrap().fwmark;
        let bind = Bind::open(port).map_err(|e| format!("failed to set listen_port: {e}"))?;
        if mark != 0 {
            let _ = bind.set_mark(mark);
        }
        let actual = bind.port();
        self.inner.cfg.write().unwrap().listen_port = actual;
        let bind = Arc::new(bind);
        *self.inner.bind.write().unwrap() = Some(bind.clone());
        // Start readers for the new sockets.
        let mut threads = self.threads.lock().unwrap();
        if let Some(s) = bind.v4.clone() {
            let dev = self.inner.clone();
            if let Ok(h) = std::thread::Builder::new().name("awg-udp4".into()).spawn(move || udp_reader(dev, s)) {
                threads.push(h);
            }
        }
        if let Some(s) = bind.v6.clone() {
            let dev = self.inner.clone();
            if let Ok(h) = std::thread::Builder::new().name("awg-udp6".into()).spawn(move || udp_reader(dev, s)) {
                threads.push(h);
            }
        }
        Ok(())
    }

    fn upsert_peer(&self, cfg: PeerConfig) -> Result<(), String> {
        trace(&format!("upsert peer {}", short_key(&cfg.public_key)));
        let obf = self.inner.obf();
        let peer = match self.inner.peer_by_key(&cfg.public_key) {
            Some(p) => p,
            None => {
                let id = self.inner.next_peer_id.fetch_add(1, Ordering::Relaxed);
                let peer = Peer::new(id, cfg.public_key, &obf);
                let ss = crate::curve25519::shared_secret(self.inner.private_key(), cfg.public_key);
                peer.handshake.lock().unwrap().precomputed_static_static = ss.unwrap_or([0u8; 32]);
                self.inner.peers.write().unwrap().insert(cfg.public_key, peer.clone());
                self.inner.peers_by_id.write().unwrap().insert(id, peer.clone());
                peer
            }
        };

        {
            let mut hs = peer.handshake.lock().unwrap();
            if let Some(psk) = cfg.preshared_key {
                hs.preshared_key = psk;
            }
        }
        if let Some(ep) = cfg.endpoint {
            let mut e = peer.endpoint.write().unwrap();
            e.addr = Some(ep);
        }
        *peer.persistent_keepalive.write().unwrap() = cfg.persistent_keepalive_interval;
        if !cfg.persistent_keepalive_interval.is_zero() {
            let interval = cfg.persistent_keepalive_interval.pick() as u64;
            let mut t = peer.timers.lock().unwrap();
            t.persistent_keepalive_next = Some(Instant::now() + Duration::from_secs(interval));
        }

        {
            let mut allowed = self.inner.allowed.write().unwrap();
            for (prefix, add) in &cfg.allowed_ips {
                if *add {
                    allowed.insert(*prefix, peer.id);
                } else {
                    allowed.remove(*prefix, peer.id);
                }
            }
        }

        // Broken mobile semantics: configured endpoints stop roaming (matches
        // amneziawg-go's DisableSomeRoamingForBrokenMobileSemantics as used by
        // the Android app right after IpcSet).
        if self.inner.cfg.read().unwrap().broken_mobile_semantics && cfg.endpoint.is_some() {
            peer.endpoint.write().unwrap().disable_roaming = true;
        }
        Ok(())
    }

    fn remove_peer(&self, peer: &Arc<Peer>) {
        self.inner.allowed.write().unwrap().remove_peer(peer.id);
        self.expire_peer_session(peer);
        self.inner.peers.write().unwrap().remove(&peer.public_key);
        self.inner.peers_by_id.write().unwrap().remove(&peer.id);
    }

    fn remove_all_peers(&self) {
        let peers: Vec<Arc<Peer>> = self.inner.peers.read().unwrap().values().cloned().collect();
        for p in peers {
            self.remove_peer(&p);
        }
    }

    fn expire_peer_session(&self, peer: &Arc<Peer>) {
        let dropped = {
            let mut keypairs = peer.keypairs.write().unwrap();
            let dropped: Vec<Arc<Keypair>> = [keypairs.current.take(), keypairs.previous.take(), keypairs.next.take()]
                .into_iter()
                .flatten()
                .collect();
            dropped
        };
        for kp in dropped {
            self.inner.index_remove_if_keypair(kp.local_index, Arc::as_ptr(&kp));
        }
        let mut hs = peer.handshake.lock().unwrap();
        if hs.local_index != 0 {
            self.inner.index.write().unwrap().remove(&hs.local_index);
        }
        hs.clear();
    }

    // -- packet processing --------------------------------------------------

    fn send_to(&self, peer: &Peer, packet: &[u8]) -> std::io::Result<()> {
        let ep = match peer.backend_endpoint() {
            Some(e) => e,
            None => {
                return Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "no known endpoint for peer"))
            }
        };
        let bind = self.inner.bind.read().unwrap().clone();
        match bind {
            Some(b) => {
                b.send(packet, ep)?;
                Ok(())
            }
            None => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "no bind")),
        }
    }

    /// Encrypt and transmit one IP packet for a peer.
    fn send_data(&self, peer: &Arc<Peer>, packet: &[u8]) {
        let timings = self.inner.timings();
        let kp = {
            let guard = peer.keypairs.read().unwrap();
            match guard.current() {
                Some(k) if !k.expired() => k,
                _ => {
                    drop(guard);
                    self.send_handshake_initiation(peer, false);
                    return;
                }
            }
        };
        let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
        if nonce >= REJECT_AFTER_MESSAGES {
            kp.send_nonce.store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
            self.send_handshake_initiation(peer, false);
            return;
        }

        let obf = self.inner.obf();
        let s4 = obf.s4 as usize;
        // Padding order (amneziawg-go): content_padding_addition, then
        // random_trailers, then 16-byte alignment.  The bytes always live
        // inside the AEAD-sealed payload, never after it.
        let udp_window = peer.udp_window.load(Ordering::Relaxed) as usize;
        let pad = obf.transport_padding(packet.len(), udp_window, self.inner.mtu);

        let mut content = Vec::with_capacity(packet.len() + pad);
        content.extend_from_slice(packet);
        content.resize(packet.len() + pad, 0);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&nonce.to_le_bytes());
        let ct = aead_seal(&kp.send, &nonce_bytes, &content, &[]);

        let mut out = vec![0u8; s4 + TRANSPORT_HEADER_LEN + ct.len()];
        random_bytes(&mut out[..s4]);
        let header = &mut out[s4..s4 + TRANSPORT_HEADER_LEN];
        header[0..4].copy_from_slice(&obf.h4.pick().to_le_bytes());
        header[4..8].copy_from_slice(&kp.remote_index.to_le_bytes());
        header[8..16].copy_from_slice(&nonce.to_le_bytes());
        let end = s4 + TRANSPORT_HEADER_LEN;
        out[end..].copy_from_slice(&ct);

        if let Some(key) = obf.header_protection_key {
            let salt: [u8; 12] = out[..12].try_into().unwrap_or([0u8; 12]);
            ChaCha20Keystream::new(&key, &salt).apply(&mut out[s4..s4 + TRANSPORT_HEADER_LEN]);
        }
        // Note: transport packets never get a random trailer: amneziawg-go
        // authenticates the whole datagram, so anything appended would break
        // the AEAD tag on the receiving side.

        match self.send_to(peer, &out) {
            Ok(()) => {
                peer.tx_bytes.fetch_add(out.len() as u64, Ordering::Relaxed);
                {
                    let mut t = peer.timers.lock().unwrap();
                    t.last_sent_any = Some(Instant::now());
                    t.keepalive_deadline = None;
                    t.data_sent_since_handshake = true;
                }
                self.arm_persistent_keepalive(peer);
            }
            Err(e) => trace(&format!("failed to send data packet: {e}")),
        }
        let _ = timings;
    }

    fn arm_persistent_keepalive(&self, peer: &Arc<Peer>) {
        let range = *peer.persistent_keepalive.read().unwrap();
        if range.is_zero() {
            return;
        }
        let interval = Duration::from_secs(range.pick() as u64);
        let mut t = peer.timers.lock().unwrap();
        t.persistent_keepalive_next = Some(Instant::now() + interval);
    }

    fn send_keepalive(&self, peer: &Arc<Peer>) {
        let kp = {
            let guard = peer.keypairs.read().unwrap();
            match guard.current() {
                Some(k) if !k.expired() => k,
                _ => return,
            }
        };
        let obf = self.inner.obf();
        let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
        if nonce >= REJECT_AFTER_MESSAGES {
            return;
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&nonce.to_le_bytes());
        let ct = aead_seal(&kp.send, &nonce_bytes, &[], &[]);
        let s4 = obf.s4 as usize;
        let mut out = vec![0u8; s4 + TRANSPORT_HEADER_LEN + ct.len()];
        random_bytes(&mut out[..s4]);
        let header = &mut out[s4..s4 + TRANSPORT_HEADER_LEN];
        header[0..4].copy_from_slice(&obf.h4.pick().to_le_bytes());
        header[4..8].copy_from_slice(&kp.remote_index.to_le_bytes());
        header[8..16].copy_from_slice(&nonce.to_le_bytes());
        out[s4 + TRANSPORT_HEADER_LEN..].copy_from_slice(&ct);
        if let Some(key) = obf.header_protection_key {
            let salt: [u8; 12] = out[..12].try_into().unwrap_or([0u8; 12]);
            ChaCha20Keystream::new(&key, &salt).apply(&mut out[s4..s4 + TRANSPORT_HEADER_LEN]);
        }
        if let Ok(()) = self.send_to(peer, &out) {
            peer.tx_bytes.fetch_add(out.len() as u64, Ordering::Relaxed);
            let mut t = peer.timers.lock().unwrap();
            t.last_sent_any = Some(Instant::now());
            t.keepalive_deadline = None;
        }
        self.arm_persistent_keepalive(peer);
    }

    fn send_handshake_initiation(&self, peer: &Arc<Peer>, is_retry: bool) {
        if self.inner.closed() || !self.inner.up.load(Ordering::Relaxed) {
            return;
        }
        let timings = self.inner.timings();
        let now = Instant::now();
        {
            let mut hs = peer.handshake.lock().unwrap();
            if let Some(last) = hs.last_sent_handshake {
                if now.duration_since(last) < timings.rekey_min_timeout() && !is_retry {
                    return;
                }
            }
            hs.last_sent_handshake = Some(now);
        }
        if !is_retry {
            let mut t = peer.timers.lock().unwrap();
            t.handshake_attempts = 0;
            t.max_handshake_attempts = timings.max_handshakes();
        }

        let index = self.inner.new_index(peer, IndexSlot::Handshake);
        let obf = self.inner.obf();
        let window = peer.udp_window.load(Ordering::Relaxed) as usize;
        let trailer = obf.trailer_len(INITIATION_LEN + obf.s1 as usize, window);
        let packet = {
            let mut hs = peer.handshake.lock().unwrap();
            hs.local_index = index;
            hs.create_initiation(&self.inner.private_key(), index, &obf, trailer)
        };
        let packet = match packet {
            Ok(p) => p,
            Err(e) => {
                trace(&format!("failed to create initiation: {e}"));
                self.inner.index.write().unwrap().remove(&index);
                return;
            }
        };

        // CPS + junk packets, then the initiation itself.
        let mut batch = obf.ipacket_packets();
        batch.extend(obf.junk_packets());
        batch.push(packet);
        let mut sent_any = false;
        for p in &batch {
            if self.send_to(peer, p).is_ok() {
                peer.tx_bytes.fetch_add(p.len() as u64, Ordering::Relaxed);
                sent_any = true;
            }
        }
        if !sent_any {
            self.inner.index.write().unwrap().remove(&index);
            return;
        }
        trace(&format!("handshake initiation sent to {:?}", peer.endpoint()));
        let mut t = peer.timers.lock().unwrap();
        t.retransmit_at = Some(now + timings.retransmit() + timings.jitter());
        t.last_sent_any = Some(now);
    }

    fn send_handshake_response(&self, peer: &Arc<Peer>, from: SocketAddr) {
        let index = self.inner.new_index(peer, IndexSlot::Handshake);
        let obf = self.inner.obf();
        let window = peer.udp_window.load(Ordering::Relaxed) as usize;
        let trailer = obf.trailer_len(RESPONSE_LEN + obf.s2 as usize, window);
        let packet = {
            let mut hs = peer.handshake.lock().unwrap();
            hs.local_index = index;
            hs.create_response(index, &obf, trailer)
        };
        match packet {
            Ok(p) => {
                if self.send_to(peer, &p).is_ok() {
                    peer.tx_bytes.fetch_add(p.len() as u64, Ordering::Relaxed);
                    // Derive the session right away (the initiator will use it).
                    let derived = peer.handshake.lock().unwrap().begin_symmetric_session();
                    if let Some((send, recv, is_initiator)) = derived {
                        self.install_keypair(peer, send, recv, is_initiator, index);
                        trace(&format!("handshake response sent to {from}"));
                        peer.timers.lock().unwrap().retransmit_at = None;
                    }
                }
            }
            Err(e) => {
                trace(&format!("failed to create response: {e}"));
                self.inner.index.write().unwrap().remove(&index);
            }
        }
    }

    fn install_keypair(&self, peer: &Arc<Peer>, send: [u8; 32], recv: [u8; 32], is_initiator: bool, local_index: u32) {
        let (remote_index, _) = {
            let hs = peer.handshake.lock().unwrap();
            (hs.remote_index, hs.local_index)
        };
        let kp = Arc::new(Keypair {
            send,
            receive: recv,
            send_nonce: AtomicU64::new(0),
            replay: Mutex::new(ReplayFilter::default()),
            created: Instant::now(),
            local_index,
            remote_index,
            is_initiator,
        });
        let dropped = {
            let mut guard = peer.keypairs.write().unwrap();
            guard.install(kp.clone())
        };
        trace(&format!("[{}] keypair installed (initiator={is_initiator}, idx={local_index})", self.inner.ifname));
        self.inner.index_insert(local_index, IndexEntry { peer_id: peer.id, slot: IndexSlot::Keypair(kp) });
        for old in dropped {
            self.inner.index_remove_if_keypair(old.local_index, Arc::as_ptr(&old));
        }
    }

    fn handle_udp(self: &Arc<Self>, mut buf: Vec<u8>, from: SocketAddr) {
        if self.inner.closed() {
            return;
        }
        let obf = self.inner.obf();
        let info = match determine_packet_type(&obf, &mut buf) {
            Some(i) => i,
            None => return,
        };
        let pad = info.padding;
        let cfg_private = self.inner.private_key();
        match info.msg_type {
            MSG_TRANSPORT => {
                if buf.len() < pad + TRANSPORT_HEADER_LEN + 16 {
                    return;
                }
                let packet = &mut buf[pad..];
                let receiver = u32::from_le_bytes(packet[4..8].try_into().unwrap());
                let entry = match self.inner.index_lookup(receiver) {
                    Some(e) => e,
                    None => {
                        trace(&format!("transport for unknown receiver {receiver}"));
                        return;
                    }
                };
                let (peer, kp) = match entry.slot {
                    IndexSlot::Keypair(kp) => match self.inner.peer_by_id(entry.peer_id) {
                        Some(p) => (p, kp),
                        None => return,
                    },
                    IndexSlot::Handshake => {
                        trace("transport for handshake index");
                        return;
                    }
                };
                if kp.expired() {
                    trace("transport on expired keypair");
                    return;
                }
                let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
                // Noise nonce = 4 zero bytes || 64-bit little-endian counter.
                let mut nonce_bytes = [0u8; 12];
                nonce_bytes[4..].copy_from_slice(&counter.to_le_bytes());
                let content = &packet[TRANSPORT_HEADER_LEN..];
                let plain = match aead_open(&kp.receive, &nonce_bytes, content, &[]) {
                    Some(p) => p,
                    None => return,
                };
                {
                    let mut replay = kp.replay.lock().unwrap();
                    if !replay.validate_counter(counter, REJECT_AFTER_MESSAGES) {
                        trace(&format!("replay reject, counter {counter}"));
                        return;
                    }
                }
                peer.rx_bytes.fetch_add((pad + TRANSPORT_HEADER_LEN + content.len()) as u64, Ordering::Relaxed);
                let window = pad + TRANSPORT_HEADER_LEN + plain.len();
                if (peer.udp_window.load(Ordering::Relaxed) as usize) < window {
                    peer.udp_window.store(window as u32, Ordering::Relaxed);
                }
                if plain.is_empty() || plain[0] == 0 {
                    trace("keepalive received");
                    peer.set_endpoint(from);
                    self.note_rx(&peer);
                    return;
                }
                // Validate the packet and write it to the tun device.
                let len = match plain[0] >> 4 {
                    4 => {
                        if plain.len() < 20 {
                            return;
                        }
                        let total = u16::from_be_bytes([plain[2], plain[3]]) as usize;
                        if total < 20 || total > plain.len() {
                            return;
                        }
                        total
                    }
                    6 => {
                        if plain.len() < 40 {
                            return;
                        }
                        let total = u16::from_be_bytes([plain[4], plain[5]]) as usize + 40;
                        if total > plain.len() {
                            return;
                        }
                        total
                    }
                    _ => return,
                };
                let src = {
                    let ip = &plain[..len];
                    if ip[0] >> 4 == 4 {
                        IpAddr::V4([ip[12], ip[13], ip[14], ip[15]])
                    } else {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(&ip[8..24]);
                        IpAddr::V6(a)
                    }
                };
                let allowed = self.inner.allowed.read().unwrap();
                if allowed.lookup(src) != Some(peer.id) {
                    trace("packet with disallowed source address");
                    return;
                }
                drop(allowed);
                if let Err(e) = self.inner.tun.write(&plain[..len]) {
                    trace(&format!("failed to write to tun: {e}"));
                }
                peer.set_endpoint(from);
                // First authenticated packet on a responder keypair completes the handshake.
                let promoted_old = peer.keypairs.write().unwrap().promote_next(&kp);
                if let Some(old) = &promoted_old {
                    self.inner.index_remove_if_keypair(old.local_index, Arc::as_ptr(old));
                }
                let promoted = promoted_old.is_some();
                if promoted || kp.is_initiator {
                    self.mark_handshake_complete(&peer);
                }
                self.note_rx(&peer);
            }
            MSG_INITIATION => {
                if info.msg_len != INITIATION_LEN {
                    return;
                }
                let msg = &mut buf[pad..pad + INITIATION_LEN];
                let under_load = self.inner.is_under_load();
                let disable_cookies = self.inner.cfg.read().unwrap().disable_cookies;
                {
                    let checker = self.inner.cookie_checker.read().unwrap();
                    if !checker.check_mac1(msg) {
                        trace("invalid mac1");
                        return;
                    }
                    if under_load && !disable_cookies {
                        let src = ipaddr_bytes(from.ip());
                        if !checker.check_mac2(msg, &src) {
                            let recv = u32::from_le_bytes(msg[4..8].try_into().unwrap());
                            let reply = self
                                .inner
                                .cookie_checker
                                .write()
                                .unwrap()
                                .create_reply(msg, recv, &src, MSG_COOKIE_REPLY);
                            if let Some(p) = reply {
                                let _ = self.send_raw(&p, from);
                            }
                            return;
                        }
                        if !self.inner.rate_allow(uapi::parse_ip(&from.ip().to_string()).unwrap_or(IpAddr::V4([0; 4]))) {
                            return;
                        }
                    }
                }
                // The first phase only needs our static private key; the peer
                // specific second phase below decrypts the timestamp.
                let parser = Handshake::new([0u8; 32]);
                let consumed = match parser.consume_initiation(&cfg_private, msg) {
                    Some(c) => c,
                    None => return,
                };
                let peer = match self.inner.peer_by_key(&consumed.peer_pk) {
                    Some(p) => p,
                    None => {
                        trace("initiation from unknown peer");
                        return;
                    }
                };
                let ts = {
                    let mut hs = peer.handshake.lock().unwrap();
                    hs.finish_consume_initiation(&consumed, msg)
                };
                if ts.is_none() {
                    return;
                }
                peer.set_endpoint(from);
                peer.rx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
                trace(&format!("handshake initiation received from {from}"));
                self.send_handshake_response(&peer, from);
            }
            MSG_RESPONSE => {
                if info.msg_len != RESPONSE_LEN {
                    return;
                }
                let msg = &buf[pad..pad + RESPONSE_LEN];
                let receiver = u32::from_le_bytes(msg[8..12].try_into().unwrap());
                let entry = match self.inner.index_lookup(receiver) {
                    Some(e) => e,
                    None => {
                        trace(&format!("transport for unknown receiver {receiver}"));
                        return;
                    }
                };
                if !matches!(entry.slot, IndexSlot::Handshake) {
                    return;
                }
                let peer = match self.inner.peer_by_id(entry.peer_id) {
                    Some(p) => p,
                    None => return,
                };
                {
                    let checker = self.inner.cookie_checker.read().unwrap();
                    if !checker.check_mac1(msg) {
                        return;
                    }
                }
                let (sender, local_index, derived) = {
                    let mut hs = peer.handshake.lock().unwrap();
                    let (sender, _receiver) = match hs.consume_response(&cfg_private, msg) {
                        Some(v) => v,
                        None => return,
                    };
                    let local_index = hs.local_index;
                    let derived = hs.begin_symmetric_session();
                    (sender, local_index, derived)
                };
                if let Some((send, recv, is_initiator)) = derived {
                    self.install_keypair(&peer, send, recv, is_initiator, local_index);
                    peer.set_endpoint(from);
                    peer.rx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
                    self.mark_handshake_complete(&peer);
                    self.send_keepalive(&peer);
                    trace(&format!("handshake response received from {from} (sender {sender})"));
                }
            }
            MSG_COOKIE_REPLY => {
                if info.msg_len != COOKIE_REPLY_LEN {
                    return;
                }
                let msg = &buf[pad..pad + COOKIE_REPLY_LEN];
                let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
                let entry = match self.inner.index_lookup(receiver) {
                    Some(e) => e,
                    None => {
                        trace(&format!("transport for unknown receiver {receiver}"));
                        return;
                    }
                };
                if !matches!(entry.slot, IndexSlot::Handshake) {
                    return;
                }
                let peer = match self.inner.peer_by_id(entry.peer_id) {
                    Some(p) => p,
                    None => return,
                };
                let nonce: [u8; 24] = msg[8..32].try_into().unwrap();
                let ct: [u8; 32] = msg[32..64].try_into().unwrap();
                let ok = {
                    let mut hs = peer.handshake.lock().unwrap();
                    hs.cookie_generator.consume_reply(&nonce, &ct)
                };
                trace(&format!("cookie reply consumed: {ok}"));
            }
            _ => {}
        }
    }

    fn send_raw(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<()> {
        let bind = self.inner.bind.read().unwrap().clone();
        match bind {
            Some(b) => b.send(buf, to).map(|_| ()),
            None => Ok(()),
        }
    }

    fn note_rx(&self, peer: &Arc<Peer>) {
        let timings = self.inner.timings();
        let mut t = peer.timers.lock().unwrap();
        if t.keepalive_deadline.is_none() {
            t.keepalive_deadline = Some(Instant::now() + timings.keepalive());
        }
        drop(t);
        self.arm_persistent_keepalive(peer);
    }

    fn mark_handshake_complete(&self, peer: &Arc<Peer>) {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        peer.last_handshake_ns.store(now_ns, Ordering::Relaxed);
        let mut t = peer.timers.lock().unwrap();
        t.handshake_attempts = 0;
        t.retransmit_at = None;
        t.data_sent_since_handshake = false;
        drop(t);
        self.arm_persistent_keepalive(peer);
    }

    /// Routes an outbound packet from the TUN device.
    fn route_outbound(self: &Arc<Self>, packet: &[u8]) {
        trace(&format!("routing outbound packet ({} bytes) for {}", packet.len(), self.inner.ifname));
        let peer_id = {
            let allowed = self.inner.allowed.read().unwrap();
            allowed.lookup_packet(packet).map(|(id, _)| id)
        };
        let peer = match peer_id.and_then(|id| self.inner.peer_by_id(id)) {
            Some(p) => p,
            None => {
                trace("no peer for outbound packet (allowed-ips miss)");
                return;
            }
        };
        let has_key = peer.keypairs.read().unwrap().current().is_some();
        if !has_key {
            {
                let mut staged = peer.staged.lock().unwrap();
                if staged.len() >= MAX_STAGED {
                    staged.pop_front();
                }
                staged.push_back(packet.to_vec());
            }
            self.send_handshake_initiation(&peer, false);
            return;
        }
        self.send_data(&peer, packet);
    }

    fn timer_tick(self: &Arc<Self>) {
        if self.inner.closed() {
            return;
        }
        let timings = self.inner.timings();
        let peers: Vec<Arc<Peer>> = self.inner.peers.read().unwrap().values().cloned().collect();
        let now = Instant::now();
        for peer in peers {
            let has_endpoint = peer.backend_endpoint().is_some();
            let mut send_ka = false;
            let mut send_init = false;
            let mut give_up = false;
            {
                let mut t = peer.timers.lock().unwrap();
                if let Some(at) = t.retransmit_at {
                    if now >= at {
                        if t.handshake_attempts >= t.max_handshake_attempts.max(1) {
                            give_up = true;
                            t.retransmit_at = None;
                        } else {
                            t.handshake_attempts += 1;
                            send_init = true;
                            t.retransmit_at = Some(now + timings.retransmit() + timings.jitter());
                        }
                    }
                }
                if let Some(dl) = t.keepalive_deadline {
                    if now >= dl {
                        send_ka = true;
                        t.keepalive_deadline = None;
                    }
                }
                if let (Some(next), false) = (t.persistent_keepalive_next, send_ka) {
                    if now >= next {
                        send_ka = true;
                        let range = *peer.persistent_keepalive.read().unwrap();
                        let interval = Duration::from_secs(range.pick().max(1) as u64);
                        t.persistent_keepalive_next = Some(now + interval);
                    }
                }
                // Rekey by time for the initiator.
                if let Some(kp) = peer.keypairs.read().unwrap().current() {
                    if kp.is_initiator && kp.created.elapsed() >= timings.rekey_after() {
                        send_init = true;
                    }
                    if kp.created.elapsed() >= timings.reject_after() {
                        // Session is over: force a fresh handshake and drop staged data.
                        t.data_sent_since_handshake = false;
                        send_init = kp.is_initiator;
                    }
                }
            }
            if give_up {
                trace(&format!("peer {}: handshake did not complete, giving up", short_key(&peer.public_key)));
                let mut staged = peer.staged.lock().unwrap();
                staged.clear();
                continue;
            }
            if send_init && has_endpoint {
                self.send_handshake_initiation(&peer, true);
            }
            if send_ka {
                self.send_keepalive(&peer);
            }
            // Flush staged packets once a session exists.
            let has_key = peer.keypairs.read().unwrap().current().is_some();
            if has_key {
                let batch: Vec<Vec<u8>> = {
                    let mut staged = peer.staged.lock().unwrap();
                    staged.drain(..).collect()
                };
                for p in batch {
                    self.send_data(&peer, &p);
                }
            }
        }
    }

    // -- UAPI GET -----------------------------------------------------------

    pub fn ipc_get(&self) -> String {
        let mut out = String::new();
        let cfg = self.inner.cfg.read().unwrap();
        if cfg.private_key.iter().any(|&b| b != 0) {
            out.push_str(&format!("private_key={}\n", uapi::hex_encode(&cfg.private_key)));
        }
        if cfg.listen_port != 0 {
            out.push_str(&format!("listen_port={}\n", cfg.listen_port));
        }
        if cfg.fwmark != 0 {
            out.push_str(&format!("fwmark={}\n", cfg.fwmark));
        }
        let obf = &cfg.obf;
        if obf.junk_count != 0 {
            out.push_str(&format!("jc={}\n", obf.junk_count));
        }
        if obf.junk_min != 0 {
            out.push_str(&format!("jmin={}\n", obf.junk_min));
        }
        if obf.junk_max != 0 {
            out.push_str(&format!("jmax={}\n", obf.junk_max));
        }
        if obf.s1 != 0 {
            out.push_str(&format!("s1={}\n", obf.s1));
        }
        if obf.s2 != 0 {
            out.push_str(&format!("s2={}\n", obf.s2));
        }
        if obf.s3 != 0 {
            out.push_str(&format!("s3={}\n", obf.s3));
        }
        if obf.s4 != 0 {
            out.push_str(&format!("s4={}\n", obf.s4));
        }
        if !obf.h1.is_zero() {
            out.push_str(&format!("h1={}\n", obf.h1.as_string()));
        }
        if !obf.h2.is_zero() {
            out.push_str(&format!("h2={}\n", obf.h2.as_string()));
        }
        if !obf.h3.is_zero() {
            out.push_str(&format!("h3={}\n", obf.h3.as_string()));
        }
        if !obf.h4.is_zero() {
            out.push_str(&format!("h4={}\n", obf.h4.as_string()));
        }
        for (i, ip) in obf.ipackets.iter().enumerate() {
            if let Some(chain) = ip {
                out.push_str(&format!("i{}={}\n", i + 1, chain.spec));
            }
        }
        if let Some(key) = obf.header_protection_key {
            out.push_str(&format!("header_protection_key={}\n", uapi::hex_encode(&key)));
        }
        if !obf.content_padding_addition.is_zero() {
            out.push_str(&format!("content_padding_addition={}\n", obf.content_padding_addition.as_string()));
        }
        if obf.random_trailers {
            out.push_str("random_trailers=1\n");
        }
        if cfg.disable_cookies {
            out.push_str("disable_cookies=1\n");
        }
        if !cfg.rekey_after_time.is_zero() {
            out.push_str(&format!("rekey_after_time={}\n", cfg.rekey_after_time.as_string()));
        }
        if !cfg.rekey_timeout.is_zero() {
            out.push_str(&format!("rekey_timeout={}\n", cfg.rekey_timeout.as_string()));
        }
        if !cfg.reject_after_time.is_zero() {
            out.push_str(&format!("reject_after_time={}\n", cfg.reject_after_time.as_string()));
        }
        if !cfg.keepalive_timeout.is_zero() {
            out.push_str(&format!("keepalive_timeout={}\n", cfg.keepalive_timeout.as_string()));
        }
        if !cfg.max_handshake_attempts.is_zero() {
            out.push_str(&format!("max_handshake_attempts={}\n", cfg.max_handshake_attempts.as_string()));
        }
        drop(cfg);

        let peers: Vec<Arc<Peer>> = self.inner.peers.read().unwrap().values().cloned().collect();
        let allowed = self.inner.allowed.read().unwrap();
        for peer in peers {
            out.push_str(&format!("public_key={}\n", uapi::hex_encode(&peer.public_key)));
            let psk = peer.handshake.lock().unwrap().preshared_key;
            if psk.iter().any(|&b| b != 0) {
                out.push_str(&format!("preshared_key={}\n", uapi::hex_encode(&psk)));
            }
            out.push_str("protocol_version=1\n");
            if let Some(ep) = peer.backend_endpoint() {
                out.push_str(&format!("endpoint={}\n", ep));
            }
            let (secs, nsecs) = peer.last_handshake_secs();
            out.push_str(&format!("last_handshake_time_sec={secs}\n"));
            out.push_str(&format!("last_handshake_time_nsec={nsecs}\n"));
            out.push_str(&format!("tx_bytes={}\n", peer.tx_bytes.load(Ordering::Relaxed)));
            out.push_str(&format!("rx_bytes={}\n", peer.rx_bytes.load(Ordering::Relaxed)));
            let pka = *peer.persistent_keepalive.read().unwrap();
            if !pka.is_zero() {
                out.push_str(&format!("persistent_keepalive_interval={}\n", pka.as_string()));
            }
            for prefix in allowed.prefixes_for(peer.id) {
                out.push_str(&format!("allowed_ip={prefix}\n"));
            }
        }
        out.push('\n');
        out
    }

    pub fn close(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.inner.up.store(false, Ordering::Relaxed);
        trace("device closing");
        // Wake the readers by dropping the sockets; the threads exit on the flag.
        *self.inner.bind.write().unwrap() = None;
        let mut threads = self.threads.lock().unwrap();
        for h in threads.drain(..) {
            let _ = h.join();
        }
        trace("device closed");
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.close();
    }
}

fn ipaddr_bytes(ip: std::net::IpAddr) -> Vec<u8> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let mut b = vec![4];
            b.extend_from_slice(&v4.octets());
            b
        }
        std::net::IpAddr::V6(v6) => {
            let mut b = vec![6];
            b.extend_from_slice(&v6.octets());
            b
        }
    }
}

fn detect_mtu(ifname: &str, fallback: Option<u16>) -> usize {
    let path = format!("/sys/class/net/{ifname}/mtu");
    if let Ok(s) = std::fs::read_to_string(path) {
        if let Ok(v) = s.trim().parse::<usize>() {
            if v > 0 {
                return v.min(MAX_CONTENT);
            }
        }
    }
    match fallback {
        Some(v) => v as usize,
        None => 1420,
    }
}

fn parsed_private_mtu(settings: &str) -> Option<u16> {
    for line in settings.lines() {
        if let Some(v) = line.strip_prefix("mtu=") {
            return v.trim().parse().ok();
        }
    }
    None
}

fn short_key(key: &PublicKey) -> String {
    let hex = uapi::hex_encode(&key[..4]);
    format!("{hex}…")
}

pub fn trace(msg: &str) {
    #[cfg(not(target_os = "android"))]
    {
        if std::env::var_os("AWG_TRACE").is_some() {
            eprintln!("[awg-trace] {msg}");
        }
    }
    #[cfg(target_os = "android")]
    {
        crate::jni::log_debug(msg);
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = msg;
    }
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------

fn udp_reader(device: Arc<Inner>, sock: Arc<UdpSock>) {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        if device.closed() {
            return;
        }
        match sock.recv(&mut buf) {
            Ok(Some((n, from))) => {
                // `handle_udp` needs the full device, so it is invoked through
                // the small shim below.
                let mut data = buf[..n].to_vec();
                dispatch(&device, &mut data, from);
            }
            Ok(None) | Err(_) => {
                // Drain the socket, then park in `poll()` instead of spinning;
                // a 100 ms timeout keeps shutdown responsive.
                if device.closed() {
                    return;
                }
                if let Err(e) = crate::bind::wait_readable(sock.raw_fd(), 100) {
                    trace(&format!("udp poll failed: {e}"));
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

fn tun_reader(device: Arc<Inner>) {
    let mut buf = vec![0u8; MAX_CONTENT + 128];
    loop {
        if device.closed() {
            return;
        }
        match device.tun.read(&mut buf) {
            Ok(n) if n > 0 => dispatch_tun(&device, &buf[..n]),
            Ok(_) => {
                // EAGAIN: wait for the interface to become readable.
                if device.closed() {
                    return;
                }
                if let Err(e) = device.tun.wait_readable(100) {
                    trace(&format!("tun poll failed: {e}"));
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    if let Err(e) = device.tun.wait_readable(100) {
                        trace(&format!("tun poll failed: {e}"));
                        std::thread::sleep(Duration::from_millis(10));
                    }
                } else if device.closed() {
                    return;
                } else {
                    trace(&format!("tun read failed: {e}"));
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

fn timers_loop(device: Arc<Inner>) {
    while !device.closed() {
        std::thread::sleep(Duration::from_millis(20));
        if let Some(dev) = device.upgrade_ref() {
            dev.timer_tick();
        }
    }
}

// The threads only hold `Arc<Inner>`; to call the `Device` methods we need the
// `Arc<Device>`. A weak global slot bridges them (there is at most one device
// per process from the app's point of view, but the slot is a map keyed by
// pointer identity to support multiple tunnels).
static DEVICES: Mutex<Option<Vec<(usize, std::sync::Weak<Device>)>>> = Mutex::new(None);

fn register_device(dev: &Arc<Device>) {
    let mut guard = DEVICES.lock().unwrap();
    let list = guard.get_or_insert_with(Vec::new);
    list.push((Arc::as_ptr(dev) as usize, Arc::downgrade(dev)));
}

fn dispatch(inner: &Arc<Inner>, data: &mut Vec<u8>, from: SocketAddr) {
    if let Some(dev) = find_device(inner) {
        dev.handle_udp(std::mem::take(data), from);
    }
}

fn dispatch_tun(inner: &Arc<Inner>, data: &[u8]) {
    if let Some(dev) = find_device(inner) {
        dev.route_outbound(data);
    }
}

fn find_device(inner: &Arc<Inner>) -> Option<Arc<Device>> {
    let guard = DEVICES.lock().unwrap();
    let list = guard.as_ref()?;
    for (ptr, weak) in list.iter().rev() {
        if let Some(dev) = weak.upgrade() {
            if Arc::as_ptr(&dev.inner) == Arc::as_ptr(inner) {
                return Some(dev);
            }
        } else {
            let _ = ptr;
        }
    }
    None
}

trait UpgradeRef {
    fn upgrade_ref(&self) -> Option<Arc<Device>>;
}
impl UpgradeRef for Arc<Inner> {
    fn upgrade_ref(&self) -> Option<Arc<Device>> {
        find_device(self)
    }
}

/// Public wrapper that keeps the `Arc<Device>` alive for the JNI layer.
pub struct DeviceHandle {
    pub device: Arc<Device>,
}

impl DeviceHandle {
    pub fn new(tun_fd: RawFd, ifname: &str, settings: &str) -> Result<DeviceHandle, String> {
        let device = Arc::new(Device::new(tun_fd, ifname, settings)?);
        register_device(&device);
        Ok(DeviceHandle { device })
    }
}
