//! The Noise_IKpsk2 handshake used by WireGuard/AmneziaWG, with the AmneziaWG
//! header/padding transformations applied to every message.

use crate::blake2s::{blake2s128_keyed, blake2s256, Blake2s};
use crate::chacha::{aead_open, aead_seal, xaead_open, xaead_seal, ChaCha20Keystream};
use crate::curve25519;
use crate::obf::random_bytes;
use crate::rand;

pub const CONSTRUCTION: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &str = "WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &str = "mac1----";
pub const LABEL_COOKIE: &str = "cookie--";

pub const MSG_INITIATION: u32 = 1;
pub const MSG_RESPONSE: u32 = 2;
pub const MSG_COOKIE_REPLY: u32 = 3;
pub const MSG_TRANSPORT: u32 = 4;

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const TRANSPORT_OVERHEAD: usize = TRANSPORT_HEADER_LEN + 16;
pub const KEEPALIVE_LEN: usize = TRANSPORT_OVERHEAD;
/// Largest possible UDP datagram.
pub const MAX_SEGMENT: usize = (1 << 16) - 1;
pub const MAX_CONTENT: usize = MAX_SEGMENT - TRANSPORT_OVERHEAD;

pub const TAI64N_LEN: usize = 12;
pub const COOKIE_LEN: usize = 16;

pub type PublicKey = [u8; 32];
pub type PrivateKey = [u8; 32];

// ---------------------------------------------------------------------------
// hashes & HKDF
// ---------------------------------------------------------------------------

fn hmac_blake2s_key(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let h = blake2s256(key);
        block[..32].copy_from_slice(&h);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Blake2s::new(32);
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner = inner.finalize();
    let mut outer = Blake2s::new(32);
    outer.update(&opad);
    outer.update(&inner);
    outer.finalize()
}

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Blake2s::new(32);
    hasher.update(h);
    hasher.update(data);
    *h = hasher.finalize();
}

fn mix_key(key: &mut [u8; 32], data: &[u8]) {
    let prk = hmac_blake2s_key(key, &[data]);
    *key = hmac_blake2s_key(&prk, &[&[0x01]]);
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s_key(key, &[input]);
    let t0 = hmac_blake2s_key(&prk, &[&[0x01]]);
    let t1 = hmac_blake2s_key(&prk, &[t0.as_slice(), &[0x02]]);
    (t0, t1)
}

pub fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_blake2s_key(key, &[input]);
    let t0 = hmac_blake2s_key(&prk, &[&[0x01]]);
    let t1 = hmac_blake2s_key(&prk, &[t0.as_slice(), &[0x02]]);
    let t2 = hmac_blake2s_key(&prk, &[t1.as_slice(), &[0x03]]);
    (t0, t1, t2)
}

pub fn initial_hash() -> [u8; 32] {
    let chain = blake2s256(CONSTRUCTION.as_bytes());
    let mut h = chain;
    mix_hash(&mut h, IDENTIFIER.as_bytes());
    h
}

pub fn initial_chain_key() -> [u8; 32] {
    blake2s256(CONSTRUCTION.as_bytes())
}

// ---------------------------------------------------------------------------
// TAI64N
// ---------------------------------------------------------------------------

const TAI64N_BASE: u64 = 0x4000_0000_0000_000a;

pub fn tai64n_now() -> [u8; TAI64N_LEN] {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = TAI64N_BASE + now.as_secs();
    let nano = now.subsec_nanos() & !((1u32 << 24) - 1);
    let mut ts = [0u8; TAI64N_LEN];
    ts[..8].copy_from_slice(&secs.to_be_bytes());
    ts[8..].copy_from_slice(&nano.to_be_bytes());
    ts
}

// ---------------------------------------------------------------------------
// Cookie machinery (mac1 / mac2 / cookie reply)
// ---------------------------------------------------------------------------

fn mac1_key(pk: &PublicKey) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(LABEL_MAC1.as_bytes());
    h.update(pk);
    h.finalize()
}

fn cookie_encryption_key(pk: &PublicKey) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(LABEL_COOKIE.as_bytes());
    h.update(pk);
    h.finalize()
}

pub fn compute_mac1(msg_before_macs: &[u8], peer_pk: &PublicKey) -> [u8; 16] {
    blake2s128_keyed(&mac1_key(peer_pk), msg_before_macs)
}

pub const COOKIE_REFRESH: core::time::Duration = core::time::Duration::from_secs(120);

/// Generates MACs for outgoing handshake messages and consumes cookie replies.
pub struct CookieGenerator {
    mac1_key: [u8; 32],
    enc_key: [u8; 32],
    cookie: [u8; 16],
    cookie_set: Option<std::time::Instant>,
    last_mac1: [u8; 16],
    has_last_mac1: bool,
}

impl CookieGenerator {
    pub fn new(peer_pk: &PublicKey) -> Self {
        CookieGenerator {
            mac1_key: mac1_key(peer_pk),
            enc_key: cookie_encryption_key(peer_pk),
            cookie: [0u8; 16],
            cookie_set: None,
            last_mac1: [0u8; 16],
            has_last_mac1: false,
        }
    }

    /// Append mac1 (and mac2 when a fresh cookie is known). `msg` includes the
    /// 32 trailing zero bytes reserved for the MACs.
    pub fn add_macs(&mut self, msg: &mut [u8]) {
        let smac1 = msg.len() - 32;
        let mac1 = blake2s128_keyed(&self.mac1_key, &msg[..smac1]);
        msg[smac1..smac1 + 16].copy_from_slice(&mac1);
        self.last_mac1 = mac1;
        self.has_last_mac1 = true;

        let fresh = self.cookie_set.map(|t| t.elapsed() < COOKIE_REFRESH).unwrap_or(false);
        if fresh {
            let smac2 = msg.len() - 16;
            let mac2 = blake2s128_keyed(&self.cookie, &msg[..smac2]);
            msg[smac2..].copy_from_slice(&mac2);
        } else {
            let len = msg.len();
            msg[len - 16..].fill(0);
        }
    }

    pub fn consume_reply(&mut self, nonce: &[u8; 24], cookie_ct: &[u8; 32]) -> bool {
        if !self.has_last_mac1 {
            return false;
        }
        match xaead_open(&self.enc_key, nonce, cookie_ct, &self.last_mac1) {
            Some(pt) if pt.len() == 16 => {
                self.cookie.copy_from_slice(&pt);
                self.cookie_set = Some(std::time::Instant::now());
                true
            }
            _ => false,
        }
    }
}

/// Verifies incoming handshake MACs and creates cookie replies.
pub struct CookieChecker {
    mac1_key: [u8; 32],
    enc_key: [u8; 32],
    secret: [u8; 32],
    secret_set: Option<std::time::Instant>,
}

impl CookieChecker {
    pub fn new(pk: &PublicKey) -> Self {
        CookieChecker {
            mac1_key: mac1_key(pk),
            enc_key: cookie_encryption_key(pk),
            secret: [0u8; 32],
            secret_set: None,
        }
    }

    pub fn check_mac1(&self, msg: &[u8]) -> bool {
        if msg.len() < 48 {
            return false;
        }
        let smac1 = msg.len() - 32;
        let expected = blake2s128_keyed(&self.mac1_key, &msg[..smac1]);
        constant_time_eq(&expected, &msg[smac1..smac1 + 16])
    }

    fn cookie_for(&self, src: &[u8]) -> [u8; 16] {
        blake2s128_keyed(&self.secret, src)
    }

    pub fn check_mac2(&self, msg: &[u8], src: &[u8]) -> bool {
        if msg.len() < 32 {
            return false;
        }
        match self.secret_set {
            Some(t) if t.elapsed() <= COOKIE_REFRESH => {}
            _ => return false,
        }
        let cookie = self.cookie_for(src);
        let smac2 = msg.len() - 16;
        let expected = blake2s128_keyed(&cookie, &msg[..smac2]);
        constant_time_eq(&expected, &msg[smac2..])
    }

    pub fn create_reply(&mut self, msg: &[u8], recv: u32, src: &[u8], msg_type: u32) -> Option<Vec<u8>> {
        if msg.len() < 32 {
            return None;
        }
        let refresh = match self.secret_set {
            Some(t) => t.elapsed() > COOKIE_REFRESH,
            None => true,
        };
        if refresh {
            random_bytes(&mut self.secret);
            self.secret_set = Some(std::time::Instant::now());
        }
        let cookie = self.cookie_for(src);
        let smac2 = msg.len() - 16;
        let smac1 = smac2 - 16;
        let mac1 = &msg[smac1..smac2];

        let mut nonce = [0u8; 24];
        random_bytes(&mut nonce);
        let sealed = xaead_seal(&self.enc_key, &nonce, &cookie, mac1);

        let mut out = Vec::with_capacity(COOKIE_REPLY_LEN);
        out.extend_from_slice(&msg_type.to_le_bytes());
        out.extend_from_slice(&recv.to_le_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        debug_assert_eq!(out.len(), COOKIE_REPLY_LEN);
        Some(out)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for i in 0..a.len() {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

// ---------------------------------------------------------------------------
// Obfuscation settings (S1–S4, H1–H4, header protection)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UintRange {
    pub lo: u32,
    pub hi: u32,
}

impl UintRange {
    pub const fn exact(v: u32) -> Self {
        UintRange { lo: v, hi: v }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut parts = s.split('-');
        let lo: u32 = parts
            .next()
            .ok_or("empty range")?
            .trim()
            .parse()
            .map_err(|_| format!("wrong format: {s}"))?;
        let hi = match parts.next() {
            Some(h) => h.trim().parse().map_err(|_| format!("wrong format: {s}"))?,
            None => lo,
        };
        if parts.next().is_some() {
            return Err("wrong format".into());
        }
        if hi < lo {
            return Err("wrong range specified".into());
        }
        Ok(UintRange { lo, hi })
    }
    pub fn contains(&self, v: u32) -> bool {
        self.lo <= v && v <= self.hi
    }
    pub fn pick(&self) -> u32 {
        if self.hi <= self.lo {
            self.lo
        } else {
            self.lo + rand::u32() % (self.hi - self.lo + 1)
        }
    }
    pub fn as_string(&self) -> String {
        if self.lo == self.hi {
            format!("{}", self.lo)
        } else {
            format!("{}-{}", self.lo, self.hi)
        }
    }
    pub fn is_zero(&self) -> bool {
        self.lo == 0 && self.hi == 0
    }
    pub fn overlaps(&self, o: &UintRange) -> bool {
        self.lo <= o.hi && o.lo <= self.hi
    }
}

/// All AmneziaWG-specific knobs of a device.
#[derive(Clone, Debug)]
pub struct Obfuscation {
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    pub h1: UintRange,
    pub h2: UintRange,
    pub h3: UintRange,
    pub h4: UintRange,
    pub junk_count: u32,
    pub junk_min: u32,
    pub junk_max: u32,
    pub ipackets: [Option<crate::obf::ObfChain>; 5],
    pub header_protection_key: Option<[u8; 32]>,
    /// `random_trailers=on`: append random bytes behind every packet and accept
    /// over-sized handshakes.
    pub random_trailers: bool,
    /// `content_padding_addition=lo-hi`: pad inside the AEAD payload.
    pub content_padding_addition: UintRange,
}

impl Obfuscation {
    pub fn awg_default() -> Self {
        Obfuscation {
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: UintRange::exact(MSG_INITIATION),
            h2: UintRange::exact(MSG_RESPONSE),
            h3: UintRange::exact(MSG_COOKIE_REPLY),
            h4: UintRange::exact(MSG_TRANSPORT),
            junk_count: 0,
            junk_min: 0,
            junk_max: 0,
            ipackets: Default::default(),
            header_protection_key: None,
            random_trailers: false,
            content_padding_addition: UintRange::default(),
        }
    }

    /// Random *outer* trailer length for a handshake packet of `packet_size`
    /// bytes (`random_trailers`, mirroring `device.randomTrailer` in
    /// amneziawg-go).  Returns 0 when disabled.
    pub fn trailer_len(&self, packet_size: usize, udp_window: usize) -> usize {
        if !self.random_trailers || udp_window <= packet_size {
            return 0;
        }
        (rand::u32() as usize) % (udp_window - packet_size)
    }

    /// Append-size for a *transport* packet (`peer.randomTrailer` in
    /// amneziawg-go).  Despite the name, the bytes are appended to the payload
    /// and sealed by the AEAD, i.e. they are zero padding inside the ciphertext
    /// that makes the UDP datagram size unpredictable.  `packet_size` is the
    /// datagram size before padding.
    pub fn transport_trailer_len(&self, packet_size: usize, udp_window: usize) -> Option<usize> {
        if !self.random_trailers {
            return None;
        }
        if udp_window < packet_size {
            return Some(0);
        }
        Some((rand::u32() as usize) % (udp_window - packet_size))
    }

    /// `content_padding_addition` has priority over `random_trailers`;
    /// `None` means "fall back to the next strategy".
    pub fn content_padding(&self, packet_size: usize, udp_window: usize) -> Option<usize> {
        if self.content_padding_addition.is_zero() {
            return None;
        }
        if udp_window < packet_size {
            return Some(0);
        }
        let add = self.content_padding_addition.pick() as usize;
        Some(core::cmp::min(add, udp_window - packet_size))
    }

    /// Padding for one transport packet, in amneziawg-go's order:
    /// `content_padding_addition` → `random_trailers` → 16-byte alignment.
    pub fn transport_padding(
        &self,
        packet_len: usize,
        udp_window: usize,
        mtu: usize,
    ) -> usize {
        // `packetSize` in amneziawg-go is the datagram size *before* padding.
        let packet_size = self.s4 as usize + TRANSPORT_HEADER_LEN + packet_len;
        if let Some(add) = self.content_padding(packet_len, udp_window.max(packet_size)) {
            return add;
        }
        if let Some(t) = self.transport_trailer_len(packet_size, udp_window.max(packet_size)) {
            return t;
        }
        inline_calculate_padding_size(packet_len, mtu)
    }

    fn cipher(&self, salt: &[u8; 12]) -> Option<ChaCha20Keystream> {
        self.header_protection_key.as_ref().map(|k| ChaCha20Keystream::new(k, salt))
    }

    pub fn validate(&self) -> Result<(), String> {
        let hs = [self.h1, self.h2, self.h3, self.h4];
        for i in 0..4 {
            for j in (i + 1)..4 {
                if hs[i].overlaps(&hs[j]) {
                    return Err("headers must not overlap".into());
                }
            }
        }
        if self.junk_min > self.junk_max {
            return Err(format!(
                "jmin ({}) must not be greater than jmax ({})",
                self.junk_min, self.junk_max
            ));
        }
        if self.header_protection_key.is_some() {
            let paddings = [self.s1, self.s2, self.s3, self.s4];
            for (i, p) in paddings.iter().enumerate() {
                if *p < 12 {
                    return Err(format!("S{} must be at least 12 to use header protection, got {}", i + 1, p));
                }
            }
        }
        Ok(())
    }

    /// Random junk packets sent right before a handshake initiation.
    pub fn junk_packets(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.junk_count as usize);
        for _ in 0..self.junk_count {
            let len = if self.junk_max > self.junk_min {
                self.junk_min + rand::u32() % (self.junk_max - self.junk_min)
            } else {
                self.junk_min
            };
            let mut buf = vec![0u8; len as usize];
            random_bytes(&mut buf);
            out.push(buf);
        }
        out
    }

    /// Build the `I1`–`I5` obfuscation packets (CPS chain).
    pub fn ipacket_packets(&self) -> Vec<Vec<u8>> {
        self.ipackets
            .iter()
            .flatten()
            .filter_map(|c| {
                let p = c.obfuscate(&[]);
                if p.is_empty() {
                    None
                } else {
                    Some(p)
                }
            })
            .collect()
    }
}

/// Wrap a plain handshake message into an AmneziaWG datagram:
/// `random(S) || message || random(trailer)`, with header protection applied to `message`.
pub fn wrap_handshake(msg: &[u8], padding: u32, obf: &Obfuscation, trailer_len: usize) -> Vec<u8> {
    let p = padding as usize;
    let mut out = vec![0u8; p + msg.len() + trailer_len];
    random_bytes(&mut out[..p]);
    out[p..p + msg.len()].copy_from_slice(msg);
    random_bytes(&mut out[p + msg.len()..]);
    if let Some(mut cip) = obf.cipher(out[..12].try_into().unwrap()) {
        cip.apply(&mut out[p..p + msg.len()]);
    }
    out
}

/// Information extracted from an incoming datagram.
#[derive(Clone, Copy, Debug)]
pub struct PacketInfo {
    pub msg_type: u32,
    pub padding: usize,
    pub msg_len: usize,
}

/// De-obfuscate `buf` in place (strip S-padding logically, undo header protection)
/// and determine the message type. Returns the offsets of the message.
pub fn determine_packet_type(obf: &Obfuscation, buf: &mut [u8]) -> Option<PacketInfo> {
    let size = buf.len();
    let mut type_hash = [0u8; 4];
    let mut protected = false;
    if size >= 12 {
        if let Some(mut cip) = obf.cipher(buf[..12].try_into().unwrap()) {
            cip.apply(&mut type_hash);
            protected = true;
        }
    }
    let candidates: [(u32, UintRange, u32, usize); 4] = [
        (MSG_INITIATION, obf.h1, obf.s1, INITIATION_LEN),
        (MSG_RESPONSE, obf.h2, obf.s2, RESPONSE_LEN),
        (MSG_COOKIE_REPLY, obf.h3, obf.s3, COOKIE_REPLY_LEN),
        (MSG_TRANSPORT, obf.h4, obf.s4, TRANSPORT_OVERHEAD),
    ];
    for (msg_type, range, padding, msg_len) in candidates {
        let p = padding as usize;
        let expected = p + msg_len;
        let ok_size = if msg_type == MSG_TRANSPORT {
            size >= expected
        } else {
            size == expected || (obf.random_trailers && size > expected)
        };
        if !ok_size || p + 4 > size {
            continue;
        }
        let mut hb = [0u8; 4];
        hb.copy_from_slice(&buf[p..p + 4]);
        if protected {
            for i in 0..4 {
                hb[i] ^= type_hash[i];
            }
        }
        if range.contains(u32::from_le_bytes(hb)) {
            if protected {
                // Undo header protection for the whole message.
                if let Some(mut cip) = obf.cipher(buf[..12].try_into().unwrap()) {
                    cip.apply(&mut buf[p..p + msg_len]);
                }
            }
            return Some(PacketInfo { msg_type, padding: p, msg_len });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Handshake state machine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandshakeState {
    Zeroed,
    InitiationCreated,
    InitiationConsumed,
    ResponseCreated,
    ResponseConsumed,
}

/// Result of the first phase of consuming a handshake initiation.
pub struct ConsumedInitiation {
    pub peer_pk: PublicKey,
    pub sender_index: u32,
    chain_key: [u8; 32],
    hash: [u8; 32],
}

/// Per-peer Noise handshake state.
pub struct Handshake {
    pub state: HandshakeState,
    pub hash: [u8; 32],
    pub chain_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub local_ephemeral: PrivateKey,
    pub remote_ephemeral: PublicKey,
    pub remote_static: PublicKey,
    pub precomputed_static_static: [u8; 32],
    pub local_index: u32,
    pub remote_index: u32,
    pub last_timestamp: [u8; TAI64N_LEN],
    pub last_initiation_consumption: Option<std::time::Instant>,
    pub last_sent_handshake: Option<std::time::Instant>,
    pub cookie_generator: CookieGenerator,
}

impl Handshake {
    pub fn new(remote_static: PublicKey) -> Self {
        Handshake {
            state: HandshakeState::Zeroed,
            hash: [0u8; 32],
            chain_key: [0u8; 32],
            preshared_key: [0u8; 32],
            local_ephemeral: [0u8; 32],
            remote_ephemeral: [0u8; 32],
            remote_static,
            precomputed_static_static: [0u8; 32],
            local_index: 0,
            remote_index: 0,
            last_timestamp: [0u8; TAI64N_LEN],
            last_initiation_consumption: None,
            last_sent_handshake: None,
            cookie_generator: CookieGenerator::new(&remote_static),
        }
    }

    pub fn set_remote_static(&mut self, pk: PublicKey) {
        if self.remote_static != pk {
            self.remote_static = pk;
            self.cookie_generator = CookieGenerator::new(&pk);
        }
    }

    pub fn clear(&mut self) {
        self.state = HandshakeState::Zeroed;
        self.hash = [0u8; 32];
        self.chain_key = [0u8; 32];
        self.local_ephemeral = [0u8; 32];
        self.remote_ephemeral = [0u8; 32];
        self.local_index = 0;
    }

    fn mix_hash(&mut self, data: &[u8]) {
        mix_hash(&mut self.hash, data);
    }

    fn mix_key(&mut self, data: &[u8]) {
        mix_key(&mut self.chain_key, data);
    }

    /// Build a handshake initiation packet ready for transmission.
    pub fn create_initiation(
        &mut self,
        static_private: &PrivateKey,
        local_index: u32,
        obf: &Obfuscation,
        trailer_len: usize,
    ) -> Result<Vec<u8>, String> {
        self.hash = initial_hash();
        self.chain_key = initial_chain_key();
        random_bytes(&mut self.local_ephemeral);
        self.local_ephemeral = curve25519::clamp(self.local_ephemeral);
        let remote_static = self.remote_static;
        self.mix_hash(&remote_static);
        let ephemeral_pub = curve25519::public_key(self.local_ephemeral);

        let mut msg = Vec::with_capacity(INITIATION_LEN);
        msg.extend_from_slice(&obf.h1.pick().to_le_bytes());
        msg.extend_from_slice(&local_index.to_le_bytes());
        msg.extend_from_slice(&ephemeral_pub);
        self.mix_key(&ephemeral_pub);
        self.mix_hash(&ephemeral_pub);

        let static_pub = curve25519::public_key(*static_private);
        let ss = curve25519::shared_secret(self.local_ephemeral, self.remote_static)
            .ok_or("invalid public key")?;
        let (chain_key, key) = kdf2(&self.chain_key, &ss);
        self.chain_key = chain_key;
        let sealed_static = aead_seal(&key, &[0u8; 12], &static_pub, &self.hash);
        msg.extend_from_slice(&sealed_static);
        self.mix_hash(&sealed_static);

        if self.precomputed_static_static.iter().all(|&b| b == 0) {
            return Err("invalid public key".into());
        }
        let (chain_key, key) = kdf2(&self.chain_key, &self.precomputed_static_static);
        self.chain_key = chain_key;
        let ts = tai64n_now();
        let sealed_ts = aead_seal(&key, &[0u8; 12], &ts, &self.hash);
        msg.extend_from_slice(&sealed_ts);
        self.mix_hash(&sealed_ts);

        self.local_index = local_index;
        debug_assert_eq!(msg.len(), INITIATION_LEN - 32);
        msg.extend_from_slice(&[0u8; 32]);
        self.cookie_generator.add_macs(&mut msg);
        self.state = HandshakeState::InitiationCreated;
        Ok(wrap_handshake(&msg, obf.s1, obf, trailer_len))
    }

    /// First phase: decrypt the static key of the initiator (needs our private key).
    pub fn consume_initiation(&self, static_private: &PrivateKey, msg: &[u8]) -> Option<ConsumedInitiation> {
        if msg.len() != INITIATION_LEN {
            return None;
        }
        let static_pub = curve25519::public_key(*static_private);
        let mut hash = initial_hash();
        mix_hash(&mut hash, &static_pub);
        let ephemeral_pub: PublicKey = msg[8..40].try_into().ok()?;
        mix_hash(&mut hash, &ephemeral_pub);
        let mut chain_key = initial_chain_key();
        mix_key(&mut chain_key, &ephemeral_pub);

        let ss = curve25519::shared_secret(*static_private, ephemeral_pub)?;
        let (ck, key) = kdf2(&chain_key, &ss);
        chain_key = ck;
        let peer_pk = aead_open(&key, &[0u8; 12], &msg[40..88], &hash)?;
        if peer_pk.len() != 32 {
            return None;
        }
        let peer_pk: PublicKey = peer_pk.try_into().ok()?;
        mix_hash(&mut hash, &msg[40..88]);
        Some(ConsumedInitiation {
            peer_pk,
            sender_index: u32::from_le_bytes(msg[4..8].try_into().ok()?),
            chain_key,
            hash,
        })
    }

    /// Second phase: decrypt the timestamp (needs this peer's static-static secret),
    /// run replay/flood checks and set the state for a response.
    pub fn finish_consume_initiation(
        &mut self,
        consumed: &ConsumedInitiation,
        msg: &[u8],
    ) -> Option<[u8; TAI64N_LEN]> {
        if msg.len() != INITIATION_LEN {
            return None;
        }
        if self.precomputed_static_static.iter().all(|&b| b == 0) {
            return None;
        }
        let mut hash = consumed.hash;
        let (chain_key, key) = kdf2(&consumed.chain_key, &self.precomputed_static_static);
        let ts = aead_open(&key, &[0u8; 12], &msg[88..116], &hash)?;
        if ts.len() != TAI64N_LEN {
            return None;
        }
        mix_hash(&mut hash, &msg[88..116]);
        let ts: [u8; TAI64N_LEN] = ts.try_into().ok()?;

        // Replay and flood protection: the very first initiation (all-zero
        // timestamp) must pass, later ones must be strictly newer.
        let first = self.last_timestamp == [0u8; TAI64N_LEN];
        if !first && ts <= self.last_timestamp {
            return None;
        }
        let now = std::time::Instant::now();
        if let Some(last) = self.last_initiation_consumption {
            if now.duration_since(last) < HANDSHAKE_INITIATION_RATE {
                return None;
            }
        }
        self.hash = hash;
        self.chain_key = chain_key;
        self.remote_index = consumed.sender_index;
        self.remote_ephemeral = msg[8..40].try_into().ok()?;
        self.last_timestamp = ts;
        self.last_initiation_consumption = Some(now);
        self.state = HandshakeState::InitiationConsumed;
        Some(ts)
    }

    /// Build a handshake response packet ready for transmission.
    pub fn create_response(
        &mut self,
        local_index: u32,
        obf: &Obfuscation,
        trailer_len: usize,
    ) -> Result<Vec<u8>, String> {
        if self.state != HandshakeState::InitiationConsumed {
            return Err("handshake initiation must be consumed first".into());
        }
        self.local_index = local_index;
        random_bytes(&mut self.local_ephemeral);
        self.local_ephemeral = curve25519::clamp(self.local_ephemeral);
        let ephemeral_pub = curve25519::public_key(self.local_ephemeral);

        let mut msg = Vec::with_capacity(RESPONSE_LEN);
        msg.extend_from_slice(&obf.h2.pick().to_le_bytes());
        msg.extend_from_slice(&local_index.to_le_bytes());
        msg.extend_from_slice(&self.remote_index.to_le_bytes());
        msg.extend_from_slice(&ephemeral_pub);
        self.mix_hash(&ephemeral_pub);
        self.mix_key(&ephemeral_pub);

        let ss = curve25519::shared_secret(self.local_ephemeral, self.remote_ephemeral)
            .ok_or("invalid public key")?;
        self.mix_key(&ss);
        let ss2 = curve25519::shared_secret(self.local_ephemeral, self.remote_static)
            .ok_or("invalid public key")?;
        self.mix_key(&ss2);

        let (chain_key_tmp, tau, key) = kdf3(&self.chain_key, &self.preshared_key);
        self.chain_key = chain_key_tmp;
        self.mix_hash(&tau);
        let sealed_empty = aead_seal(&key, &[0u8; 12], &[], &self.hash);
        msg.extend_from_slice(&sealed_empty);
        self.mix_hash(&sealed_empty);
        debug_assert_eq!(msg.len(), RESPONSE_LEN - 32);

        msg.extend_from_slice(&[0u8; 32]);
        self.cookie_generator.add_macs(&mut msg);
        self.state = HandshakeState::ResponseCreated;
        Ok(wrap_handshake(&msg, obf.s2, obf, trailer_len))
    }

    /// Consume a handshake response. Returns `(sender_index, receiver_index)`.
    pub fn consume_response(&mut self, static_private: &PrivateKey, msg: &[u8]) -> Option<(u32, u32)> {
        if self.state != HandshakeState::InitiationCreated || msg.len() != RESPONSE_LEN {
            return None;
        }
        let sender = u32::from_le_bytes(msg[4..8].try_into().ok()?);
        let receiver = u32::from_le_bytes(msg[8..12].try_into().ok()?);
        let ephemeral_pub: PublicKey = msg[12..44].try_into().ok()?;

        let mut hash = self.hash;
        let mut chain_key = self.chain_key;
        mix_hash(&mut hash, &ephemeral_pub);
        mix_key(&mut chain_key, &ephemeral_pub);

        let ss = curve25519::shared_secret(self.local_ephemeral, ephemeral_pub)?;
        mix_key(&mut chain_key, &ss);
        let ss2 = curve25519::shared_secret(*static_private, ephemeral_pub)?;
        mix_key(&mut chain_key, &ss2);

        let (ck, tau, key) = kdf3(&chain_key, &self.preshared_key);
        chain_key = ck;
        mix_hash(&mut hash, &tau);
        aead_open(&key, &[0u8; 12], &msg[44..60], &hash)?;
        mix_hash(&mut hash, &msg[44..60]);

        self.hash = hash;
        self.chain_key = chain_key;
        self.remote_index = sender;
        self.state = HandshakeState::ResponseConsumed;
        Some((sender, receiver))
    }

    /// Derive transport keys. Returns `(send_key, recv_key, is_initiator)`.
    pub fn begin_symmetric_session(&mut self) -> Option<([u8; 32], [u8; 32], bool)> {
        let is_initiator = match self.state {
            HandshakeState::ResponseConsumed => true,
            HandshakeState::ResponseCreated => false,
            _ => return None,
        };
        let (t0, t1) = kdf2(&self.chain_key, &[]);
        self.clear();
        if is_initiator {
            Some((t0, t1, true))
        } else {
            Some((t1, t0, false))
        }
    }
}

/// 16-byte alignment of the payload (same formula as amneziawg-go's
/// `calculatePaddingSize`).
pub fn inline_calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    const PADDING_MULTIPLE: usize = 16;
    let last_unit = if mtu == 0 || packet_size <= mtu { packet_size } else { packet_size % mtu };
    let padded = (last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    padded - last_unit
}

pub const HANDSHAKE_INITIATION_RATE: core::time::Duration = core::time::Duration::from_millis(20);

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(c: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&c.to_le_bytes());
        n
    }

    fn full_handshake(obf: &Obfuscation) {
        let a_priv = curve25519::clamp([1u8; 32]);
        let b_priv = curve25519::clamp([2u8; 32]);
        let a_pub = curve25519::public_key(a_priv);
        let b_pub = curve25519::public_key(b_priv);

        let mut ha = Handshake::new(b_pub);
        ha.precomputed_static_static = curve25519::shared_secret(a_priv, b_pub).unwrap();
        let init_packet = ha.create_initiation(&a_priv, 1111, obf, 7).unwrap();
        assert_eq!(init_packet.len(), obf.s1 as usize + INITIATION_LEN + 7);

        let mut hb = Handshake::new(a_pub);
        hb.precomputed_static_static = curve25519::shared_secret(b_priv, a_pub).unwrap();

        let mut copy = init_packet.clone();
        let info = determine_packet_type(obf, &mut copy).unwrap();
        assert_eq!(info.msg_type, MSG_INITIATION);
        assert_eq!(info.msg_len, INITIATION_LEN);
        let msg = &copy[info.padding..info.padding + INITIATION_LEN];
        assert!(hb.cookie_generator_check_mac1(msg));
        let consumed = hb.consume_initiation(&b_priv, msg).unwrap();
        assert_eq!(consumed.peer_pk, a_pub);
        assert_eq!(consumed.sender_index, 1111);
        hb.finish_consume_initiation(&consumed, msg).expect("timestamp decryption / replay check");

        let resp_packet = hb.create_response(2222, obf, 3).unwrap();
        let mut copy = resp_packet.clone();
        let info = determine_packet_type(obf, &mut copy).unwrap();
        assert_eq!(info.msg_type, MSG_RESPONSE);
        let resp = &copy[info.padding..info.padding + RESPONSE_LEN];
        let (s, r) = ha.consume_response(&a_priv, resp).unwrap();
        assert_eq!((s, r), (2222, 1111));

        let (a_send, a_recv, a_init) = ha.begin_symmetric_session().unwrap();
        let (b_send, b_recv, b_init) = hb.begin_symmetric_session().unwrap();
        assert!(a_init && !b_init);
        assert_eq!(a_send, b_recv);
        assert_eq!(a_recv, b_send);

        let ct = aead_seal(&a_send, &nonce(1), b"ping", &[]);
        assert_eq!(aead_open(&b_recv, &nonce(1), &ct, &[]).unwrap(), b"ping".to_vec());
        let ct = aead_seal(&b_send, &nonce(2), b"pong", &[]);
        assert_eq!(aead_open(&a_recv, &nonce(2), &ct, &[]).unwrap(), b"pong".to_vec());
    }

    #[test]
    fn padding_strategies_match_reference_order() {
        let mut obf = Obfuscation::awg_default();
        // 16-byte alignment by default.
        assert_eq!(obf.transport_padding(21, 0, 1420), 11);
        assert_eq!(obf.transport_padding(16, 0, 1420), 0);
        // content_padding_addition wins over random trailers.
        obf.content_padding_addition = UintRange { lo: 7, hi: 7 };
        obf.random_trailers = true;
        assert_eq!(obf.transport_padding(21, 4000, 1420), 7);
        // random trailers are used when the addition does not apply and are
        // always smaller than the remaining window.
        obf.content_padding_addition = UintRange::default();
        for _ in 0..64 {
            let pad = obf.transport_padding(21, 4000, 1420);
            assert!(pad < 4000 - (obf.s4 as usize + TRANSPORT_HEADER_LEN + 21));
        }
        // Disabled window -> alignment again.
        obf.random_trailers = false;
        assert_eq!(obf.transport_padding(21, 4000, 1420), 11);
    }

    impl Handshake {
        fn cookie_generator_check_mac1(&self, msg: &[u8]) -> bool {
            let checker = CookieChecker::new(&curve25519::public_key(curve25519::clamp([2u8; 32])));
            checker.check_mac1(msg)
        }
    }

    #[test]
    fn roundtrip_plain() {
        let mut obf = Obfuscation::awg_default();
        obf.random_trailers = true; // exercise the trailer path even without AWG knobs
        full_handshake(&obf);
    }

    #[test]
    fn roundtrip_awg2() {
        full_handshake(&Obfuscation {
            s1: 16,
            s2: 24,
            s3: 8,
            s4: 4,
            h1: UintRange::parse("1000-2000").unwrap(),
            h2: UintRange::exact(3000),
            h3: UintRange::exact(3),
            h4: UintRange::parse("5000-6000").unwrap(),
            junk_count: 3,
            junk_min: 32,
            junk_max: 64,
            ipackets: Default::default(),
            header_protection_key: None,
            random_trailers: true,
            content_padding_addition: UintRange::default(),
        });
    }

    #[test]
    fn roundtrip_awg31_header_protection() {
        full_handshake(&Obfuscation {
            s1: 20,
            s2: 28,
            s3: 12,
            s4: 12,
            h1: UintRange::exact(1),
            h2: UintRange::exact(2),
            h3: UintRange::exact(3),
            h4: UintRange::exact(4),
            junk_count: 0,
            junk_min: 0,
            junk_max: 0,
            ipackets: Default::default(),
            header_protection_key: Some([9u8; 32]),
            random_trailers: true,
            content_padding_addition: UintRange::parse("10-50").unwrap(),
        });
    }

    #[test]
    fn cookie_reply_roundtrip() {
        let a_priv = curve25519::clamp([3u8; 32]);
        let b_priv = curve25519::clamp([4u8; 32]);
        let b_pub = curve25519::public_key(b_priv);
        let mut hb = Handshake::new(curve25519::public_key(a_priv));
        hb.precomputed_static_static = curve25519::shared_secret(b_priv, curve25519::public_key(a_priv)).unwrap();
        let mut ha = Handshake::new(b_pub);
        ha.precomputed_static_static = curve25519::shared_secret(a_priv, b_pub).unwrap();
        let obf = Obfuscation::awg_default();
        let init_packet = ha.create_initiation(&a_priv, 7, &obf, 0).unwrap();
        let mut copy = init_packet.clone();
        let info = determine_packet_type(&obf, &mut copy).unwrap();
        let msg = &copy[info.padding..info.padding + INITIATION_LEN];

        let mut checker = CookieChecker::new(&curve25519::public_key(b_priv));
        assert!(checker.check_mac1(msg));
        let reply = checker.create_reply(msg, 7, &[1, 2, 3, 4], MSG_COOKIE_REPLY).unwrap();
        let nonce: [u8; 24] = reply[8..32].try_into().unwrap();
        let ct: [u8; 32] = reply[32..64].try_into().unwrap();
        assert!(ha.cookie_generator.consume_reply(&nonce, &ct));

        // A second initiation now carries a valid mac2.
        let init2 = ha.create_initiation(&a_priv, 8, &obf, 0).unwrap();
        let mut copy2 = init2.clone();
        let info = determine_packet_type(&obf, &mut copy2).unwrap();
        let msg2 = &copy2[info.padding..info.padding + INITIATION_LEN];
        assert!(checker.check_mac2(msg2, &[1, 2, 3, 4]));
        // Second consume must be rejected by the flood limiter.
        let c = hb.consume_initiation(&b_priv, msg).unwrap();
        assert_eq!(c.peer_pk, curve25519::public_key(a_priv));
    }

    #[test]
    fn validation() {
        let mut obf = Obfuscation::awg_default();
        assert!(obf.validate().is_ok());
        obf.h2 = UintRange::exact(1);
        assert!(obf.validate().is_err());
        let mut obf = Obfuscation::awg_default();
        obf.header_protection_key = Some([1u8; 32]);
        assert!(obf.validate().is_err()); // S1..S4 are 0
    }
}
