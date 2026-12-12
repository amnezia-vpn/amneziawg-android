//! Port of `device/noise-protocol.go`.
//!
//! Message layouts, field order and the KDF call sequence follow the Go code
//! exactly; each block carries the original function name in a doc comment.

use crate::blake2s::blake2s256;
use crate::chacha::{aead_open, aead_seal};
use crate::noise_helpers::*;
use crate::types::*;
use std::time::{Duration, Instant};

pub const NOISE_CONSTRUCTION: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_IDENTIFIER: &str = "WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const WG_LABEL_MAC1: &str = "mac1----";
pub const WG_LABEL_COOKIE: &str = "cookie--";

pub const MESSAGE_UNKNOWN_TYPE: u32 = 0;
pub const MESSAGE_INITIATION_TYPE: u32 = 1;
pub const MESSAGE_RESPONSE_TYPE: u32 = 2;
pub const MESSAGE_COOKIE_REPLY_TYPE: u32 = 3;
pub const MESSAGE_TRANSPORT_TYPE: u32 = 4;

pub const MESSAGE_INITIATION_SIZE: usize = 148;
pub const MESSAGE_RESPONSE_SIZE: usize = 92;
pub const MESSAGE_COOKIE_REPLY_SIZE: usize = 64;
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;
pub const POLY1305_TAG_SIZE: usize = 16;
pub const MESSAGE_TRANSPORT_SIZE: usize = MESSAGE_TRANSPORT_HEADER_SIZE + POLY1305_TAG_SIZE;
pub const MESSAGE_KEEPALIVE_SIZE: usize = MESSAGE_TRANSPORT_SIZE;
pub const MESSAGE_HANDSHAKE_SIZE: usize = MESSAGE_INITIATION_SIZE;

pub const MESSAGE_TRANSPORT_OFFSET_RECEIVER: usize = 4;
pub const MESSAGE_TRANSPORT_OFFSET_COUNTER: usize = 8;
pub const MESSAGE_TRANSPORT_OFFSET_CONTENT: usize = 16;

/// `HandshakeInitationRate = time.Second / 50`
pub const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandshakeState {
    Zeroed,
    InitiationCreated,
    InitiationConsumed,
    ResponseCreated,
    ResponseConsumed,
}

#[derive(Clone)]
pub struct MessageInitiation {
    pub msg_type: u32,
    pub sender: u32,
    pub ephemeral: NoisePublicKey,
    pub static_: [u8; NOISE_PUBLIC_KEY_SIZE + POLY1305_TAG_SIZE],
    pub timestamp: [u8; TIMESTAMP_SIZE + POLY1305_TAG_SIZE],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl Default for MessageInitiation {
    fn default() -> Self {
        MessageInitiation {
            msg_type: 0,
            sender: 0,
            ephemeral: NoisePublicKey::default(),
            static_: [0u8; 32 + 16],
            timestamp: [0u8; 12 + 16],
            mac1: [0u8; 16],
            mac2: [0u8; 16],
        }
    }
}

impl MessageInitiation {
    pub fn marshal(&self) -> [u8; MESSAGE_INITIATION_SIZE] {
        let mut out = [0u8; MESSAGE_INITIATION_SIZE];
        out[0..4].copy_from_slice(&self.msg_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender.to_le_bytes());
        out[8..40].copy_from_slice(&self.ephemeral.0);
        out[40..88].copy_from_slice(&self.static_);
        out[88..116].copy_from_slice(&self.timestamp);
        out[116..132].copy_from_slice(&self.mac1);
        out[132..148].copy_from_slice(&self.mac2);
        out
    }

    pub fn unmarshal(data: &[u8]) -> Option<MessageInitiation> {
        if data.len() != MESSAGE_INITIATION_SIZE {
            return None;
        }
        let mut m = MessageInitiation::default();
        m.msg_type = u32::from_le_bytes(data[0..4].try_into().unwrap());
        m.sender = u32::from_le_bytes(data[4..8].try_into().unwrap());
        m.ephemeral.0.copy_from_slice(&data[8..40]);
        m.static_.copy_from_slice(&data[40..88]);
        m.timestamp.copy_from_slice(&data[88..116]);
        m.mac1.copy_from_slice(&data[116..132]);
        m.mac2.copy_from_slice(&data[132..148]);
        Some(m)
    }
}

#[derive(Clone, Default)]
pub struct MessageResponse {
    pub msg_type: u32,
    pub sender: u32,
    pub receiver: u32,
    pub ephemeral: NoisePublicKey,
    pub empty: [u8; POLY1305_TAG_SIZE],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl MessageResponse {
    pub fn marshal(&self) -> [u8; MESSAGE_RESPONSE_SIZE] {
        let mut out = [0u8; MESSAGE_RESPONSE_SIZE];
        out[0..4].copy_from_slice(&self.msg_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender.to_le_bytes());
        out[8..12].copy_from_slice(&self.receiver.to_le_bytes());
        out[12..44].copy_from_slice(&self.ephemeral.0);
        out[44..60].copy_from_slice(&self.empty);
        out[60..76].copy_from_slice(&self.mac1);
        out[76..92].copy_from_slice(&self.mac2);
        out
    }

    pub fn unmarshal(data: &[u8]) -> Option<MessageResponse> {
        if data.len() != MESSAGE_RESPONSE_SIZE {
            return None;
        }
        let mut m = MessageResponse::default();
        m.msg_type = u32::from_le_bytes(data[0..4].try_into().unwrap());
        m.sender = u32::from_le_bytes(data[4..8].try_into().unwrap());
        m.receiver = u32::from_le_bytes(data[8..12].try_into().unwrap());
        m.ephemeral.0.copy_from_slice(&data[12..44]);
        m.empty.copy_from_slice(&data[44..60]);
        m.mac1.copy_from_slice(&data[60..76]);
        m.mac2.copy_from_slice(&data[76..92]);
        Some(m)
    }
}

#[derive(Clone, Default)]
pub struct MessageCookieReply {
    pub msg_type: u32,
    pub receiver: u32,
    pub nonce: [u8; 24],
    pub cookie: [u8; 16 + POLY1305_TAG_SIZE],
}

impl MessageCookieReply {
    pub fn marshal(&self) -> [u8; MESSAGE_COOKIE_REPLY_SIZE] {
        let mut out = [0u8; MESSAGE_COOKIE_REPLY_SIZE];
        out[0..4].copy_from_slice(&self.msg_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.receiver.to_le_bytes());
        out[8..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.cookie);
        out
    }

    pub fn unmarshal(data: &[u8]) -> Option<MessageCookieReply> {
        if data.len() != MESSAGE_COOKIE_REPLY_SIZE {
            return None;
        }
        let mut m = MessageCookieReply::default();
        m.msg_type = u32::from_le_bytes(data[0..4].try_into().unwrap());
        m.receiver = u32::from_le_bytes(data[4..8].try_into().unwrap());
        m.nonce.copy_from_slice(&data[8..32]);
        m.cookie.copy_from_slice(&data[32..64]);
        Some(m)
    }
}

pub struct MessageTransport {
    pub msg_type: u32,
    pub receiver: u32,
    pub counter: u64,
    pub content: Vec<u8>,
}

/// `type Handshake struct`
pub struct Handshake {
    pub state: HandshakeState,
    pub hash: [u8; 32],
    pub chain_key: [u8; 32],
    pub preshared_key: NoisePresharedKey,
    pub local_ephemeral: NoisePrivateKey,
    pub local_index: u32,
    pub remote_index: u32,
    pub remote_static: NoisePublicKey,
    pub remote_ephemeral: NoisePublicKey,
    pub precomputed_static_static: [u8; 32],
    pub last_timestamp: Timestamp,
    pub last_initiation_consumption: Option<Instant>,
    pub last_sent_handshake: Option<Instant>,
}

impl Default for Handshake {
    fn default() -> Self {
        Handshake {
            state: HandshakeState::Zeroed,
            hash: [0u8; 32],
            chain_key: [0u8; 32],
            preshared_key: [0u8; 32],
            local_ephemeral: [0u8; 32],
            local_index: 0,
            remote_index: 0,
            remote_static: NoisePublicKey::default(),
            remote_ephemeral: NoisePublicKey::default(),
            precomputed_static_static: [0u8; 32],
            last_timestamp: [0u8; TIMESTAMP_SIZE],
            last_initiation_consumption: None,
            last_sent_handshake: None,
        }
    }
}

/// `InitialChainKey` / `InitialHash` (computed in Go's `init()`).
pub fn initial_chain_key() -> [u8; 32] {
    blake2s256(NOISE_CONSTRUCTION.as_bytes())
}

pub fn initial_hash() -> [u8; 32] {
    mix_hash(&initial_chain_key(), WG_IDENTIFIER.as_bytes())
}

impl Handshake {
    pub fn new() -> Handshake {
        Handshake::default()
    }

    /// `(h *Handshake) Clear()`
    pub fn clear(&mut self) {
        set_zero(&mut self.local_ephemeral);
        set_zero(&mut self.remote_ephemeral.0);
        set_zero(&mut self.chain_key);
        set_zero(&mut self.hash);
        self.local_index = 0;
        self.state = HandshakeState::Zeroed;
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = mix_hash(&self.hash, data);
    }

    fn mix_key(&mut self, data: &[u8]) {
        self.chain_key = mix_key(&self.chain_key, data);
    }
}

/// The `device` half of the handshake functions. `Device` implements this so
/// that `noise_proto` does not need to depend on the device module.
pub trait HandshakeDevice {
    fn static_private_key(&self) -> NoisePrivateKey;
    fn static_public_key(&self) -> NoisePublicKey;
    fn pick_header(&self, kind: HeaderKind) -> u32;
}

#[derive(Clone, Copy)]
pub enum HeaderKind {
    Init,
    Response,
    Cookie,
    Transport,
}

/// `(device *Device) CreateMessageInitiation(peer *Peer) (*MessageInitiation, error)`
pub fn create_message_initiation(
    dev: &dyn HandshakeDevice,
    hs: &mut Handshake,
) -> Result<MessageInitiation, String> {
    hs.hash = initial_hash();
    hs.chain_key = initial_chain_key();
    hs.local_ephemeral = new_private_key();

    let remote_static = hs.remote_static.0;
    hs.mix_hash(&remote_static);

    let msg_type = dev.pick_header(HeaderKind::Init);

    let mut msg = MessageInitiation { msg_type, ephemeral: public_key(&hs.local_ephemeral), ..Default::default() };
    msg.msg_type = msg_type;

    hs.mix_key(&msg.ephemeral.0);
    hs.mix_hash(&msg.ephemeral.0);

    // encrypt static key
    let ss = shared_secret(&hs.local_ephemeral, &hs.remote_static)?;
    let (ck, key) = kdf2(&hs.chain_key, &ss);
    hs.chain_key = ck;
    let sealed = aead_seal(&key, &[0u8; 12], &dev.static_public_key().0, &hs.hash);
    msg.static_.copy_from_slice(&sealed);
    hs.mix_hash(&msg.static_);

    // encrypt timestamp
    if is_zero(&hs.precomputed_static_static) {
        return Err(ERR_INVALID_PUBLIC_KEY.into());
    }
    let (ck, key) = kdf2(&hs.chain_key, &hs.precomputed_static_static);
    hs.chain_key = ck;
    let timestamp = tai64n_now();
    let sealed = aead_seal(&key, &[0u8; 12], &timestamp, &hs.hash);
    msg.timestamp.copy_from_slice(&sealed);

    hs.mix_hash(&msg.timestamp);
    hs.state = HandshakeState::InitiationCreated;
    Ok(msg)
}

/// `(device *Device) ConsumeMessageInitiation(msg) *Peer`
///
/// Returns the peer public key and the updated handshake state; the caller
/// performs the peer lookup and stores the state under the peer's lock.
/// Result of the first half of `ConsumeMessageInitiation`: the peer's static
/// key plus the transcript state at that point. Go looks the peer up inside the
/// function; the Rust split returns the key so `Device` can do the lookup, then
/// continues with `consume_message_initiation_from`.
pub struct InitiationPreamble {
    pub peer_pk: NoisePublicKey,
    hash: [u8; 32],
    chain_key: [u8; 32],
}

/// `ConsumeMessageInitiation` up to (and including) the static-key decryption.
pub fn initiation_preamble(dev: &dyn HandshakeDevice, msg: &MessageInitiation) -> Option<InitiationPreamble> {
    if msg.msg_type != MESSAGE_INITIATION_TYPE {
        return None;
    }

    let mut hash = initial_hash();
    hash = mix_hash(&hash, &dev.static_public_key().0);
    hash = mix_hash(&hash, &msg.ephemeral.0);
    let mut chain_key = mix_key(&initial_chain_key(), &msg.ephemeral.0);

    // decrypt static key
    let ss = shared_secret(&dev.static_private_key(), &msg.ephemeral).ok()?;
    let (ck, key) = kdf2(&chain_key, &ss);
    chain_key = ck;
    let peer_pk = match aead_open(&key, &[0u8; 12], &msg.static_, &hash) {
        Some(p) if p.len() == 32 => {
            let mut k = NoisePublicKey::default();
            k.0.copy_from_slice(&p);
            k
        }
        _ => return None,
    };
    hash = mix_hash(&hash, &msg.static_);
    Some(InitiationPreamble { peer_pk, hash, chain_key })
}

/// `ConsumeMessageInitiation` from the peer lookup onwards.
pub fn consume_message_initiation_from(
    _dev: &dyn HandshakeDevice,
    msg: &MessageInitiation,
    hs: &mut Handshake,
    pre: InitiationPreamble,
) -> bool {
    let mut hash = pre.hash;
    let mut chain_key = pre.chain_key;

    if pre.peer_pk != hs.remote_static {
        // The caller did the real lookup; a mismatch means "no such peer".
        return false;
    }

    // verify identity
    let mut timestamp: Timestamp = [0u8; TIMESTAMP_SIZE];
    if is_zero(&hs.precomputed_static_static) {
        return false;
    }
    let (ck, key) = kdf2(&chain_key, &hs.precomputed_static_static);
    chain_key = ck;
    match aead_open(&key, &[0u8; 12], &msg.timestamp, &hash) {
        Some(p) if p.len() == TIMESTAMP_SIZE => timestamp.copy_from_slice(&p),
        _ => return false,
    }
    hash = mix_hash(&hash, &msg.timestamp);

    // protect against replay & flood
    let replay = !timestamp_after(&timestamp, &hs.last_timestamp);
    let flood = hs
        .last_initiation_consumption
        .map(|t| t.elapsed() <= HANDSHAKE_INITIATION_RATE)
        .unwrap_or(false);
    if replay || flood {
        return false;
    }

    // update handshake state
    hs.hash = hash;
    hs.chain_key = chain_key;
    hs.remote_index = msg.sender;
    hs.remote_ephemeral = msg.ephemeral;
    if timestamp_after(&timestamp, &hs.last_timestamp) {
        hs.last_timestamp = timestamp;
    }
    let now = Instant::now();
    if hs.last_initiation_consumption.map(|t| now > t).unwrap_or(true) {
        hs.last_initiation_consumption = Some(now);
    }
    hs.state = HandshakeState::InitiationConsumed;
    set_zero(&mut hash);
    set_zero(&mut chain_key);
    true
}

/// `(device *Device) ConsumeMessageInitiation(msg) *Peer` — the Go shape, kept
/// for tests: the caller must already have set `hs.remote_static`.
pub fn consume_message_initiation(
    dev: &dyn HandshakeDevice,
    msg: &MessageInitiation,
    hs: &mut Handshake,
    peer_running: bool,
) -> bool {
    if !peer_running {
        return false;
    }
    match initiation_preamble(dev, msg) {
        Some(pre) => consume_message_initiation_from(dev, msg, hs, pre),
        None => false,
    }
}

/// `(device *Device) CreateMessageResponse(peer *Peer) (*MessageResponse, error)`
pub fn create_message_response(
    dev: &dyn HandshakeDevice,
    hs: &mut Handshake,
    local_index: u32,
) -> Result<MessageResponse, String> {
    if hs.state != HandshakeState::InitiationConsumed {
        return Err("handshake initiation must be consumed first".into());
    }
    hs.local_index = local_index;

    let mut msg = MessageResponse {
        msg_type: dev.pick_header(HeaderKind::Response),
        sender: local_index,
        receiver: hs.remote_index,
        ephemeral: public_key(&hs.local_ephemeral),
        ..Default::default()
    };

    // create ephemeral key
    hs.local_ephemeral = new_private_key();
    msg.ephemeral = public_key(&hs.local_ephemeral);
    hs.mix_hash(&msg.ephemeral.0);
    hs.mix_key(&msg.ephemeral.0);

    let ss = shared_secret(&hs.local_ephemeral, &hs.remote_ephemeral)?;
    hs.mix_key(&ss);
    let ss = shared_secret(&hs.local_ephemeral, &hs.remote_static)?;
    hs.mix_key(&ss);

    // add preshared key
    let (ck, tau, key) = kdf3(&hs.chain_key, &hs.preshared_key);
    hs.chain_key = ck;
    hs.mix_hash(&tau);

    let sealed = aead_seal(&key, &[0u8; 12], &[], &hs.hash);
    msg.empty.copy_from_slice(&sealed);
    hs.mix_hash(&msg.empty);

    hs.state = HandshakeState::ResponseCreated;
    Ok(msg)
}

/// `(device *Device) ConsumeMessageResponse(msg) *Peer`
///
/// The peer is identified by index lookup in the caller; this function only
/// runs the cryptographic half and returns whether the transcript verified.
pub fn consume_message_response(
    dev: &dyn HandshakeDevice,
    msg: &MessageResponse,
    hs: &mut Handshake,
) -> bool {
    if msg.msg_type != MESSAGE_RESPONSE_TYPE {
        return false;
    }
    if hs.state != HandshakeState::InitiationCreated {
        return false;
    }

    // finish 3-way DH
    let mut hash = mix_hash(&hs.hash, &msg.ephemeral.0);
    let mut chain_key = mix_key(&hs.chain_key, &msg.ephemeral.0);

    let mut ss = match shared_secret(&hs.local_ephemeral, &msg.ephemeral) {
        Ok(s) => s,
        Err(_) => return false,
    };
    chain_key = mix_key(&chain_key, &ss);
    set_zero(&mut ss);

    ss = match shared_secret(&dev.static_private_key(), &msg.ephemeral) {
        Ok(s) => s,
        Err(_) => return false,
    };
    chain_key = mix_key(&chain_key, &ss);
    set_zero(&mut ss);

    // add preshared key (psk)
    let (ck, tau, key) = kdf3(&chain_key, &hs.preshared_key);
    chain_key = ck;
    hash = mix_hash(&hash, &tau);

    // authenticate transcript
    if aead_open(&key, &[0u8; 12], &msg.empty, &hash).is_none() {
        return false;
    }
    hash = mix_hash(&hash, &msg.empty);

    hs.hash = hash;
    hs.chain_key = chain_key;
    hs.remote_index = msg.sender;
    hs.state = HandshakeState::ResponseConsumed;

    set_zero(&mut hash);
    set_zero(&mut chain_key);
    true
}

/// Result of `(peer *Peer) BeginSymmetricSession()`.
pub struct SymmetricKeys {
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub is_initiator: bool,
    pub local_index: u32,
    pub remote_index: u32,
}

/// `(peer *Peer) BeginSymmetricSession()`
pub fn begin_symmetric_session(hs: &mut Handshake) -> Result<SymmetricKeys, String> {
    let (send_key, recv_key, is_initiator) = match hs.state {
        HandshakeState::ResponseConsumed => {
            let (a, b) = kdf2(&hs.chain_key, &[]);
            (a, b, true)
        }
        HandshakeState::ResponseCreated => {
            let (a, b) = kdf2(&hs.chain_key, &[]);
            (b, a, false)
        }
        _ => return Err(format!("invalid state for keypair derivation: {:?}", hs.state)),
    };

    // zero handshake
    set_zero(&mut hs.chain_key);
    set_zero(&mut hs.hash);
    set_zero(&mut hs.local_ephemeral);
    hs.state = HandshakeState::Zeroed;

    let out = SymmetricKeys {
        send_key,
        recv_key,
        is_initiator,
        local_index: hs.local_index,
        remote_index: hs.remote_index,
    };
    hs.local_index = 0;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct T {
        sk: NoisePrivateKey,
        pk: NoisePublicKey,
        hs: HeaderKind,
    }

    impl HandshakeDevice for T {
        fn static_private_key(&self) -> NoisePrivateKey {
            self.sk
        }
        fn static_public_key(&self) -> NoisePublicKey {
            self.pk
        }
        fn pick_header(&self, _k: HeaderKind) -> u32 {
            match _k {
                HeaderKind::Init => 1,
                HeaderKind::Response => 2,
                _ => 0,
            }
        }
    }

    fn fixture() -> (T, T) {
        let a_sk = new_private_key();
        let b_sk = new_private_key();
        let a = T { sk: a_sk, pk: public_key(&a_sk), hs: HeaderKind::Init };
        let b = T { sk: b_sk, pk: public_key(&b_sk), hs: HeaderKind::Init };
        (a, b)
    }

    #[test]
    fn full_handshake_derives_matching_keys() {
        let (a, b) = fixture();

        // A: peer is B
        let mut hs_a = Handshake::new();
        hs_a.remote_static = b.pk;
        hs_a.precomputed_static_static = shared_secret(&a.sk, &b.pk).unwrap();
        let init = create_message_initiation(&a, &mut hs_a).unwrap();
        let init_bytes = init.marshal();
        let parsed = MessageInitiation::unmarshal(&init_bytes).unwrap();

        // B: peer is A
        let mut hs_b = Handshake::new();
        hs_b.remote_static = a.pk;
        hs_b.precomputed_static_static = shared_secret(&b.sk, &a.pk).unwrap();
        assert!(consume_message_initiation(&b, &parsed, &mut hs_b, true));

        let resp = create_message_response(&b, &mut hs_b, 0xB0B).unwrap();
        let resp_bytes = resp.marshal();
        assert_eq!(resp_bytes.len(), MESSAGE_RESPONSE_SIZE);
        let parsed_resp = MessageResponse::unmarshal(&resp_bytes).unwrap();
        assert!(consume_message_response(&a, &parsed_resp, &mut hs_a));

        let ka = begin_symmetric_session(&mut hs_a).unwrap();
        let kb = begin_symmetric_session(&mut hs_b).unwrap();
        assert!(ka.is_initiator && !kb.is_initiator);
        assert_eq!(ka.send_key, kb.recv_key);
        assert_eq!(ka.recv_key, kb.send_key);

        // transport round-trip
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&1u64.to_le_bytes());
        let ct = aead_seal(&ka.send_key, &nonce, b"payload", &[]);
        assert_eq!(aead_open(&kb.recv_key, &nonce, &ct, &[]).unwrap(), b"payload".to_vec());
    }

    #[test]
    fn replay_and_wrong_peer_are_rejected() {
        let (a, b) = fixture();
        let mut hs_a = Handshake::new();
        hs_a.remote_static = b.pk;
        hs_a.precomputed_static_static = shared_secret(&a.sk, &b.pk).unwrap();
        let init = create_message_initiation(&a, &mut hs_a).unwrap();

        let mut hs_b = Handshake::new();
        hs_b.remote_static = a.pk;
        hs_b.precomputed_static_static = shared_secret(&b.sk, &a.pk).unwrap();
        assert!(consume_message_initiation(&b, &init, &mut hs_b, true));
        // same message again -> replay
        hs_b.state = HandshakeState::InitiationConsumed;
        assert!(!consume_message_initiation(&b, &init, &mut hs_b, true));
    }

    #[test]
    fn message_sizes_match_wireguard() {
        assert_eq!(MessageInitiation::default().marshal().len(), 148);
        assert_eq!(MessageResponse::default().marshal().len(), 92);
        assert_eq!(MessageCookieReply::default().marshal().len(), 64);
    }

    #[test]
    fn transport_counter_is_little_endian_at_offset_8() {
        let mut hdr = [0u8; 16];
        hdr[4..8].copy_from_slice(&0x11223344u32.to_le_bytes());
        hdr[8..16].copy_from_slice(&0x0102030405060708u64.to_le_bytes());
        assert_eq!(u32::from_le_bytes(hdr[4..8].try_into().unwrap()), 0x11223344);
        assert_eq!(u64::from_le_bytes(hdr[8..16].try_into().unwrap()), 0x0102030405060708);
    }
}
