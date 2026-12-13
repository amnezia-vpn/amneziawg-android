//! Fake-SNI: a client-shaped QUIC v1 Initial carrying a chosen SNI.
//!
//! Android: this module is not upstream. It backs the client side of the
//! `I1 = <quic sni=EXAMPLE.COM>` configuration tag, which sends a fake QUIC
//! Initial before the WireGuard handshake so that an on-path DPI box reads a
//! TLS server name of the operator's choosing instead of seeing bare UDP.
//!
//! Only the client needs this code. Servers never parse I-packets: they drop
//! them, or relay them to a fallback web server (`amneziawg-go` does not know
//! the `<quic>` tag at all and rejects it, which is why this exists here).
//!
//! The packet is built to be *plausible* rather than to complete a handshake:
//!
//! * the QUIC v1 header salt, HKDF labels and header protection are the real
//!   ones, so the bytes decrypt like a browser's Initial (RFC 9001, A.2 — the
//!   unit tests check the construction against that test vector);
//! * the TLS ClientHello is shaped like Chrome's over HTTP/3: GREASE values,
//!   AES-GCM and ChaCha20 cipher suites, `h3` as the only ALPN, an empty
//!   legacy session id, shuffled extensions, padded to a full datagram;
//! * the signature bytes are fresh on every call (connection ID, TLS random,
//!   key share, token), so repeated handshakes do not repeat one byte pattern.
//!
//! What it deliberately does *not* do:
//!
//! * the post-quantum `X25519MLKEM768` key share is left out, so this is the
//!   pre-124 Chrome shape. Adding it takes a 1184-byte ML-KEM public key,
//!   which does not fit beside the rest of the hello in one datagram: a
//!   browser splits the hello over two Initial packets, and one `I` chain is
//!   one datagram here. A real key pair would also mean a new dependency
//!   (`ml-kem`) on every ABI for a hello that no middlebox can validate;
//! * nothing listens for a reply: no connection is tracked, no ACK is sent.
//!   That is the trade-off the `lxstVxnteezy/amneziawg-go` fork makes too, and
//!   it is why the fake connection never appears in a middlebox's flow log as
//!   complete.

use std::fmt;

use ring::aead::quic::{HeaderProtectionKey, AES_128};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, NONCE_LEN};
use ring::hkdf::{KeyType, Prk, HKDF_SHA256};
use ring::hmac;

use crate::amnezia::RandomSource;

/// Length of the datagram every browser-shaped Initial is padded to.
///
/// RFC 9000 Section 14.1 requires a client Initial to be at least 1200 bytes;
/// Chrome pads to 1250. Padding to Chrome's exact size keeps the datagram from
/// standing out among the QUIC traffic on the link.
pub const QUIC_INITIAL_DATAGRAM_LEN: usize = 1250;

/// The QUIC v1 initial salt (RFC 9001, Section 5.2).
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Length of the connection ID the fake client chooses for itself.
const CONNECTION_ID_LEN: usize = 8;

/// Packet number length written into every Initial, in bytes.
///
/// Browsers always use a four-byte packet number on the first flight; a
/// one-byte number would shave a few bytes and stand out.
const PACKET_NUMBER_LEN: usize = 4;

/// The largest value a two-byte QUIC varint can carry (`0x3fff`).
const VARINT_2BYTE_MAX: usize = 0x3fff;

/// Why a fake SNI cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeSniError {
    /// The name is empty, too long, has an empty or over-long label, starts or
    /// ends with a hyphen, or contains a character a host name cannot carry.
    InvalidHostName { reason: &'static str },
    /// An IP literal was given, but a TLS `server_name` may only hold a host
    /// name: browsers leave the extension out when they dial an address.
    AddressIsIpLiteral,
    /// The name is valid but its ClientHello would not fit the fake packet.
    TooLongForDatagram { len: usize, max: usize },
}

impl fmt::Display for FakeSniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FakeSniError::InvalidHostName { reason } => {
                write!(f, "not a valid host name: {}", reason)
            }
            FakeSniError::AddressIsIpLiteral => write!(
                f,
                "an IP address cannot be used: a TLS server_name holds a host name, not an address"
            ),
            FakeSniError::TooLongForDatagram { len, max } => write!(
                f,
                "host name is too long: {} bytes of SNI do not fit a {} byte QUIC Initial, the limit is {}",
                len, QUIC_INITIAL_DATAGRAM_LEN, max
            ),
        }
    }
}

impl std::error::Error for FakeSniError {}

/// A host name validated for use as a TLS `server_name`.
///
/// Construction is the only way to get one, so a `FakeSni` on a config has
/// already passed every check the ClientHello builder relies on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FakeSni(String);

impl FakeSni {
    /// Validates a bare host name.
    ///
    /// The name must be ASCII and fully qualified (contain a dot); a trailing
    /// dot is accepted and dropped, because `www.example.com.` and
    /// `www.example.com` are the same name to a resolver and to a DPI box.
    /// `.onion`-style single-label names are rejected: browsers never send
    /// them over the web, so a packet carrying one is itself a signal.
    pub fn new(host: &str) -> Result<Self, FakeSniError> {
        let host = host.trim();
        let host = host.strip_suffix('.').unwrap_or(host);

        if host.is_empty() {
            return Err(FakeSniError::InvalidHostName {
                reason: "the name is empty",
            });
        }
        if host.len() > 253 {
            return Err(FakeSniError::InvalidHostName {
                reason: "the name is longer than 253 bytes",
            });
        }
        if looks_like_ip_literal(host) {
            return Err(FakeSniError::AddressIsIpLiteral);
        }
        if !host.contains('.') {
            return Err(FakeSniError::InvalidHostName {
                reason: "the name has no dot, so it is not a fully qualified host name",
            });
        }
        for label in host.split('.') {
            if label.is_empty() {
                return Err(FakeSniError::InvalidHostName {
                    reason: "the name has an empty label",
                });
            }
            if label.len() > 63 {
                return Err(FakeSniError::InvalidHostName {
                    reason: "a label is longer than 63 bytes",
                });
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(FakeSniError::InvalidHostName {
                    reason: "a label starts or ends with a hyphen",
                });
            }
            for byte in label.bytes() {
                let ok = byte.is_ascii_alphanumeric() || byte == b'-';
                if !ok {
                    return Err(FakeSniError::InvalidHostName {
                        reason: "the name has a character a host name cannot carry; \
                                 use the punycode (xn--) form for non-ASCII names",
                    });
                }
            }
        }

        // Reject what the packet builder could not fit, here rather than at
        // send time, so the error surfaces when the config is applied.
        let room = sni_room_in_single_datagram();
        if host.len() > room {
            return Err(FakeSniError::TooLongForDatagram {
                len: host.len(),
                max: room,
            });
        }

        Ok(FakeSni(host.to_owned()))
    }

    /// The validated host name, without the trailing dot.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FakeSni {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// True for a dotted-quad IPv4 literal or anything bracket-wrapped or
/// colon-bearing, which can only be an IPv6 literal (or invalid, which the
/// label check rejects next anyway).
fn looks_like_ip_literal(host: &str) -> bool {
    if host.contains(':') {
        return true;
    }
    let octets: Vec<&str> = host.split('.').collect();
    octets.len() == 4
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.len() <= 3 && o.bytes().all(|b| b.is_ascii_digit()))
}

/// Largest SNI that still fits the single-datagram ClientHello.
///
/// The long-header room is fixed apart from the connection ID and the SNI
/// itself, and the ClientHello is padded up to the datagram, so this is a
/// static function of the constants above.
fn sni_room_in_single_datagram() -> usize {
    // Long header: first byte, version, DCID length + DCID, SCID length, token
    // length, two-byte Length, packet number.
    let header_len = 1 + 4 + 1 + CONNECTION_ID_LEN + 1 + 1 + 2 + PACKET_NUMBER_LEN;
    // CRYPTO frame header and the AEAD tag both eat into the payload.
    let frame_overhead = 1 + 2 + 2 + 16;
    let payload_room = QUIC_INITIAL_DATAGRAM_LEN - header_len - frame_overhead;

    // Everything in the ClientHello except the server_name bytes themselves.
    // The real fixed part is about 250 bytes; 700 leaves a wide margin for
    // future additions to the hello, and `crypto_frame_with_padding` asserts
    // the result rather than truncating it, so the margin can only make the
    // accepted names shorter than the packet allows, never longer.
    const CLIENT_HELLO_OVERHEAD_WITHOUT_SNI: usize = 700;
    payload_room.saturating_sub(CLIENT_HELLO_OVERHEAD_WITHOUT_SNI)
}

/// Builds one fake QUIC v1 client Initial carrying `sni`.
///
/// The result is exactly [`QUIC_INITIAL_DATAGRAM_LEN`] bytes: a real long
/// header, a real AEAD-protected CRYPTO frame holding the TLS ClientHello, and
/// PADDING to the end of the datagram, all sealed and header-protected with the
/// QUIC v1 initial keys derived from the connection ID inside the packet.
pub fn build_quic_initial(sni: &FakeSni, rng: &mut dyn RandomSource) -> Vec<u8> {
    let mut dcid = [0u8; CONNECTION_ID_LEN];
    rng.fill_bytes(&mut dcid);

    let client_hello = build_client_hello(sni, rng);
    let frames = crypto_frame_with_padding(&client_hello);

    seal_initial(&dcid, &frames)
}

/// The client's first Initial is protected with keys derived from the DCID it
/// chose for itself (RFC 9001, Section 5.2), so the same bytes serve as the key
/// ID and as the packet's destination connection ID.
fn seal_initial(dcid: &[u8], frames: &[u8]) -> Vec<u8> {
    seal_client_initial(dcid, frames, 0)
}

/// [`seal_initial`] with an explicit packet number, so the RFC 9001 A.2 vector
/// (packet number 2) can exercise this exact code.
fn seal_client_initial(dcid: &[u8], frames: &[u8], packet_number: u32) -> Vec<u8> {
    let keys = ClientInitialKeys::derive(dcid);

    let mut header = Vec::with_capacity(64);
    // Long header, fixed bit, Initial, four-byte packet number.
    header.push(0xc0 | (PACKET_NUMBER_LEN as u8 - 1));
    header.extend_from_slice(&1u32.to_be_bytes()); // QUIC version 1
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // empty source connection ID, like a browser's first flight
    header.push(0); // empty token

    let length = PACKET_NUMBER_LEN + frames.len() + 16;
    debug_assert!(length <= VARINT_2BYTE_MAX);
    header.extend_from_slice(&(0x4000u16 | length as u16).to_be_bytes());

    let packet_number_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes());

    let nonce = keys.nonce(packet_number);
    let mut packet = header;

    // The associated data is the unprotected header, so far unchanged; the
    // payload is sealed in its own buffer because `seal_in_place_append_tag`
    // appends the tag through `Extend`, which a `&mut [u8]` slice does not
    // implement for `&u8` (a `Vec<u8>` does).
    let mut payload = frames.to_vec();
    keys.aead
        .seal_in_place_append_tag(nonce, Aad::from(&packet), &mut payload)
        .expect("a 1250-byte Initial is far below the AEAD length limit");
    packet.extend_from_slice(&payload);

    // Header protection: the sample starts four bytes past the packet number
    // offset, so the mask hides the packet number and the low bits of the
    // first byte (RFC 9001, Section 5.4.2).
    let sample_start = packet_number_offset + 4;
    let sample = &packet[sample_start..sample_start + 16];
    let mask = keys
        .header_protection
        .new_mask(sample)
        .expect("AES header protection takes a 16-byte sample");

    packet[0] ^= mask[0] & 0x0f;
    for i in 0..PACKET_NUMBER_LEN {
        packet[packet_number_offset + i] ^= mask[1 + i];
    }
    packet
}

/// The QUIC v1 client initial keys for one connection ID.
struct ClientInitialKeys {
    aead: LessSafeKey,
    iv: [u8; NONCE_LEN],
    header_protection: HeaderProtectionKey,
}

impl ClientInitialKeys {
    fn derive(dcid: &[u8]) -> Self {
        // initial_secret = HKDF-Extract(initial_salt, dcid). HKDF-Extract is
        // HMAC-SHA256 keyed by the salt, which `ring::hmac` does directly.
        let initial_secret = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &QUIC_V1_INITIAL_SALT),
            dcid,
        );
        let mut client_secret = [0u8; 32];
        expand_label(initial_secret.as_ref(), b"client in", &mut client_secret);

        let mut key = [0u8; 16];
        expand_label(&client_secret, b"quic key", &mut key);
        let aead_key = UnboundKey::new(&AES_128_GCM, &key).expect("AES-128-GCM takes a 16-byte key");

        let mut iv = [0u8; NONCE_LEN];
        expand_label(&client_secret, b"quic iv", &mut iv);

        let mut hp = [0u8; 16];
        expand_label(&client_secret, b"quic hp", &mut hp);
        let header_protection = HeaderProtectionKey::new(&AES_128, &hp)
            .expect("AES-128 header protection takes a 16-byte key");

        ClientInitialKeys {
            aead: LessSafeKey::new(aead_key),
            iv,
            header_protection,
        }
    }

    /// The AEAD nonce: the static IV XORed with the packet number, padded on
    /// the left to the IV length (RFC 9001, Section 5.3).
    fn nonce(&self, packet_number: u32) -> Nonce {
        let mut nonce = self.iv;
        let pn = packet_number.to_be_bytes();
        let offset = NONCE_LEN - pn.len();
        for (i, byte) in pn.iter().enumerate() {
            nonce[offset + i] ^= byte;
        }
        Nonce::assume_unique_for_key(nonce)
    }
}

/// `HKDF-Expand-Label` from TLS 1.3 (RFC 8446, Section 7.1), as QUIC uses it.
///
/// The `label` is given without the `tls13 ` prefix; QUIC's initial derivation
/// always uses an empty context. `ring` keeps a `Prk` opaque, so the secret is
/// passed as bytes and rebuilt with `new_less_safe` — which is exactly its
/// documented purpose when the caller already holds the key material.
fn expand_label(secret: &[u8], label: &[u8], out: &mut [u8]) {
    let prk = Prk::new_less_safe(HKDF_SHA256, secret);

    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);

    let mut info = Vec::with_capacity(4 + full_label.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(0); // empty context

    prk.expand(&[&info], OkmLen(out.len()))
        .expect("HKDF-Expand-Label arguments are within the SHA-256 limit")
        .fill(out)
        .expect("`out` has exactly the requested length");
}

/// `KeyType` for a runtime output length, so `Prk::expand` knows how much to
/// produce.
#[derive(Debug, Clone, Copy)]
struct OkmLen(usize);

impl KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Packs the ClientHello into the single CRYPTO frame of the packet, padded
/// with PADDING frames to fill the datagram.
fn crypto_frame_with_padding(client_hello: &[u8]) -> Vec<u8> {
    let header_len = 1 + 4 + 1 + CONNECTION_ID_LEN + 1 + 1 + 2 + PACKET_NUMBER_LEN;
    let payload_len = QUIC_INITIAL_DATAGRAM_LEN - header_len - 16;

    // `FakeSni::new` caps the name at what fits, so this is a programming
    // error rather than a config error; fail loudly instead of truncating the
    // hello into an invalid packet.
    assert!(
        client_hello.len() + 5 <= payload_len,
        "ClientHello of {} bytes does not fit a {}-byte Initial",
        client_hello.len(),
        QUIC_INITIAL_DATAGRAM_LEN
    );

    let mut frames = Vec::with_capacity(payload_len);
    // CRYPTO frame: type, offset, length (RFC 9000, Section 19.6). A
    // browser's first CRYPTO frame starts at offset zero and both varints are
    // written in their two-byte form.
    frames.push(0x06);
    frames.extend_from_slice(&0x4000u16.to_be_bytes());
    frames.extend_from_slice(&(0x4000u16 | client_hello.len() as u16).to_be_bytes());
    frames.extend_from_slice(client_hello);
    frames.resize(payload_len, 0); // PADDING frames are zero bytes

    debug_assert_eq!(frames.len(), payload_len);
    frames
}

// ---------------------------------------------------------------------------
// TLS ClientHello
// ---------------------------------------------------------------------------

/// Builds a TLS 1.3 ClientHello shaped like the one Chrome sends over HTTP/3.
///
/// The shape matters as much as the SNI: a DPI box that sees an Initial
/// carrying an unusual hello — no GREASE, one key share, a bare extension
/// list — has as good a reason to drop it as one that sees an unknown SNI.
/// The layout here follows Chrome: GREASE first and last, a shuffled middle,
/// the SNI ahead of the key share, and `h3` as the only ALPN.
///
/// Chrome's post-quantum `X25519MLKEM768` share is left out because the hello
/// it belongs to does not fit one 1250-byte datagram. Its absence is the
/// pre-124 Chrome shape, still the one a middlebox most likely has on file.
fn build_client_hello(sni: &FakeSni, rng: &mut dyn RandomSource) -> Vec<u8> {
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);

    // GREASE values (RFC 8701) all carry the same 0x?a?a pattern.
    let grease = |rng: &mut dyn RandomSource| -> u16 {
        let n = rng.gen_range_u32(0, 15) as u16;
        (n << 12) | 0x0a00 | (n << 4) | 0x0a
    };
    let grease_cipher = grease(rng);
    let grease_group = grease(rng);
    let grease_version = grease(rng);
    let grease_ext_first = grease(rng);
    let grease_ext_last = grease(rng);

    // One X25519 share: a fresh public key per call, as a browser generates.
    let mut x25519_secret = [0u8; 32];
    rng.fill_bytes(&mut x25519_secret);
    let x25519_public = x25519_dalek::x25519(x25519_secret, x25519_dalek::X25519_BASEPOINT_BYTES);

    let mut server_names = vec![0u8]; // host_name
    server_names.extend_from_slice(&u16_prefixed(sni.as_str().as_bytes()));
    let sni_extension = extension(0x0000, &u16_prefixed(&server_names));

    let mut key_share_body = Vec::new();
    key_share_body.extend_from_slice(&grease_group.to_be_bytes());
    key_share_body.extend_from_slice(&u16_prefixed(&[])); // empty key exchange
    key_share_body.extend_from_slice(&0x001du16.to_be_bytes()); // x25519
    key_share_body.extend_from_slice(&u16_prefixed(&x25519_public));
    let key_share_extension = extension(0x0033, &u16_prefixed(&key_share_body));

    let groups = [grease_group, 0x001d, 0x0017, 0x0018];
    let supported_groups = extension(0x000a, &u16_prefixed(&be16_list(&groups)));
    let signature_algorithms = extension(
        0x000d,
        &u16_prefixed(&be16_list(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
    );
    let alpn = extension(0x0010, &u16_prefixed(&[&[2u8][..], b"h3"].concat()));
    let supported_versions = extension(0x002b, &[&[4u8][..], &be16_list(&[grease_version, 0x0304])].concat());
    let psk_key_exchange_modes = extension(0x002d, &[1, 1]);
    let compress_certificate = extension(0x001b, &[2, 0x00, 0x02]); // brotli
    let application_settings = extension(0x44cd, &u16_prefixed(&[&[2u8][..], b"h3"].concat()));
    let transport_parameters = extension(0x0039, &quic_transport_parameters());

    let mut middle: Vec<Vec<u8>> = vec![
        supported_groups,
        signature_algorithms,
        alpn,
        supported_versions,
        psk_key_exchange_modes,
        key_share_extension,
        compress_certificate,
        application_settings,
        transport_parameters,
        sni_extension,
    ];

    // Chrome shuffles its extensions per connection. Keep the SNI ahead of the
    // key share so it lands early in the hello, where SNI-based DPI reads.
    shuffle(&mut middle, rng);
    let sni_index = middle.iter().position(|e| e[0] == 0x00 && e[1] == 0x00);
    let key_share_index = middle.iter().position(|e| e[0] == 0x00 && e[1] == 0x33);
    if let (Some(sni_at), Some(share_at)) = (sni_index, key_share_index) {
        if sni_at > share_at {
            middle.swap(sni_at, share_at);
        }
    }

    let mut extensions = extension(grease_ext_first, &[]);
    for item in &middle {
        extensions.extend_from_slice(item);
    }
    extensions.extend_from_slice(&extension(grease_ext_last, &[0]));

    let mut body = Vec::with_capacity(300);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version, TLS 1.2
    body.extend_from_slice(&random);
    body.push(0); // empty legacy_session_id, as QUIC requires
    body.extend_from_slice(&u16_prefixed(&be16_list(&[grease_cipher, 0x1301, 0x1302, 0x1303])));
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    body.extend_from_slice(&u16_prefixed(&extensions));

    // Handshake header: type, then a three-byte length.
    let mut message = Vec::with_capacity(4 + body.len());
    message.push(0x01);
    let body_len = (body.len() as u32).to_be_bytes();
    message.extend_from_slice(&body_len[1..]);
    message.extend_from_slice(&body);
    message
}

/// Chrome's QUIC transport parameters, in Chrome's order.
fn quic_transport_parameters() -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in [
        (0x01u64, 30000u64),  // max_idle_timeout
        (0x03, 1472),         // max_udp_payload_size
        (0x04, 15728640),     // initial_max_data
        (0x05, 6291456),      // initial_max_stream_data_bidi_local
        (0x06, 6291456),      // initial_max_stream_data_bidi_remote
        (0x07, 6291456),      // initial_max_stream_data_uni
        (0x08, 100),          // initial_max_streams_bidi
        (0x09, 103),          // initial_max_streams_uni
        (0x20, 65536),        // max_datagram_frame_size
    ] {
        out.extend_from_slice(&varint(id));
        let encoded = varint(value);
        out.extend_from_slice(&varint(encoded.len() as u64));
        out.extend_from_slice(&encoded);
    }
    // initial_source_connection_id: empty, matching the empty SCID in the
    // packet header so the two agree, as RFC 9000 requires.
    out.extend_from_slice(&varint(0x0f));
    out.extend_from_slice(&varint(0));
    out
}

/// One QUIC varint (RFC 9000, Section 16) in its shortest form.
fn varint(value: u64) -> Vec<u8> {
    if value < 1 << 6 {
        vec![value as u8]
    } else if value < 1 << 14 {
        (0x4000u16 | value as u16).to_be_bytes().to_vec()
    } else if value < 1 << 30 {
        (0x8000_0000u32 | value as u32).to_be_bytes().to_vec()
    } else {
        (0xc000_0000_0000_0000u64 | value).to_be_bytes().to_vec()
    }
}

/// A TLS extension: two-byte type, two-byte length, body.
fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&u16_prefixed(body));
    out
}

/// Prefixes `body` with its length as a two-byte big-endian integer.
fn u16_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Big-endian encoding of a list of `u16`s.
fn be16_list(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// Fisher-Yates, driven by the config's RNG so tests can pin the order.
fn shuffle(items: &mut [Vec<u8>], rng: &mut dyn RandomSource) {
    for i in (1..items.len()).rev() {
        let j = rng.gen_range_u32(0, i as u32) as usize;
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic RNG so a failing layout can be reproduced.
    struct SeqRng(u64);

    impl RandomSource for SeqRng {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            for byte in out.iter_mut() {
                // xorshift64*, plenty for a layout test
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                *byte = (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as u8;
            }
        }
    }

    fn rng(seed: u64) -> SeqRng {
        SeqRng(seed | 1)
    }

    #[test]
    fn a_host_name_is_validated() {
        assert_eq!(FakeSni::new("www.cloudflare.com").unwrap().as_str(), "www.cloudflare.com");
        // A trailing dot is the same name to a resolver and to a DPI box.
        assert_eq!(FakeSni::new("www.cloudflare.com.").unwrap().as_str(), "www.cloudflare.com");
        assert_eq!(FakeSni::new("  www.cloudflare.com  ").unwrap().as_str(), "www.cloudflare.com");
        assert!(FakeSni::new("xn--80ak6aa92e.com").is_ok());
        assert!(FakeSni::new("a.b").is_ok());
    }

    #[test]
    fn invalid_host_names_are_rejected() {
        for bad in [
            "",
            "   ",
            "cloudflare",         // no dot
            ".com",               // empty label
            "a..b",               // empty label
            "-a.com",             // leading hyphen
            "a-.com",             // trailing hyphen
            "www.exa mple.com",   // space
            "www.exa@mple.com",   // not a host character
            "www.exämple.com",    // non-ASCII: must be punycode
        ] {
            assert!(FakeSni::new(bad).is_err(), "{bad:?} should be rejected");
        }
        assert_eq!(FakeSni::new("1.2.3.4"), Err(FakeSniError::AddressIsIpLiteral));
        assert_eq!(FakeSni::new("::1"), Err(FakeSniError::AddressIsIpLiteral));
        assert_eq!(FakeSni::new(&format!("{}.com", "x".repeat(64))).is_err(), true);
    }

    #[test]
    fn an_initial_is_a_full_sized_quic_packet() {
        let sni = FakeSni::new("www.cloudflare.com").unwrap();
        let packet = build_quic_initial(&sni, &mut rng(7));

        assert_eq!(packet.len(), QUIC_INITIAL_DATAGRAM_LEN);
        // Long header, fixed bit set, Initial type, four-byte packet number.
        // The low bits are header-protected, so only the top nibble is stable.
        assert_eq!(packet[0] & 0xf0, 0xc0);
        assert_eq!(&packet[1..5], &1u32.to_be_bytes(), "QUIC version 1");
        assert_eq!(packet[5] as usize, CONNECTION_ID_LEN);
    }

    #[test]
    fn the_initial_decrypts_to_a_crypto_frame_carrying_the_sni() {
        let sni = FakeSni::new("www.cloudflare.com").unwrap();
        let packet = build_quic_initial(&sni, &mut rng(11));

        let payload = open_initial(&packet);
        assert_eq!(payload[0], 0x06, "first frame is CRYPTO");
        let offset = u16::from_be_bytes([payload[1], payload[2]]) & 0x3fff;
        let len = u16::from_be_bytes([payload[3], payload[4]]) & 0x3fff;
        assert_eq!(offset as usize, 0);

        let hello = &payload[5..5 + len as usize];
        assert_eq!(hello[0], 0x01, "ClientHello handshake message");
        assert_eq!(server_name(hello), "www.cloudflare.com");
        assert!(
            payload[5 + len as usize..].iter().all(|b| *b == 0),
            "the rest of the payload is PADDING"
        );
    }

    #[test]
    fn the_sni_reaches_the_wire_for_any_accepted_name() {
        // The names people actually type, plus a long one near the cap.
        let names = [
            "www.cloudflare.com",
            "a.b",
            "xn--80ak6aa92e.com",
            "gateway.icloud.com",
            &format!("{}.example.com", "a".repeat(400)),
        ];
        for (i, name) in names.iter().enumerate() {
            let sni = FakeSni::new(name).unwrap_or_else(|e| panic!("{name} rejected: {e}"));
            let packet = build_quic_initial(&sni, &mut rng(101 + i as u64));
            assert_eq!(packet.len(), QUIC_INITIAL_DATAGRAM_LEN);
            let payload = open_initial(&packet);
            let len = (u16::from_be_bytes([payload[3], payload[4]]) & 0x3fff) as usize;
            assert_eq!(server_name(&payload[5..5 + len]), name[..]);
        }
    }

    #[test]
    fn every_packet_is_different() {
        let sni = FakeSni::new("www.cloudflare.com").unwrap();
        let mut r = rng(3);
        let first = build_quic_initial(&sni, &mut r);
        let second = build_quic_initial(&sni, &mut r);

        // A repeated byte pattern is exactly what the I1 fix exists to avoid.
        assert_ne!(first, second);
        assert_ne!(&first[..16], &second[..16], "connection IDs differ");
    }

    #[test]
    fn the_header_is_protected() {
        let sni = FakeSni::new("www.cloudflare.com").unwrap();
        let packet = build_quic_initial(&sni, &mut rng(13));

        // Removing header protection must put a zero packet number back, and
        // the protected first byte must not already look like one.
        let (first, packet_number) = open_header(&packet);
        assert_eq!(packet_number, 0);
        assert_eq!(first & 0x03, PACKET_NUMBER_LEN as u8 - 1);
    }

    /// The reference construction from RFC 9001 Appendix A.2, which pins the
    /// whole chain: HKDF-Extract with the v1 salt, HKDF-Expand-Label, the
    /// AES-128-GCM seal, and the AES-128 header protection mask.
    #[test]
    fn the_construction_matches_rfc9001_a2() {
        let dcid = hex_to_bytes("8394c8f03e515708");
        // Appendix A.2's `crypto` data is the CRYPTO frame *with* its header
        // (`060040f1`): type, offset 0, length 241. PAD it to a 1200-byte
        // datagram with zero PADDING frames, as the appendix does.
        let mut frames = hex_to_bytes(include_str!("../testdata/rfc9001_a2_crypto.hex").trim());
        assert_eq!(&frames[..5], &[0x06, 0x00, 0x40, 0xf1, 0x01]);

        let header_len = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + PACKET_NUMBER_LEN;
        let payload_len = 1200 - header_len - 16;
        frames.resize(payload_len, 0);

        let packet = seal_client_initial(&dcid, &frames, 2);
        assert_eq!(
            hex_lower(&packet),
            include_str!("../testdata/rfc9001_a2_packet.hex").trim(),
            "the sealed Initial must match the RFC byte for byte"
        );
    }

    // --- helpers -----------------------------------------------------------

    /// Removes header protection, returning the first byte and packet number.
    fn open_header(packet: &[u8]) -> (u8, u32) {
        let dcid_start = 6;
        let dcid_len = packet[5] as usize;
        let dcid = &packet[dcid_start..dcid_start + dcid_len];
        let keys = ClientInitialKeys::derive(dcid);
        let pn_offset = 1 + 4 + 1 + dcid_len + 1 + 1 + 2;
        let mask = keys
            .header_protection
            .new_mask(&packet[pn_offset + 4..pn_offset + 4 + 16])
            .unwrap();
        let first = packet[0] ^ (mask[0] & 0x0f);
        let mut pn = 0u32;
        for i in 0..PACKET_NUMBER_LEN {
            pn = (pn << 8) | u32::from(packet[pn_offset + i] ^ mask[1 + i]);
        }
        (first, pn)
    }

    /// Removes header protection and AEAD protection, returning the frames.
    fn open_initial(packet: &[u8]) -> Vec<u8> {
        let dcid_len = packet[5] as usize;
        let dcid = &packet[6..6 + dcid_len];
        let keys = ClientInitialKeys::derive(dcid);
        let pn_offset = 1 + 4 + 1 + dcid_len + 1 + 1 + 2;

        let mask = keys
            .header_protection
            .new_mask(&packet[pn_offset + 4..pn_offset + 4 + 16])
            .unwrap();
        let first = packet[0] ^ (mask[0] & 0x0f);

        let mut header = packet[..pn_offset + PACKET_NUMBER_LEN].to_vec();
        header[0] = first;
        let mut pn = 0u32;
        for i in 0..PACKET_NUMBER_LEN {
            let byte = packet[pn_offset + i] ^ mask[1 + i];
            header[pn_offset + i] = byte;
            pn = (pn << 8) | u32::from(byte);
        }

        let mut payload = packet[pn_offset + PACKET_NUMBER_LEN..].to_vec();
        let mut nonce_bytes = keys.iv;
        for (i, byte) in pn.to_be_bytes().iter().enumerate() {
            nonce_bytes[NONCE_LEN - 4 + i] ^= byte;
        }
        let plain = keys
            .aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&header),
                &mut payload,
            )
            .unwrap();
        plain.to_vec()
    }

    /// Pulls the `server_name` out of a ClientHello, walking it the way a
    /// DPI box does rather than searching for bytes.
    fn server_name(hello: &[u8]) -> String {
        assert_eq!(hello[0], 0x01, "handshake type ClientHello");
        let body_len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize;
        let body = &hello[4..4 + body_len];

        let mut i = 2 + 32; // legacy_version + random
        i += 1 + body[i] as usize; // legacy_session_id
        i += 2 + u16::from_be_bytes([body[i], body[i + 1]]) as usize; // cipher suites
        i += 1 + body[i] as usize; // compression methods
        let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
        i += 2;
        let end = i + ext_len;

        while i + 4 <= end {
            let kind = u16::from_be_bytes([body[i], body[i + 1]]);
            let len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
            let payload = &body[i + 4..i + 4 + len];
            if kind == 0x0000 {
                // server_name: list length, then name_type + length + name
                let name_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
                return String::from_utf8(payload[5..5 + name_len].to_vec()).unwrap();
            }
            i += 4 + len;
        }
        panic!("no server_name extension in the ClientHello");
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}
