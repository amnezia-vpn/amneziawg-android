//! The WireGuard/AmneziaWG cross-platform userspace configuration protocol
//! ("UAPI"): `key=value` lines, a blank line terminates an operation.
//!
//! The Android GUI already produces this format from a `.conf` file
//! (`Config.toAwgUserspaceString()`), and `awg-quick`/`wg` speak it too, so the
//! Rust backend accepts the very same input as the Go implementation did.

use crate::noise::{Obfuscation, PublicKey, UintRange};
use crate::obf::ObfChain;
use std::net::SocketAddr;

#[derive(Clone, Debug, Default)]
pub struct PeerConfig {
    pub public_key: PublicKey,
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive_interval: UintRange,
    pub allowed_ips: Vec<(IpPrefix, bool)>,
    /// `ipcSetPeer.pkaOn` — PKA went from off to on in this request.
    pub pka_on: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub bits: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpAddr {
    pub fn is_v4(&self) -> bool {
        matches!(self, IpAddr::V4(_))
    }
    pub fn octets(&self) -> Vec<u8> {
        match self {
            IpAddr::V4(a) => a.to_vec(),
            IpAddr::V6(a) => a.to_vec(),
        }
    }
  }

impl core::fmt::Display for IpAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IpAddr::V4(a) => write!(f, "{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            IpAddr::V6(a) => {
                // RFC 5952-ish, good enough for UAPI round-trips.
                write!(
                    f,
                    "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                    u16::from_be_bytes([a[0], a[1]]),
                    u16::from_be_bytes([a[2], a[3]]),
                    u16::from_be_bytes([a[4], a[5]]),
                    u16::from_be_bytes([a[6], a[7]]),
                    u16::from_be_bytes([a[8], a[9]]),
                    u16::from_be_bytes([a[10], a[11]]),
                    u16::from_be_bytes([a[12], a[13]]),
                    u16::from_be_bytes([a[14], a[15]])
                )
            }
        }
    }
}

impl core::fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl IpPrefix {
    pub fn parse(s: &str) -> Result<IpPrefix, String> {
        let (addr, bits) = s.split_once('/').ok_or_else(|| format!("invalid prefix: {s}"))?;
        let addr = parse_ip(addr)?;
        let bits: u8 = bits.parse().map_err(|_| format!("invalid prefix length: {s}"))?;
        let max = if addr.is_v4() { 32 } else { 128 };
        if bits > max {
            return Err(format!("invalid prefix length: {s}"));
        }
        Ok(IpPrefix { addr, bits })
    }
}

pub fn parse_ip(s: &str) -> Result<IpAddr, String> {
    if let Ok(v4) = s.parse::<std::net::Ipv4Addr>() {
        return Ok(IpAddr::V4(v4.octets()));
    }
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        return Ok(IpAddr::V6(v6.octets()));
    }
    Err(format!("invalid IP address: {s}"))
}

#[derive(Clone, Debug, Default)]
pub struct SetConfig {
    /// `[Interface]` `TransportMode=udp|tcp` (or the two switch keys below).
    pub transport: crate::transport::TransportConfig,
    pub private_key: Option<[u8; 32]>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub replace_peers: bool,
    pub obfuscation: PartialObfuscation,
    pub peers: Vec<PeerConfig>,
    /// Post-quantum exchange material, see [`crate::pq`]. `pq_ek`/`pq_dk` are the
    /// responder's ML-KEM-768 key pair and `pq_ct` is the initiator's
    /// ciphertext; once both sides hold a secret the resulting hybrid value is
    /// what the caller writes to `preshared_key`.
    pub pq: PartialPq,
}

/// Values of the `pq_*` UAPI keys. Absent means "leave as configured".
#[derive(Clone, Debug, Default)]
pub struct PartialPq {
    pub ek: Option<crate::mlkem::EncapsulationKey>,
    pub dk: Option<crate::mlkem::DecapsulationKey>,
    pub ct: Option<crate::mlkem::Ciphertext>,
}

/// Values that may be absent from a `set` operation (merging semantics).
#[derive(Clone, Debug, Default)]
pub struct PartialObfuscation {
    pub s1: Option<u32>,
    pub s2: Option<u32>,
    pub s3: Option<u32>,
    pub s4: Option<u32>,
    pub h1: Option<UintRange>,
    pub h2: Option<UintRange>,
    pub h3: Option<UintRange>,
    pub h4: Option<UintRange>,
    pub junk_count: Option<u32>,
    pub junk_min: Option<u32>,
    pub junk_max: Option<u32>,
    pub ipackets: [Option<Option<ObfChain>>; 5],
    pub header_protection_key: Option<[u8; 32]>,
    pub content_padding_addition: Option<UintRange>,
    pub random_trailers: Option<bool>,
    pub rekey_after_time: Option<UintRange>,
    pub rekey_timeout: Option<UintRange>,
    pub reject_after_time: Option<UintRange>,
    pub keepalive_timeout: Option<UintRange>,
    pub max_handshake_attempts: Option<UintRange>,
    pub disable_cookies: Option<bool>,
}

impl PartialObfuscation {
    pub fn apply_to(&self, obf: &mut Obfuscation) -> Result<(), String> {
        if let Some(v) = self.s1 {
            obf.s1 = v;
        }
        if let Some(v) = self.s2 {
            obf.s2 = v;
        }
        if let Some(v) = self.s3 {
            obf.s3 = v;
        }
        if let Some(v) = self.s4 {
            obf.s4 = v;
        }
        if let Some(v) = self.h1 {
            obf.h1 = v;
        }
        if let Some(v) = self.h2 {
            obf.h2 = v;
        }
        if let Some(v) = self.h3 {
            obf.h3 = v;
        }
        if let Some(v) = self.h4 {
            obf.h4 = v;
        }
        if let Some(v) = self.junk_count {
            obf.junk_count = v;
        }
        if let Some(v) = self.junk_min {
            obf.junk_min = v;
        }
        if let Some(v) = self.junk_max {
            obf.junk_max = v;
        }
        for (i, p) in self.ipackets.iter().enumerate() {
            if let Some(v) = p {
                obf.ipackets[i] = v.clone();
            }
        }
        if let Some(v) = self.header_protection_key {
            obf.header_protection_key = if v.iter().all(|&b| b == 0) { None } else { Some(v) };
        }
        if let Some(v) = self.content_padding_addition {
            obf.content_padding_addition = v;
        }
        if let Some(v) = self.random_trailers {
            obf.random_trailers = v;
        }
        obf.validate()
    }
}

fn parse_hex32(v: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(v)?;
    if bytes.len() != 32 {
        return Err("hex string does not fit the slice".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn hex_decode(v: &str) -> Result<Vec<u8>, String> {
    if v.len() % 2 != 0 {
        return Err("odd amount of hex symbols".into());
    }
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(v.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or("invalid hex")?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("invalid hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn parse_u32(v: &str) -> Result<u32, String> {
    v.trim().parse().map_err(|_| format!("invalid number: {v}"))
}

fn parse_bool(v: &str) -> Result<bool, String> {
    match v.trim() {
        "1" | "true" | "on" | "yes" | "t" => Ok(true),
        "0" | "false" | "off" | "no" | "f" => Ok(false),
        _ => Err(format!("invalid boolean: {v}")),
    }
}

/// Parse a `set=1` operation body (lines after the operation header, terminated
/// by a blank line or the end of input).
pub fn parse_set(input: &str) -> Result<SetConfig, String> {
    let mut cfg = SetConfig::default();
    let mut device_section = true;

    for line in input.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| format!("failed to parse line {line:?}"))?;
        if key == "public_key" {
            device_section = false;
            cfg.peers.push(PeerConfig {
                public_key: parse_hex32(value).map_err(|e| format!("failed to get peer by public key: {e}"))?,
                ..Default::default()
            });
            continue;
        }
        if device_section {
            match key {
                "private_key" => {
                    let mut k = parse_hex32(value).map_err(|e| format!("failed to set private_key: {e}"))?;
                    if k.iter().all(|&b| b == 0) {
                        cfg.private_key = None;
                    } else {
                        k[0] &= 248;
                        k[31] = (k[31] & 127) | 64;
                        cfg.private_key = Some(k);
                    }
                }
                "listen_port" => {
                    cfg.listen_port = Some(value.trim().parse().map_err(|_| format!("failed to parse listen_port: {value}"))?)
                }
                "fwmark" => cfg.fwmark = Some(parse_u32(value).map_err(|e| format!("invalid fwmark: {e}"))?),
                "replace_peers" => {
                    cfg.replace_peers = parse_bool(value).map_err(|_| format!("failed to set replace_peers, invalid value: {value}"))?
                }
                "jc" => cfg.obfuscation.junk_count = Some(parse_u32(value).map_err(|e| format!("failed to parse jc: {e}"))?),
                "jmin" => cfg.obfuscation.junk_min = Some(parse_u32(value).map_err(|e| format!("failed to parse jmin: {e}"))?),
                "jmax" => cfg.obfuscation.junk_max = Some(parse_u32(value).map_err(|e| format!("failed to parse jmax: {e}"))?),
                "s1" => cfg.obfuscation.s1 = Some(value.trim().parse().map_err(|_| format!("failed to parse s1: {value}"))?),
                "s2" => cfg.obfuscation.s2 = Some(value.trim().parse().map_err(|_| format!("failed to parse s2: {value}"))?),
                "s3" => cfg.obfuscation.s3 = Some(value.trim().parse().map_err(|_| format!("failed to parse s3: {value}"))?),
                "s4" => cfg.obfuscation.s4 = Some(value.trim().parse().map_err(|_| format!("failed to parse s4: {value}"))?),
                "h1" => cfg.obfuscation.h1 = Some(UintRange::parse(value).map_err(|e| format!("failed to parse h1: {e}"))?),
                "h2" => cfg.obfuscation.h2 = Some(UintRange::parse(value).map_err(|e| format!("failed to parse h2: {e}"))?),
                "h3" => cfg.obfuscation.h3 = Some(UintRange::parse(value).map_err(|e| format!("failed to parse h3: {e}"))?),
                "h4" => cfg.obfuscation.h4 = Some(UintRange::parse(value).map_err(|e| format!("failed to parse h4: {e}"))?),
                "i1" | "i2" | "i3" | "i4" | "i5" => {
                    let idx = (key.as_bytes()[1] - b'1') as usize;
                    let chain = ObfChain::parse(value).map_err(|e| format!("failed to parse {key}: {e}"))?;
                    cfg.obfuscation.ipackets[idx] = Some(chain);
                }
                "header_protection_key" => {
                    cfg.obfuscation.header_protection_key = Some(
                        parse_hex32(value).map_err(|e| format!("failed to set header_protection_key: {e}"))?,
                    )
                }
                "content_padding_addition" => {
                    cfg.obfuscation.content_padding_addition =
                        Some(UintRange::parse(value).map_err(|e| format!("failed to parse content_padding_addition: {e}"))?)
                }
                "random_trailers" => {
                    cfg.obfuscation.random_trailers = Some(parse_bool(value).map_err(|e| format!("failed to parse random_trailers: {e}"))?)
                }
                "rekey_after_time" => {
                    cfg.obfuscation.rekey_after_time = Some(UintRange::parse(value).map_err(|e| format!("failed to parse rekey_after_time: {e}"))?)
                }
                "rekey_timeout" => {
                    cfg.obfuscation.rekey_timeout = Some(UintRange::parse(value).map_err(|e| format!("failed to parse rekey_timeout: {e}"))?)
                }
                "reject_after_time" => {
                    cfg.obfuscation.reject_after_time =
                        Some(UintRange::parse(value).map_err(|e| format!("failed to parse reject_after_time: {e}"))?)
                }
                "keepalive_timeout" => {
                    cfg.obfuscation.keepalive_timeout =
                        Some(UintRange::parse(value).map_err(|e| format!("failed to parse keepalive_timeout: {e}"))?)
                }
                "max_handshake_attempts" => {
                    cfg.obfuscation.max_handshake_attempts =
                        Some(UintRange::parse(value).map_err(|e| format!("failed to parse max_handshake_attempts: {e}"))?)
                }
                "transportmode" | "transport_mode" => {
                    cfg.transport.mode = match crate::transport::TransportMode::parse(value) {
                        Ok(crate::transport::TransportMode::Tcp) => crate::transport::TransportModeConfig::Tcp,
                        Ok(crate::transport::TransportMode::Udp) => crate::transport::TransportModeConfig::Udp,
                        Err(e) => return Err(e),
                    }
                }
                "tcp_over_udp" | "tcpoverudp" => {
                    cfg.transport.tcp_over_udp = parse_bool(value).map_err(|e| format!("failed to parse tcp_over_udp: {e}"))?
                }
                "udp_over_tcp" | "udpovertcp" | "udp_over_tcp_mode" => {
                    cfg.transport.udp_over_tcp = parse_bool(value).map_err(|e| format!("failed to parse udp_over_tcp: {e}"))?
                }
                "disable_cookies" => {
                    cfg.obfuscation.disable_cookies = Some(parse_bool(value).map_err(|e| format!("failed to parse disable_cookies: {e}"))?)
                }
                "pq_ek" => {
                    let v = hex_decode(value).map_err(|e| format!("failed to set pq_ek: {e}"))?;
                    if v.len() != crate::mlkem::EK_SIZE {
                        return Err(format!(
                            "failed to set pq_ek: expected {} bytes, got {}",
                            crate::mlkem::EK_SIZE,
                            v.len()
                        ));
                    }
                    let mut ek = [0u8; crate::mlkem::EK_SIZE];
                    ek.copy_from_slice(&v);
                    cfg.pq.ek = Some(ek);
                }
                "pq_dk" => {
                    let v = hex_decode(value).map_err(|e| format!("failed to set pq_dk: {e}"))?;
                    if v.len() != crate::mlkem::DK_SIZE {
                        return Err(format!(
                            "failed to set pq_dk: expected {} bytes, got {}",
                            crate::mlkem::DK_SIZE,
                            v.len()
                        ));
                    }
                    let mut dk = [0u8; crate::mlkem::DK_SIZE];
                    dk.copy_from_slice(&v);
                    cfg.pq.dk = Some(dk);
                }
                "pq_ct" => {
                    let v = hex_decode(value).map_err(|e| format!("failed to set pq_ct: {e}"))?;
                    if v.len() != crate::mlkem::CT_SIZE {
                        return Err(format!(
                            "failed to set pq_ct: expected {} bytes, got {}",
                            crate::mlkem::CT_SIZE,
                            v.len()
                        ));
                    }
                    let mut ct = [0u8; crate::mlkem::CT_SIZE];
                    ct.copy_from_slice(&v);
                    cfg.pq.ct = Some(ct);
                }
                other => return Err(format!("invalid UAPI device key: {other}")),
            }
            continue;
        }

        // Peer section.
        let peer = cfg.peers.last_mut().expect("peer section");
        match key {
            "update_only" | "remove" => {
                // The Android GUI never uses these; accept and ignore.
                if !parse_bool(value).unwrap_or(false) {
                    return Err(format!("failed to set {key}, invalid value: {value}"));
                }
            }
            "preshared_key" => {
                let k = parse_hex32(value).map_err(|e| format!("failed to set preshared key: {e}"))?;
                peer.preshared_key = if k.iter().all(|&b| b == 0) { None } else { Some(k) };
            }
            "endpoint" => {
                peer.endpoint = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| format!("failed to set endpoint {value}"))?,
                )
            }
            "persistent_keepalive_interval" => {
                let rang = UintRange::parse(value)
                    .map_err(|e| format!("failed to set persistent keepalive interval: {e}"))?;
                // `peer.pkaOn = old.IsZero() && !rang.IsZero()` — only turning PKA
                // on sends the immediate keepalive.
                let old = core::mem::replace(&mut peer.persistent_keepalive_interval, rang);
                peer.pka_on = old.is_zero() && !rang.is_zero();
            }
            "replace_allowed_ips" => {
                peer.allowed_ips.clear();
            }
            "allowed_ip" => {
                let (add, v) = match value.strip_prefix('-') {
                    Some(rest) => (false, rest),
                    None => (true, value),
                };
                let prefix = IpPrefix::parse(v.trim()).map_err(|e| format!("failed to set allowed ip: {e}"))?;
                peer.allowed_ips.push((prefix, add));
            }
            "protocol_version" => {
                if value.trim() != "1" {
                    return Err(format!("invalid protocol version: {value}"));
                }
            }
            other => return Err(format!("invalid UAPI peer key: {other}")),
        }
    }
    Ok(cfg)
}

/// Parse a complete UAPI request (as served on the `set=1` socket path).
pub fn parse_request(input: &str) -> Result<SetConfig, String> {
    let mut lines = input.splitn(2, '\n');
    let op = lines.next().unwrap_or("");
    let rest = lines.next().unwrap_or("");
    match op.trim_end_matches('\r') {
        "set=1" => parse_set(rest),
        other => Err(format!("invalid UAPI operation: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
listen_port=51820
jc=4
jmin=50
jmax=1000
s1=86
s2=40
s3=30
s4=26
h1=1234567
h2=2345678
h3=3456789
h4=4567890
i1=<b 0x0102030405>
random_trailers=on
rekey_after_time=120
disable_cookies=0
replace_peers=true
public_key=8532d1c0cbc4e34d3f8a4d3c2c0a1f9caf0e3d2b1a09876543210fedcba98765
allowed_ip=0.0.0.0/0
allowed_ip=::/0
endpoint=192.0.2.1:51820
persistent_keepalive_interval=25
preshared_key=0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a090807060504030201000
protocol_version=1
";

    #[test]
    fn parse_full_set() {
        let cfg = parse_request(&format!("set=1\n{CONF}")).unwrap();
        assert_eq!(cfg.listen_port, Some(51820));
        assert!(cfg.replace_peers);
        assert_eq!(cfg.obfuscation.s1, Some(86));
        assert_eq!(cfg.obfuscation.h4, Some(UintRange::exact(4567890)));
        assert_eq!(cfg.obfuscation.random_trailers, Some(true));
        assert!(cfg.obfuscation.ipackets[0].as_ref().unwrap().is_some());
        assert_eq!(cfg.peers.len(), 1);
        let p = &cfg.peers[0];
        assert_eq!(p.endpoint.unwrap().port(), 51820);
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!(p.persistent_keepalive_interval.lo, 25);

        let mut obf = Obfuscation::awg_default();
        cfg.obfuscation.apply_to(&mut obf).unwrap();
        assert_eq!(obf.s1, 86);
        assert!(obf.random_trailers);
        assert!(obf.header_protection_key.is_none());
    }

    /// Exactly what `Config.toAwgUserspaceString()` emits for a 3.1 profile
    /// (key order, `replace_peers=true`, `random_trailers=1`, an endpoint with
    /// an IPv6 literal).  If the Java serializer changes, this test fires.
    #[test]
    fn parses_java_serialized_config() {
        let java = "private_key=080b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b4b\n\
listen_port=51820\n\
jc=120\n\
jmin=1\n\
jmax=1200\n\
s1=86\n\
s2=574\n\
s3=12\n\
s4=27\n\
h1=114514-1919810\n\
h2=2000001-2500000\n\
h3=3000000-3499999\n\
h4=7000000-7999999\n\
i1=<b 0x0123456789abcdef>\n\
i2=<r 16>\n\
i3=<rc 32><rd 8>\n\
i4=<t>\n\
i5=<b 0xdeadbeef><dz 2>\n\
header_protection_key=0101010101010101010101010101010101010101010101010101010101010101\n\
content_padding_addition=16\n\
rekey_after_time=120\n\
rekey_timeout=5\n\
reject_after_time=180\n\
keepalive_timeout=10\n\
max_handshake_attempts=18\n\
random_trailers=1\n\
disable_cookies=0\n\
replace_peers=true\n\
public_key=8532d1c0cbc4e34d3f8a4d3c2c0a1f9caf0e3d2b1a09876543210fedcba98765\n\
allowed_ip=0.0.0.0/0\n\
allowed_ip=::/0\n\
endpoint=[2001:db8::1]:51820\n\
persistent_keepalive_interval=25\n\
preshared_key=0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a090807060504030201000\n";
        let cfg = parse_request(&format!("set=1\n{java}")).unwrap();
        assert_eq!(cfg.listen_port, Some(51820));
        assert!(cfg.replace_peers);
        assert_eq!(cfg.obfuscation.junk_count, Some(120));
        assert_eq!(cfg.obfuscation.header_protection_key, Some([0x01; 32]));
        assert_eq!(cfg.obfuscation.content_padding_addition, Some(UintRange::exact(16)));
        assert_eq!(cfg.obfuscation.max_handshake_attempts, Some(UintRange::exact(18)));
        assert_eq!(cfg.obfuscation.random_trailers, Some(true));
        assert_eq!(cfg.peers.len(), 1);
        let p = &cfg.peers[0];
        assert_eq!(p.persistent_keepalive_interval.lo, 25);
        let ep = p.endpoint.expect("v6 endpoint");
        assert!(ep.is_ipv6(), "IPv6 literal endpoint must parse: {ep}");

        let mut obf = Obfuscation::awg_default();
        cfg.obfuscation.apply_to(&mut obf).unwrap();
        assert_eq!(obf.s2, 574);
        assert!(obf.header_protection_key.is_some());
        assert!(obf.ipackets.iter().all(|c| c.is_some()), "all five CPS chains");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_request("get=1\n").is_err());
        assert!(parse_request("set=1\nnonsense\n").is_err());
        assert!(parse_request("set=1\npublic_key=zz\n").is_err());
        assert!(parse_request("set=1\nh1=10-5\n").is_err());
    }

    #[test]
    fn transport_switches() {
        // The Java side emits these two keys (see Interface.toAwgUserspaceString).
        let cfg = parse_set("udp_over_tcp=1\n").expect("udp_over_tcp must parse");
        assert!(cfg.transport.udp_over_tcp);
        assert!(!cfg.transport.tcp_over_udp);
        assert_eq!(cfg.transport.mode(), crate::transport::TransportMode::Tcp);
        assert!(cfg.transport.validate().is_ok());

        let cfg = parse_set("tcp_over_udp=1\n").expect("tcp_over_udp must parse");
        assert!(cfg.transport.tcp_over_udp);
        // Safe direction: no wire change.
        assert_eq!(cfg.transport.mode(), crate::transport::TransportMode::Udp);

        let cfg = parse_set("udp_over_tcp=0\n").expect("0 must parse as off");
        assert!(!cfg.transport.udp_over_tcp);

        // Both on is a configuration error, reported by validate().
        let cfg = parse_set("udp_over_tcp=1\ntcp_over_udp=1\n").expect("syntax is valid");
        assert!(cfg.transport.validate().is_err());

        // Explicit mode wins and accepts the words the UI uses.
        let cfg = parse_set("transportmode=tcp\n").expect("transportmode must parse");
        assert_eq!(cfg.transport.mode(), crate::transport::TransportMode::Tcp);
        assert!(parse_set("transportmode=sctp\n").is_err());
        assert!(parse_set("udp_over_tcp=maybe\n").is_err());
    }

    #[test]
    fn pq_keys_roundtrip_through_uapi() {
        use crate::pq::PqState;

        let mut responder = PqState::new();
        let ek = responder.generate();
        let dk = responder.dk.unwrap();
        let mut initiator = PqState::new();
        let ct = initiator.encapsulate(&ek);

        let conf = format!(
            "private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\npq_ek={}\npq_dk={}\npq_ct={}\n",
            hex_encode(&ek),
            hex_encode(&dk),
            hex_encode(&ct)
        );
        let cfg = parse_set(&conf).expect("pq keys must parse");
        assert_eq!(cfg.pq.ek, Some(ek));
        assert_eq!(cfg.pq.dk, Some(dk));
        assert_eq!(cfg.pq.ct, Some(ct));
    }

    #[test]
    fn pq_keys_of_wrong_length_are_rejected() {
        // 32 bytes is a valid hex string but the wrong size for every pq key.
        let short = "aa".repeat(32);
        for key in ["pq_ek", "pq_dk", "pq_ct"] {
            let conf = format!("private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n{key}={short}\n");
            let err = parse_set(&conf).expect_err("short key must be rejected");
            assert!(err.contains(key), "error should name the key, got: {err}");
        }
    }

    #[test]
    fn hex_roundtrip() {
        let mut data = [0u8; 32];
        for (i, b) in data.iter_mut().enumerate() {
            *b = i as u8 * 7;
        }
        assert_eq!(hex_decode(&hex_encode(&data)).unwrap(), data.to_vec());
    }
}

/// Standard base64 with padding (Go's `base64.StdEncoding`).
pub fn base64_encode(data: &[u8]) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    out
}
