//! AmneziaWG obfuscation primitives: the `I1`–`I5` "special junk" packet chains
//! (CPS — *Custom Protocol Signature*) with tags:
//!
//! | tag        | meaning                                                |
//! |------------|--------------------------------------------------------|
//! | `<b 0xHEX>`| literal bytes                                           |
//! | `<t>`      | current Unix timestamp (big endian, 4 bytes)            |
//! | `<r N>`    | N random bytes                                          |
//! | `<rc N>`   | N random ASCII letters                                  |
//! | `<rd N>`   | N random digits                                         |
//! | `<d>`      | passthrough of the packet being obfuscated              |
//! | `<ds>`     | base64 (raw) of the packet                              |
//! | `<dz N>`   | packet length encoded big-endian in N bytes             |
//!
//! This mirrors `device/obf*.go` from amneziawg-go.

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq)]
pub enum Obf {
    Bytes(Vec<u8>),
    Timestamp,
    Rand(usize),
    RandChars(usize),
    RandDigits(usize),
    Data,
    DataString,
    DataSize(usize),
}

const CHARS52: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS10: &[u8] = b"0123456789";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Fill `dst` with cryptographically strong random bytes.
pub fn random_bytes(dst: &mut [u8]) {
    crate::rand::fill(dst);
}

pub fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    random_bytes(&mut b);
    u32::from_le_bytes(b)
}

pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    random_bytes(&mut b);
    u64::from_le_bytes(b)
}

/// Uniform-ish random in `[0, n)`.
pub fn random_below(n: u32) -> u32 {
    if n <= 1 {
        return 0;
    }
    random_u32() % n
}

fn parse_len(v: &str) -> Result<usize, String> {
    let n: i64 = v.parse().map_err(|_| format!("invalid length: {v}"))?;
    if n < 0 {
        return Err(format!("length must not be negative, got {n}"));
    }
    Ok(n as usize)
}

fn hex_decode(v: &str) -> Result<Vec<u8>, String> {
    let v = v.strip_prefix("0x").unwrap_or(v);
    if v.is_empty() {
        return Err("empty argument".into());
    }
    if v.len() % 2 != 0 {
        return Err("odd amount of symbols".into());
    }
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(v.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or("invalid hex")?;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or("invalid hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

impl Obf {
    fn build(tag: &str, val: &str) -> Result<Obf, String> {
        Ok(match tag {
            "b" => Obf::Bytes(hex_decode(val)?),
            "t" => Obf::Timestamp,
            "r" => Obf::Rand(parse_len(val)?),
            "rc" => Obf::RandChars(parse_len(val)?),
            "rd" => Obf::RandDigits(parse_len(val)?),
            "d" => Obf::Data,
            "ds" => Obf::DataString,
            "dz" => Obf::DataSize(parse_len(val)?),
            _ => return Err(format!("unknown tag <{tag}>")),
        })
    }

    pub fn obfuscated_len(&self, src_len: usize) -> usize {
        match self {
            Obf::Bytes(b) => b.len(),
            Obf::Timestamp => 4,
            Obf::Rand(n) | Obf::RandChars(n) | Obf::RandDigits(n) | Obf::DataSize(n) => *n,
            Obf::Data => src_len,
            Obf::DataString => (src_len * 4 + 2) / 3, // unpadded base64 length
        }
    }

    pub fn deobfuscated_len(&self, src_len: usize) -> usize {
        match self {
            Obf::Data => src_len,
            // `base64.RawStdEncoding`: n bytes decode to floor(n * 3 / 4).
            Obf::DataString => src_len * 3 / 4,
            _ => 0,
        }
    }

    fn obfuscate(&self, dst: &mut [u8], src: &[u8]) {
        match self {
            Obf::Bytes(b) => dst[..b.len()].copy_from_slice(b),
            Obf::Timestamp => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as u32;
                dst[..4].copy_from_slice(&now.to_be_bytes());
            }
            Obf::Rand(n) => random_bytes(&mut dst[..*n]),
            Obf::RandChars(n) => {
                random_bytes(&mut dst[..*n]);
                for b in dst[..*n].iter_mut() {
                    *b = CHARS52[(*b as usize) % 52];
                }
            }
            Obf::RandDigits(n) => {
                random_bytes(&mut dst[..*n]);
                for b in dst[..*n].iter_mut() {
                    *b = DIGITS10[(*b as usize) % 10];
                }
            }
            Obf::Data => dst[..src.len()].copy_from_slice(src),
            Obf::DataString => {
                let n = self.obfuscated_len(src.len());
                base64_encode_raw(src, &mut dst[..n]);
            }
            Obf::DataSize(n) => {
                let mut len = src.len();
                for i in (0..*n).rev() {
                    dst[i] = (len & 0xff) as u8;
                    len >>= 8;
                }
            }
        }
    }

    fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool {
        match self {
            Obf::Bytes(b) => &src[..b.len()] == b.as_slice(),
            Obf::RandChars(n) => src[..*n].iter().all(|b| b.is_ascii_alphabetic()),
            Obf::RandDigits(n) => src[..*n].iter().all(|b| b.is_ascii_digit()),
            Obf::Data => {
                let n = core::cmp::min(dst.len(), src.len());
                dst[..n].copy_from_slice(&src[..n]);
                true
            }
            // Go's decoder ignores the error and always reports success, so
            // malformed base64 is not a reason to drop the packet.
            Obf::DataString => {
                let _ = base64_decode_raw(src, dst);
                true
            }
            _ => true,
        }
    }
}

fn base64_encode_raw(src: &[u8], dst: &mut [u8]) -> usize {
    let mut i = 0;
    let mut o = 0;
    while i + 2 < src.len() {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | src[i + 2] as u32;
        dst[o] = B64[((n >> 18) & 63) as usize];
        dst[o + 1] = B64[((n >> 12) & 63) as usize];
        dst[o + 2] = B64[((n >> 6) & 63) as usize];
        dst[o + 3] = B64[(n & 63) as usize];
        i += 3;
        o += 4;
    }
    let rem = src.len() - i;
    if rem == 1 {
        let n = (src[i] as u32) << 16;
        dst[o] = B64[((n >> 18) & 63) as usize];
        dst[o + 1] = B64[((n >> 12) & 63) as usize];
        o += 2;
    } else if rem == 2 {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        dst[o] = B64[((n >> 18) & 63) as usize];
        dst[o + 1] = B64[((n >> 12) & 63) as usize];
        dst[o + 2] = B64[((n >> 6) & 63) as usize];
        o += 3;
    }
    o
}

fn base64_decode_raw(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut o = 0;
    for &c in src {
        let v = match B64.iter().position(|&x| x == c) {
            Some(v) => v as u32,
            None => return None,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if o >= dst.len() {
                return None;
            }
            dst[o] = ((acc >> bits) & 0xff) as u8;
            o += 1;
        }
    }
    Some(o)
}

/// A parsed `I1`–`I5` chain.
#[derive(Clone, Debug, PartialEq)]
pub struct ObfChain {
    pub spec: String,
    pub obfs: Vec<Obf>,
}

impl ObfChain {
    pub fn parse(spec: &str) -> Result<Option<ObfChain>, String> {
        let mut obfs = Vec::new();
        let mut errors = Vec::new();
        let mut idx = 0;
        let bytes = spec.as_bytes();
        while idx < bytes.len() {
            let start = match spec[idx..].find('<') {
                Some(s) => idx + s,
                None => break,
            };
            let end = match spec[start..].find('>') {
                Some(e) => start + e,
                None => return Err("missing enclosing >".into()),
            };
            let tag = &spec[start + 1..end];
            let mut parts = tag.split_whitespace();
            let key = parts.next().unwrap_or("");
            let val = parts.next().unwrap_or("");
            if key.is_empty() {
                errors.push("empty tag".to_string());
            } else {
                match Obf::build(key, val) {
                    Ok(o) => obfs.push(o),
                    Err(e) => errors.push(format!("failed to build <{key}>: {e}")),
                }
            }
            idx = end + 1;
        }
        if !errors.is_empty() {
            return Err(errors.join(", "));
        }
        if obfs.is_empty() {
            return Ok(None);
        }
        Ok(Some(ObfChain { spec: spec.to_string(), obfs }))
    }

    pub fn obfuscated_len(&self, n: usize) -> usize {
        self.obfs.iter().map(|o| o.obfuscated_len(n)).sum()
    }

    fn static_len(&self) -> usize {
        self.obfuscated_len(0)
    }

    pub fn deobfuscated_len(&self, n: usize) -> usize {
        let dynamic = n.saturating_sub(self.static_len());
        self.obfs.iter().map(|o| o.deobfuscated_len(dynamic)).sum()
    }

    /// Build the packet payload for this chain (`src` is the "data" input, usually empty).
    pub fn obfuscate(&self, src: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; self.obfuscated_len(src.len())];
        let mut written = 0;
        for o in &self.obfs {
            let n = o.obfuscated_len(src.len());
            o.obfuscate(&mut out[written..written + n], src);
            written += n;
        }
        out
    }

    pub fn deobfuscate(&self, src: &[u8]) -> Option<Vec<u8>> {
        let dynamic = src.len().checked_sub(self.static_len())?;
        let mut out = vec![0u8; self.deobfuscated_len(src.len())];
        let mut written = 0;
        let mut read = 0;
        for o in &self.obfs {
            let deobf_len = o.deobfuscated_len(dynamic);
            let obf_len = o.obfuscated_len(deobf_len);
            if read + obf_len > src.len() {
                return None;
            }
            if !o.deobfuscate(&mut out[written..written + deobf_len], &src[read..read + obf_len]) {
                return None;
            }
            written += deobf_len;
            read += obf_len;
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_sizes() {
        let c = ObfChain::parse("<b 0xf1><r 8><rc 4><rd 3><t><dz 2><ds>").unwrap().unwrap();
        assert_eq!(c.obfuscated_len(0), 1 + 8 + 4 + 3 + 4 + 2 + 0);
        assert_eq!(c.obfuscated_len(10), 22 + 14); // ds of 10 bytes = ceil(10*4/3) = 14
        let payload = c.obfuscate(b"helloworld");
        assert_eq!(payload.len(), c.obfuscated_len(10));
        assert_eq!(payload[0], 0xf1);
        assert!(payload[9..13].iter().all(|b| b.is_ascii_alphabetic()));
        assert!(payload[13..16].iter().all(|b| b.is_ascii_digit()));
        let data = c.deobfuscate(&payload).unwrap();
        assert_eq!(data, b"helloworld".to_vec());
    }

    #[test]
    fn empty_and_errors() {
        assert!(ObfChain::parse("").unwrap().is_none());
        assert!(ObfChain::parse("<zzz>").is_err());
        assert!(ObfChain::parse("<b 0xf>").is_err());
    }
}
