//! Mirror of `device/noise-types.go` (plus the `tai64n` package it needs).
//!
//! Every item here maps 1:1 onto a Go declaration so that the rest of the
//! port can be reviewed side by side with `amneziawg-go`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// tai64n (package tai64n)
// ---------------------------------------------------------------------------

pub const TIMESTAMP_SIZE: usize = 12;
const TAI64N_BASE: u64 = 0x4000_0000_0000_000a;
const WHITENER_MASK: u32 = 0x0100_0000 - 1;

/// `tai64n.Timestamp`
pub type Timestamp = [u8; TIMESTAMP_SIZE];

fn stamp(t: SystemTime) -> Timestamp {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = TAI64N_BASE + d.as_secs();
    let nano = d.subsec_nanos() & !WHITENER_MASK;
    let mut out = [0u8; TIMESTAMP_SIZE];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nano.to_be_bytes());
    out
}

/// `tai64n.Now()`
pub fn tai64n_now() -> Timestamp {
    stamp(SystemTime::now())
}

/// `(t1 Timestamp) After(t2 Timestamp) bool`
pub fn timestamp_after(t1: &Timestamp, t2: &Timestamp) -> bool {
    t1[..] > t2[..]
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

pub const NOISE_PUBLIC_KEY_SIZE: usize = 32;
pub const NOISE_PRIVATE_KEY_SIZE: usize = 32;
pub const NOISE_PRESHARED_KEY_SIZE: usize = 32;
pub const HEADER_CIPHER_KEY_SIZE: usize = 32;
pub const HEADER_CIPHER_NONCE_SIZE: usize = 12;

/// Go uses a named type here so `NoisePublicKey` and `HeaderCipherKey` are
/// distinct; keep that property in Rust as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct NoisePublicKey(pub [u8; NOISE_PUBLIC_KEY_SIZE]);
pub type NoisePrivateKey = [u8; NOISE_PRIVATE_KEY_SIZE];
pub type NoisePresharedKey = [u8; NOISE_PRESHARED_KEY_SIZE];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HeaderCipherKey(pub [u8; HEADER_CIPHER_KEY_SIZE]);

pub trait KeyOps: Copy + Eq + Sized {
    fn is_zero(&self) -> bool;
    fn from_hex(src: &str) -> Result<Self, String>;
}

/// `subtle.ConstantTimeCompare(a, b) == 1`
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

fn load_exact_hex(len: usize, src: &str) -> Result<Vec<u8>, String> {
    let slice = crate::uapi::hex_decode(src)?;
    if slice.len() != len {
        return Err("hex string does not fit the slice".into());
    }
    Ok(slice)
}

impl KeyOps for NoisePublicKey {
    fn is_zero(&self) -> bool {
        self.0 == [0u8; NOISE_PUBLIC_KEY_SIZE]
    }
    fn from_hex(src: &str) -> Result<Self, String> {
        let v = load_exact_hex(NOISE_PUBLIC_KEY_SIZE, src)?;
        let mut k = [0u8; NOISE_PUBLIC_KEY_SIZE];
        k.copy_from_slice(&v);
        Ok(NoisePublicKey(k))
    }
}

impl KeyOps for HeaderCipherKey {
    fn is_zero(&self) -> bool {
        self.0 == [0u8; HEADER_CIPHER_KEY_SIZE]
    }
    fn from_hex(src: &str) -> Result<Self, String> {
        let v = load_exact_hex(HEADER_CIPHER_KEY_SIZE, src)?;
        let mut k = [0u8; HEADER_CIPHER_KEY_SIZE];
        k.copy_from_slice(&v);
        Ok(HeaderCipherKey(k))
    }
}

/// `(key *NoisePrivateKey) FromHex(src)` (also clamps).
pub fn private_key_from_hex(src: &str) -> Result<NoisePrivateKey, String> {
    let v = load_exact_hex(NOISE_PRIVATE_KEY_SIZE, src)?;
    let mut k = [0u8; NOISE_PRIVATE_KEY_SIZE];
    k.copy_from_slice(&v);
    Ok(crate::curve25519::clamp(k))
}

/// `(key *NoisePrivateKey) FromMaybeZeroHex(src)`
pub fn private_key_from_maybe_zero_hex(src: &str) -> Result<NoisePrivateKey, String> {
    let v = load_exact_hex(NOISE_PRIVATE_KEY_SIZE, src)?;
    let mut k = [0u8; NOISE_PRIVATE_KEY_SIZE];
    k.copy_from_slice(&v);
    if k == [0u8; NOISE_PRIVATE_KEY_SIZE] {
        return Ok(k);
    }
    Ok(crate::curve25519::clamp(k))
}

// ---------------------------------------------------------------------------
// UintRange (device/noise-types.go)
// ---------------------------------------------------------------------------

/// `type UintRange uint64` — low half is `lo`, high half is `hi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct UintRange(pub u64);

impl UintRange {
    pub const fn from_u32(lo: u32, hi: u32) -> UintRange {
        UintRange((hi as u64) << 32 | lo as u64)
    }

    /// `(r *UintRange) FromString(str)`
    pub fn from_string(s: &str) -> Result<UintRange, String> {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err("wrong format".into());
        }
        let lo: u32 = parts[0].trim().parse().map_err(|_| "invalid number".to_string())?;
        let hi: u32 = if parts.len() > 1 {
            parts[1].trim().parse().map_err(|_| "invalid number".to_string())?
        } else {
            lo
        };
        if hi < lo {
            return Err("wrong range specified".into());
        }
        Ok(UintRange::from_u32(lo, hi))
    }

    pub fn contains(&self, num: u32) -> bool {
        self.lo() <= num && num <= self.hi()
    }

    pub fn is_zero(&self) -> bool {
        self.0 == 0
    }

    pub fn pick_one(&self) -> u32 {
        let lo = self.lo();
        let hi = self.hi();
        lo + crate::rand::fastrandn(hi - lo + 1)
    }

    pub fn to_string_range(&self) -> String {
        if self.lo() == self.hi() {
            format!("{}", self.lo())
        } else {
            format!("{}-{}", self.lo(), self.hi())
        }
    }

    pub fn overlap(&self, right: UintRange) -> bool {
        self.lo() <= right.hi() && right.lo() <= self.hi()
    }

    pub fn lo(&self) -> u32 {
        self.0 as u32
    }

    pub fn hi(&self) -> u32 {
        (self.0 >> 32) as u32
    }
}

impl core::fmt::Display for UintRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_string_range())
    }
}

/// `type AtomicUintRange struct { v atomic.Uint64 }`
#[derive(Default)]
pub struct AtomicUintRange(AtomicU64);

impl AtomicUintRange {
    pub fn load(&self) -> UintRange {
        UintRange(self.0.load(Ordering::Relaxed))
    }
    pub fn store(&self, r: UintRange) {
        self.0.store(r.0, Ordering::Relaxed)
    }
    pub fn swap(&self, r: UintRange) -> UintRange {
        UintRange(self.0.swap(r.0, Ordering::Relaxed))
    }
}

// ---------------------------------------------------------------------------
// Misc helpers from constants.go
// ---------------------------------------------------------------------------

/// `setZero(b []byte)`
pub fn set_zero(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) }
    }
}

/// `max(0, a - b - c)` for durations (Go 1.21 builtin `max`).
pub fn duration_max_zero(d: Duration) -> Duration {
    d
}
