//! Port of `device/cookie.go` (CookieChecker / CookieGenerator).

use crate::blake2s::blake2s128_keyed;
use crate::chacha::xaead_open;
use crate::chacha::xaead_seal;
use crate::noise_proto::{WG_LABEL_COOKIE, WG_LABEL_MAC1};
use crate::rand;
use crate::types::{set_zero, NoisePublicKey};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `CookieRefreshTime = time.Second * 120`
pub const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);

/// `blake2s.Size128`
pub const SIZE_128: usize = 16;
/// `chacha20poly1305.KeySize`
pub const KEY_SIZE: usize = 32;
/// `chacha20poly1305.NonceSizeX`
pub const NONCE_SIZE_X: usize = 24;

#[derive(Default)]
struct Mac1 {
    key: [u8; 32],
}

#[derive(Default)]
struct CheckerMac2 {
    secret: [u8; 32],
    secret_set: Option<Instant>,
    encryption_key: [u8; KEY_SIZE],
}

struct CheckerInner {
    mac1: Mac1,
    mac2: CheckerMac2,
}

pub struct CookieChecker {
    inner: Mutex<CheckerInner>,
}

impl Default for CookieChecker {
    fn default() -> Self {
        CookieChecker { inner: Mutex::new(CheckerInner { mac1: Mac1::default(), mac2: CheckerMac2::default() }) }
    }
}

impl CookieChecker {
    /// `(st *CookieChecker) Init(pk NoisePublicKey)`
    pub fn init(&self, pk: &NoisePublicKey) {
        let mut st = self.inner.lock().unwrap();
        st.mac1.key = {
            let mut h = crate::blake2s::Blake2s::new(32);
            h.update(WG_LABEL_MAC1.as_bytes());
            h.update(&pk.0);
            h.finalize()
        };
        st.mac2.encryption_key = {
            let mut h = crate::blake2s::Blake2s::new(32);
            h.update(WG_LABEL_COOKIE.as_bytes());
            h.update(&pk.0);
            h.finalize()
        };
        st.mac2.secret_set = None;
    }

    /// `(st *CookieChecker) CheckMAC1(msg []byte) bool`
    pub fn check_mac1(&self, msg: &[u8]) -> bool {
        if msg.len() < 2 * SIZE_128 {
            return false;
        }
        let st = self.inner.lock().unwrap();
        let smac2 = msg.len() - SIZE_128;
        let smac1 = smac2 - SIZE_128;
        let mac1 = blake2s128_keyed(&st.mac1.key, &msg[..smac1]);
        crate::types::constant_time_eq(&mac1, &msg[smac1..smac2])
    }

    /// `(st *CookieChecker) CheckMAC2(msg, src []byte) bool`
    pub fn check_mac2(&self, msg: &[u8], src: &[u8]) -> bool {
        let st = self.inner.lock().unwrap();
        let fresh = match st.mac2.secret_set {
            Some(t) => t.elapsed() <= COOKIE_REFRESH_TIME,
            None => false,
        };
        if !fresh {
            return false;
        }
        let cookie = blake2s128_keyed(&st.mac2.secret, src);
        let smac2 = msg.len() - SIZE_128;
        let mac2 = blake2s128_keyed(&cookie, &msg[..smac2]);
        crate::types::constant_time_eq(&mac2, &msg[smac2..])
    }

    /// `(st *CookieChecker) CreateReply(msg, recv, src, msgType)`
    pub fn create_reply(
        &self,
        msg: &[u8],
        recv: u32,
        src: &[u8],
        msg_type: u32,
    ) -> Option<crate::noise_proto::MessageCookieReply> {
        // refresh cookie secret
        let mut st = self.inner.lock().unwrap();
        let fresh = st.mac2.secret_set.map(|t| t.elapsed() <= COOKIE_REFRESH_TIME).unwrap_or(false);
        if !fresh {
            rand::fill(&mut st.mac2.secret);
            st.mac2.secret_set = Some(Instant::now());
        }
        let cookie = blake2s128_keyed(&st.mac2.secret, src);

        let size = msg.len();
        let smac2 = size - SIZE_128;
        let smac1 = smac2 - SIZE_128;

        let mut reply = crate::noise_proto::MessageCookieReply {
            msg_type,
            receiver: recv,
            nonce: [0u8; NONCE_SIZE_X],
            cookie: [0u8; SIZE_128 + 16],
        };
        rand::fill(&mut reply.nonce);

        let sealed = xaead_seal(&st.mac2.encryption_key, &reply.nonce, &cookie, &msg[smac1..smac2]);
        reply.cookie.copy_from_slice(&sealed);
        Some(reply)
    }
}

#[derive(Default)]
struct GeneratorMac2 {
    cookie: [u8; SIZE_128],
    cookie_set: Option<Instant>,
    has_last_mac1: bool,
    last_mac1: [u8; SIZE_128],
    encryption_key: [u8; KEY_SIZE],
}

struct GeneratorInner {
    mac1: Mac1,
    mac2: GeneratorMac2,
}

pub struct CookieGenerator {
    inner: Mutex<GeneratorInner>,
}

impl Default for CookieGenerator {
    fn default() -> Self {
        CookieGenerator {
            inner: Mutex::new(GeneratorInner { mac1: Mac1::default(), mac2: GeneratorMac2::default() }),
        }
    }
}

impl CookieGenerator {
    /// `(st *CookieGenerator) Init(pk NoisePublicKey)`
    pub fn init(&self, pk: &NoisePublicKey) {
        let mut st = self.inner.lock().unwrap();
        st.mac1.key = {
            let mut h = crate::blake2s::Blake2s::new(32);
            h.update(WG_LABEL_MAC1.as_bytes());
            h.update(&pk.0);
            h.finalize()
        };
        st.mac2.encryption_key = {
            let mut h = crate::blake2s::Blake2s::new(32);
            h.update(WG_LABEL_COOKIE.as_bytes());
            h.update(&pk.0);
            h.finalize()
        };
        st.mac2.cookie_set = None;
    }

    /// `(st *CookieGenerator) ConsumeReply(msg)`
    pub fn consume_reply(&self, msg: &crate::noise_proto::MessageCookieReply) -> bool {
        let mut st = self.inner.lock().unwrap();
        if !st.mac2.has_last_mac1 {
            return false;
        }
        let aad = st.mac2.last_mac1;
        match xaead_open(&st.mac2.encryption_key, &msg.nonce, &msg.cookie, &aad) {
            Some(cookie) if cookie.len() == SIZE_128 => {
                st.mac2.cookie_set = Some(Instant::now());
                st.mac2.cookie.copy_from_slice(&cookie);
                true
            }
            _ => false,
        }
    }

    /// `(st *CookieGenerator) AddMacs(msg []byte)`
    pub fn add_macs(&self, msg: &mut [u8]) {
        let size = msg.len();
        let smac2 = size - SIZE_128;
        let smac1 = smac2 - SIZE_128;

        let mut st = self.inner.lock().unwrap();

        // mac1
        let mac1 = blake2s128_keyed(&st.mac1.key, &msg[..smac1]);
        msg[smac1..smac2].copy_from_slice(&mac1);
        st.mac2.last_mac1 = mac1;
        st.mac2.has_last_mac1 = true;

        // mac2
        let fresh = st.mac2.cookie_set.map(|t| t.elapsed() <= COOKIE_REFRESH_TIME).unwrap_or(false);
        if !fresh {
            return;
        }
        let mac2 = blake2s128_keyed(&st.mac2.cookie, &msg[..smac2]);
        msg[smac2..].copy_from_slice(&mac2);
    }
}

/// `setZero` on the cookie secret (used on tear-down paths).
pub fn zero_cookie_secret(secret: &mut [u8; 32]) {
    set_zero(secret);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac1_roundtrip_and_mac2_reply() {
        let pk = NoisePublicKey([9u8; 32]);
        let checker = CookieChecker::default();
        checker.init(&pk);
        let gen = CookieGenerator::default();
        gen.init(&pk);

        let mut msg = vec![0u8; 148];
        gen.add_macs(&mut msg);
        assert!(checker.check_mac1(&msg), "mac1 must verify");
        // no cookie yet -> mac2 is zero and must be rejected
        assert!(!checker.check_mac2(&msg, b"1.2.3.4"));

        let reply = checker.create_reply(&msg, 7, b"1.2.3.4", 3).unwrap();
        assert!(gen.consume_reply(&reply), "cookie must decrypt");
        gen.add_macs(&mut msg);
        assert!(checker.check_mac2(&msg, b"1.2.3.4"), "mac2 must verify after cookie");
        assert!(!checker.check_mac2(&msg, b"5.6.7.8"), "mac2 is bound to the source address");
    }

    #[test]
    fn tampering_breaks_mac1() {
        let pk = NoisePublicKey([1u8; 32]);
        let checker = CookieChecker::default();
        checker.init(&pk);
        let gen = CookieGenerator::default();
        gen.init(&pk);
        let mut msg = vec![7u8; 92];
        gen.add_macs(&mut msg);
        msg[0] ^= 1;
        assert!(!checker.check_mac1(&msg));
    }
}
