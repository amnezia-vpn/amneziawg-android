//! Port of `device/noise-helpers.go`.

use crate::blake2s::Blake2s;
use crate::rand;
use crate::types::{set_zero, NoisePrivateKey, NoisePublicKey};

pub const BLAKE2S_SIZE: usize = 32;
pub const BLAKE2S_SIZE_128: usize = 16;

/// `HMAC1(sum *[32]byte, key, in0 []byte)` — HMAC-BLAKE2s over one block.
pub fn hmac1(key: &[u8], in0: &[u8]) -> [u8; BLAKE2S_SIZE] {
    // HMAC key block: keys are <= 32 bytes, so pad to the 64-byte block size.
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block.copy_from_slice(&Blake2s::new(32).chain(key).finalize());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let inner = Blake2s::new(32).chain(&ipad).chain(in0).finalize();
    let mut outer = Blake2s::new(32);
    outer.update(&opad);
    outer.update(&inner);
    outer.finalize()
}

/// `HMAC2(sum *[32]byte, key, in0, in1 []byte)`
pub fn hmac2(key: &[u8], in0: &[u8], in1: &[u8]) -> [u8; BLAKE2S_SIZE] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block.copy_from_slice(&Blake2s::new(32).chain(key).finalize());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Blake2s::new(32);
    inner.update(&ipad);
    inner.update(in0);
    inner.update(in1);
    let inner = inner.finalize();
    let mut outer = Blake2s::new(32);
    outer.update(&opad);
    outer.update(&inner);
    outer.finalize()
}

/// `KDF1(t0, key, input)`
pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; BLAKE2S_SIZE] {
    let t0 = hmac1(key, input);
    hmac1(&t0, &[0x1])
}

/// `KDF2(t0, t1, key, input)`
pub fn kdf2(key: &[u8], input: &[u8]) -> ([u8; BLAKE2S_SIZE], [u8; BLAKE2S_SIZE]) {
    let mut prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x1]);
    let t1 = hmac2(&prk, &t0, &[0x2]);
    set_zero(&mut prk);
    (t0, t1)
}

/// `KDF3(t0, t1, t2, key, input)`
pub fn kdf3(
    key: &[u8],
    input: &[u8],
) -> ([u8; BLAKE2S_SIZE], [u8; BLAKE2S_SIZE], [u8; BLAKE2S_SIZE]) {
    let mut prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x1]);
    let t1 = hmac2(&prk, &t0, &[0x2]);
    let t2 = hmac2(&prk, &t1, &[0x3]);
    set_zero(&mut prk);
    (t0, t1, t2)
}

/// `isZero(val []byte) bool`
pub fn is_zero(val: &[u8]) -> bool {
    let mut acc = 1u8;
    for &b in val {
        acc &= if b == 0 { 1 } else { 0 };
    }
    acc == 1
}

/// `newPrivateKey() (sk NoisePrivateKey, err error)`
pub fn new_private_key() -> NoisePrivateKey {
    let mut sk = [0u8; 32];
    rand::fill(&mut sk);
    crate::curve25519::clamp(sk)
}

/// `(sk *NoisePrivateKey) publicKey() (pk NoisePublicKey)`
pub fn public_key(sk: &NoisePrivateKey) -> NoisePublicKey {
    NoisePublicKey(crate::curve25519::public_key(*sk))
}

pub const ERR_INVALID_PUBLIC_KEY: &str = "invalid public key";

/// `(sk *NoisePrivateKey) sharedSecret(pk) ([32]byte, error)`
pub fn shared_secret(sk: &NoisePrivateKey, pk: &NoisePublicKey) -> Result<[u8; 32], String> {
    match crate::curve25519::shared_secret(*sk, pk.0) {
        Some(ss) if !is_zero(&ss) => Ok(ss),
        _ => Err(ERR_INVALID_PUBLIC_KEY.into()),
    }
}

/// `mixKey(dst, c, data)`
pub fn mix_key(c: &[u8; 32], data: &[u8]) -> [u8; 32] {
    kdf1(c, data)
}

/// `mixHash(dst, h, data)`
pub fn mix_hash(h: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut hash = Blake2s::new(32);
    hash.update(h);
    hash.update(data);
    hash.finalize()
}

impl Blake2s {
    /// Small helper so the HMAC code above reads like the Go version.
    fn chain(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_matches_rfc5869_shape() {
        let (t0, t1) = kdf2(&[0u8; 32], b"input");
        assert_ne!(t0, t1);
        let (a, b, c) = kdf3(&[0u8; 32], b"input");
        assert_eq!(a, kdf2(&[0u8; 32], b"input").0);
        assert_ne!(b, c);
    }

    #[test]
    fn shared_secret_rejects_low_order() {
        let sk = new_private_key();
        assert!(shared_secret(&sk, &NoisePublicKey([0u8; 32])).is_err());
    }

    #[test]
    fn hmac_matches_reference_vector() {
        // HMAC-BLAKE2s-256(key="key", data="The quick brown fox jumps over the lazy dog")
        let got = hmac1(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            crate::uapi::hex_encode(&got),
            "f93215bb90d4af4c3061cd932fb169fb8bb8a91d0b4022baea1271e1323cd9a0"
        );
    }
}
