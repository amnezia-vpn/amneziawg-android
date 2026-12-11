//! ChaCha20 (RFC 8439), Poly1305 (RFC 8439) and the AEAD constructions built on them:
//! `ChaCha20-Poly1305` (IETF, 96-bit nonce) and `XChaCha20-Poly1305` (192-bit nonce).
//!
//! Both are used by AmneziaWG: the former for the Noise `aead` fields, the latter for
//! the encrypted cookie reply. Header protection (AWG 3.x) uses the raw ChaCha20 keystream.

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([nonce[i * 4], nonce[i * 4 + 1], nonce[i * 4 + 2], nonce[i * 4 + 3]]);
    }
    let mut work = state;
    for _ in 0..10 {
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&work[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

/// XOR `data` in place with the ChaCha20 keystream starting at `counter`.
pub fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut idx = 0;
    while idx < data.len() {
        let ks = chacha20_block(key, counter, nonce);
        let n = core::cmp::min(64, data.len() - idx);
        for i in 0..n {
            data[idx + i] ^= ks[i];
        }
        idx += n;
        counter = counter.wrapping_add(1);
    }
}

/// Raw ChaCha20 keystream generation (used by AmneziaWG header protection).
pub fn chacha20_keystream_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    chacha20_xor(key, 0, nonce, data);
}


/// A stateful ChaCha20 keystream applier (used by AmneziaWG header protection,
/// which XORs consecutive sub-slices of a message with one keystream).
pub struct ChaCha20Keystream {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
    block: [u8; 64],
    pos: usize,
}

impl ChaCha20Keystream {
    pub fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        ChaCha20Keystream {
            key: *key,
            nonce: *nonce,
            counter: 0,
            block: [0u8; 64],
            pos: 64,
        }
    }

    /// XOR `data` with the next keystream bytes.
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos >= 64 {
                self.block = chacha20_block(&self.key, self.counter, &self.nonce);
                self.counter = self.counter.wrapping_add(1);
                self.pos = 0;
            }
            *b ^= self.block[self.pos];
            self.pos += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Poly1305
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);
        let pad0 = u32::from_le_bytes([key[16], key[17], key[18], key[19]]);
        let pad1 = u32::from_le_bytes([key[20], key[21], key[22], key[23]]);
        let pad2 = u32::from_le_bytes([key[24], key[25], key[26], key[27]]);
        let pad3 = u32::from_le_bytes([key[28], key[29], key[30], key[31]]);
        Poly1305 {
            r: [
                t0 & 0x3ffffff,
                ((t0 >> 26) | (t1 << 6)) & 0x3ffff03,
                ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff,
                ((t2 >> 14) | (t3 << 18)) & 0x3f03fff,
                (t3 >> 8) & 0x00fffff,
            ],
            h: [0, 0, 0, 0, 0],
            pad: [pad0, pad1, pad2, pad3],
        }
    }

    fn blocks(&mut self, mut data: &[u8], final_block: bool) {
        let hibit = if final_block { 0x1000000 } else { 0 };
        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process(&block, hibit);
            data = &data[16..];
        }
        if !data.is_empty() {
            let mut block = [0u8; 16];
            block[..data.len()].copy_from_slice(data);
            block[data.len()] = 1;
            self.process(&block, 0);
        }
    }

    fn process(&mut self, block: &[u8; 16], hibit: u32) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
        let r0 = self.r[0];
        let r1 = self.r[1];
        let r2 = self.r[2];
        let r3 = self.r[3];
        let r4 = self.r[4];
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let mut h0 = self.h[0] + (t0 & 0x3ffffff);
        let mut h1 = self.h[1] + (((t1 << 6) | (t0 >> 26)) & 0x3ffffff);
        let mut h2 = self.h[2] + (((t2 << 12) | (t1 >> 20)) & 0x3ffffff);
        let mut h3 = self.h[3] + (((t3 << 18) | (t2 >> 14)) & 0x3ffffff);
        let mut h4 = self.h[4] + ((t3 >> 8) + hibit);

        let d0 = (h0 as u64) * (r0 as u64)
            + (h1 as u64) * (s4 as u64)
            + (h2 as u64) * (s3 as u64)
            + (h3 as u64) * (s2 as u64)
            + (h4 as u64) * (s1 as u64);
        let mut d1 = (h0 as u64) * (r1 as u64)
            + (h1 as u64) * (r0 as u64)
            + (h2 as u64) * (s4 as u64)
            + (h3 as u64) * (s3 as u64)
            + (h4 as u64) * (s2 as u64);
        let mut d2 = (h0 as u64) * (r2 as u64)
            + (h1 as u64) * (r1 as u64)
            + (h2 as u64) * (r0 as u64)
            + (h3 as u64) * (s4 as u64)
            + (h4 as u64) * (s3 as u64);
        let mut d3 = (h0 as u64) * (r3 as u64)
            + (h1 as u64) * (r2 as u64)
            + (h2 as u64) * (r1 as u64)
            + (h3 as u64) * (r0 as u64)
            + (h4 as u64) * (s4 as u64);
        let mut d4 = (h0 as u64) * (r4 as u64)
            + (h1 as u64) * (r3 as u64)
            + (h2 as u64) * (r2 as u64)
            + (h3 as u64) * (r1 as u64)
            + (h4 as u64) * (r0 as u64);

        let mut c: u64;
        c = d0 >> 26;
        h0 = (d0 as u32) & 0x3ffffff;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 as u32) & 0x3ffffff;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 as u32) & 0x3ffffff;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 as u32) & 0x3ffffff;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 as u32) & 0x3ffffff;
        h0 += (c as u32) * 5;
        c = (h0 >> 26) as u64;
        h0 &= 0x3ffffff;
        h1 += c as u32;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn finalize(self) -> [u8; 16] {
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x3ffffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ffffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ffffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;

        // compute h + -p
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x3ffffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x3ffffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x3ffffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x3ffffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // select h if h < p, or h + -p if h >= p
        let mask = (g4 >> 31).wrapping_sub(1);
        let g0 = g0 & mask;
        let g1 = g1 & mask;
        let g2 = g2 & mask;
        let g3 = g3 & mask;
        let g4 = g4 & mask;
        let mask = !mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // h = h % (2^128)
        h0 = (h0) | (h1 << 26);
        h1 = (h1 >> 6) | (h2 << 20);
        h2 = (h2 >> 12) | (h3 << 14);
        h3 = (h3 >> 18) | (h4 << 8);

        // mac = (h + pad) % (2^128)
        let mut f = h0 as u64 + self.pad[0] as u64;
        let mut mac0 = f as u32;
        f = h1 as u64 + self.pad[1] as u64 + (f >> 32);
        let mut mac1 = f as u32;
        f = h2 as u64 + self.pad[2] as u64 + (f >> 32);
        let mut mac2 = f as u32;
        f = h3 as u64 + self.pad[3] as u64 + (f >> 32);
        let mac3 = f as u32;
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&mac0.to_le_bytes());
        out[4..8].copy_from_slice(&mac1.to_le_bytes());
        out[8..12].copy_from_slice(&mac2.to_le_bytes());
        out[12..16].copy_from_slice(&mac3.to_le_bytes());
        // Avoid unused-mut warnings on some toolchains.
        mac0 = 0;
        mac1 = 0;
        mac2 = 0;
        let _ = (mac0, mac1, mac2);
        out
    }
}

/// Compute the Poly1305 MAC of `data` under `key`.
pub fn poly1305_mac(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.blocks(data, true);
    p.finalize()
}

// ---------------------------------------------------------------------------
// AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8)
// ---------------------------------------------------------------------------

const TAG_LEN: usize = 16;

fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let mut block = chacha20_block(key, 0, nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(&block[..32]);
    // Zeroise the block, it holds key material.
    for b in block.iter_mut() {
        *b = 0;
    }
    out
}

fn aead_mac(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let pkey = poly1305_key_gen(key, nonce);
    let mut mac_data = Vec::with_capacity(aad.len() + ct.len() + 32 + 32);
    mac_data.extend_from_slice(aad);
    if !aad.len().is_multiple_of(16) {
        let pad = 16 - (aad.len() % 16);
        mac_data.extend_from_slice(&[0u8; 16][..pad]);
    }
    mac_data.extend_from_slice(ct);
    if !ct.len().is_multiple_of(16) {
        let pad = 16 - (ct.len() % 16);
        mac_data.extend_from_slice(&[0u8; 16][..pad]);
    }
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let tag = poly1305_mac(&pkey, &mac_data);
    for b in mac_data.iter_mut() {
        *b = 0;
    }
    tag
}

/// `ChaCha20-Poly1305` seal. Returns ciphertext||tag.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut ct = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ct);
    let tag = aead_mac(key, nonce, aad, &ct);
    ct.extend_from_slice(&tag);
    ct
}

/// `ChaCha20-Poly1305` open. `ct` is ciphertext||tag.
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if ct.len() < TAG_LEN {
        return None;
    }
    let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
    let expect = aead_mac(key, nonce, aad, body);
    let mut diff = 0u8;
    for i in 0..TAG_LEN {
        diff |= expect[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    let mut pt = body.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Some(pt)
}

/// `XChaCha20-Poly1305` seal (used for the AmneziaWG/WireGuard cookie reply).
pub fn xaead_seal(key: &[u8; 32], nonce24: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let (k, n) = xchacha_derive(key, nonce24);
    aead_seal(&k, &n, plaintext, aad)
}

/// `XChaCha20-Poly1305` open. `ct` is ciphertext||tag.
pub fn xaead_open(key: &[u8; 32], nonce24: &[u8; 24], ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let (k, n) = xchacha_derive(key, nonce24);
    aead_open(&k, &n, ct, aad)
}

fn xchacha_derive(key: &[u8; 32], nonce24: &[u8; 24]) -> ([u8; 32], [u8; 12]) {
    // subkey = HChaCha20(key, nonce[0..16])
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes([
            nonce24[i * 4],
            nonce24[i * 4 + 1],
            nonce24[i * 4 + 2],
            nonce24[i * 4 + 3],
        ]);
    }
    let mut work = state;
    for _ in 0..10 {
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }
    let mut subkey = [0u8; 32];
    for i in 0..4 {
        subkey[i * 4..i * 4 + 4].copy_from_slice(&work[i].to_le_bytes());
    }
    for i in 0..4 {
        subkey[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&work[12 + i].to_le_bytes());
    }
    let mut n12 = [0u8; 12];
    n12[4..].copy_from_slice(&nonce24[16..24]);
    (subkey, n12)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8439_chacha20_block_and_encryption() {
        // RFC 8439 §2.3.2 block function and §2.4.2 encryption example.
        let key: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = hex("000000090000004a00000000").try_into().unwrap();
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(
            &block[..],
            &hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
                  d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")[..]
        );

        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut data = plaintext.to_vec();
        // RFC 8439 §2.4.2 uses nonce ...004a (counter starts at 1).
        let nonce_enc: [u8; 12] = hex("000000000000004a00000000").try_into().unwrap();
        chacha20_xor(&key, 1, &nonce_enc, &mut data);
        assert_eq!(
            &data[..],
            &hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
                  f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
                  07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
                  5af90bbf74a35be6b40b8eedf2785e42874d")[..]
        );
    }

    #[test]
    fn rfc8439_poly1305_and_aead() {
        // RFC 8439 §2.5.2 Poly1305 example.
        let key: [u8; 32] = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
            .try_into()
            .unwrap();
        let tag = poly1305_mac(&key, b"Cryptographic Forum Research Group");
        assert_eq!(&tag[..], &hex("a8061dc1305136c6c22b8baf0c0127a9")[..]);

        // RFC 8439 §2.8.2 AEAD example.
        let aead_key: [u8; 32] =
            hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let aead_nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = aead_seal(&aead_key, &aead_nonce, pt, &aad);
        assert_eq!(
            &sealed[..],
            &hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
                  3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
                  92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
                  3ff4def08e4b7a9de576d26586cec64b6116\
                  1ae10b594f09e26a7e902ecbd0600691")[..]
        );
        assert_eq!(aead_open(&aead_key, &aead_nonce, &sealed, &aad).unwrap(), pt.to_vec());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(aead_open(&aead_key, &aead_nonce, &bad, &aad).is_none());
    }

    #[test]
    fn xchacha_roundtrip() {
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let sealed = xaead_seal(&key, &nonce, b"cookie please", b"mac1");
        assert_eq!(xaead_open(&key, &nonce, &sealed, b"mac1").unwrap(), b"cookie please".to_vec());
        assert!(xaead_open(&key, &nonce, &sealed, b"mac1!").is_none());
    }
}
