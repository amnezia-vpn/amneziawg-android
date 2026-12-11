//! BLAKE2s (RFC 7693) — a dependency-free implementation.
//!
//! AmneziaWG (like WireGuard) uses BLAKE2s-256 for the Noise handshake primitives,
//! the HKDF (HMAC-BLAKE2s) and BLAKE2s-128 for the `mac1`/`mac2` cookie fields.

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const BLOCK_LEN: usize = 64;

#[inline(always)]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// Incremental BLAKE2s state with a configurable digest length (1..=32 bytes).
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; BLOCK_LEN],
    buflen: usize,
    outlen: usize,
}

impl Blake2s {
    pub fn new(outlen: usize) -> Self {
        assert!((1..=32).contains(&outlen));
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ (outlen as u32);
        Blake2s { h, t: 0, buf: [0u8; BLOCK_LEN], buflen: 0, outlen }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buflen > 0 {
            let take = core::cmp::min(BLOCK_LEN - self.buflen, data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == BLOCK_LEN && !data.is_empty() {
                self.t += BLOCK_LEN as u64;
                let block = self.buf;
                self.compress(&block, false);
                self.buflen = 0;
            }
        }
        while data.len() > BLOCK_LEN {
            self.t += BLOCK_LEN as u64;
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(&data[..BLOCK_LEN]);
            self.compress(&block, false);
            data = &data[BLOCK_LEN..];
        }
        if !data.is_empty() {
            self.buf[self.buflen..self.buflen + data.len()].copy_from_slice(data);
            self.buflen += data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.t += self.buflen as u64;
        for i in self.buflen..BLOCK_LEN {
            self.buf[i] = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        // Truncated digests (BLAKE2s-128 is used for Noise's `hashlen`) keep
        // the leading bytes, as the spec requires.
        out[self.outlen..].fill(0);
        out
    }

    fn compress(&mut self, block: &[u8; BLOCK_LEN], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        for s in SIGMA.iter() {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// BLAKE2s-256 one-shot.
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(data);
    h.finalize()
}

/// BLAKE2s-128 one-shot (used by the MAC1/MAC2 cookie fields).
pub fn blake2s128(data: &[u8]) -> [u8; 16] {
    let mut h = Blake2s::new(16);
    h.update(data);
    let full = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Keyed BLAKE2s-128, equivalent to `blake2s.New128(key)` followed by one `Write`.
pub fn blake2s128_keyed(key: &[u8], data: &[u8]) -> [u8; 16] {
    // We implement the keyed variant on top of the plain one by feeding the
    // 128-byte zero-padded key block manually (BLAKE2 parameter block word 0).
    let mut h = Blake2s::new(16);
    // key_length = key.len(), fanout = 1, depth = 1  => 0x01010000 ^ 16 ^ len
    h.h[0] ^= key.len() as u32;
    let mut key_block = [0u8; BLOCK_LEN];
    key_block[..key.len()].copy_from_slice(key);
    h.buf = key_block;
    h.buflen = BLOCK_LEN;
    h.update(data);
    let full = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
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
    fn rfc7693_vectors() {
        // RFC 7693 Appendix B
        assert_eq!(
            blake2s256(b"abc"),
            hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982").as_slice()
        );
        assert_eq!(
            blake2s256(b""),
            hex("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9").as_slice()
        );
        // Multi-block message across the 64 byte boundary.
        let mut data = Vec::new();
        for i in 0..1000u32 {
            data.push((i % 251) as u8);
        }
        let one_shot = blake2s256(&data);
        let mut inc = Blake2s::new(32);
        for chunk in data.chunks(7) {
            inc.update(chunk);
        }
        assert_eq!(one_shot, inc.finalize());
    }

    #[test]
    fn keyed_differs_and_is_stable() {
        // A keyed hash must differ from the plain one, and be deterministic.
        assert_ne!(&blake2s128_keyed(&[1u8; 32], b"payload")[..], &blake2s128(b"payload")[..]);
        assert_eq!(blake2s128_keyed(&[1u8; 32], b"payload"), blake2s128_keyed(&[1u8; 32], b"payload"));
    }
}
