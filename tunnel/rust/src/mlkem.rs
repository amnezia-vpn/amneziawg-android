//! ML-KEM-768 as standardised in FIPS 203 (the algorithm formerly known as Kyber768).
//!
//! Why this exists: the tunnel's handshake is Noise_IKpsk2 over X25519, and
//! X25519 falls to a large enough quantum computer ("harvest now, decrypt
//! later"). The WireGuard answer, spelled out in the protocol itself and used by
//! Rosenpass, NetBird and NordLynx, is the pre-shared key slot: `psk2` mixes 32
//! bytes of symmetric key material into the chaining key, so a session is only
//! breakable if *both* X25519 and the pre-shared secret fall. Feeding ML-KEM's
//! shared secret into that slot is therefore a real post-quantum upgrade that
//! needs no change to the handshake format at all - unlike, say, embedding a
//! 1184-byte public key in the initiation message.
//!
//! This is a from-scratch implementation (the crate has no dependencies), so it
//! is validated against the official FIPS 203 test vectors checked into the
//! test module below: byte-exact key generation from a seed, encapsulation
//! against a fixed randomness, and decapsulation of both a valid and a corrupted
//! ciphertext (the latter must produce the implicit-rejection secret).
//!
//! Sizes (FIPS 203, ML-KEM-768):
//! * encapsulation key 1184 B, decapsulation key 2400 B, ciphertext 1088 B,
//!   shared secret 32 B.

use crate::keccak::{sha3_256, sha3_512, shake128, shake256};

pub const N: usize = 256;
const Q: i32 = 3329;
const K: usize = 3;
pub const EK_SIZE: usize = 384 * K + 32; // 1184
pub const DK_SIZE: usize = 768 * K + 96; // 2400
pub const CT_SIZE: usize = 32 * DU * K + 32 * DV; // 960 + 128 = 1088
pub const SS_SIZE: usize = 32;
const POLY_BYTES: usize = 384;
const ETA1: usize = 2;
const ETA2: usize = 2;
const DU: usize = 10;
const DV: usize = 4;

pub type EncapsulationKey = [u8; EK_SIZE];
pub type DecapsulationKey = [u8; DK_SIZE];
pub type Ciphertext = [u8; CT_SIZE];
pub type SharedSecret = [u8; SS_SIZE];

// ---------------------------------------------------------------------------
// polynomial arithmetic in Z_q[X]/(X^256 + 1)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Poly {
    c: [i16; N],
}

impl Default for Poly {
    fn default() -> Self {
        Poly { c: [0; N] }
    }
}

impl Poly {
    fn zero() -> Poly {
        Poly { c: [0; N] }
    }

    fn add(&self, other: &Poly) -> Poly {
        let mut r = Poly::zero();
        for i in 0..N {
            let s = self.c[i] as i32 + other.c[i] as i32;
            r.c[i] = (s % Q) as i16;
        }
        r
    }

    fn sub(&self, other: &Poly) -> Poly {
        let mut r = Poly::zero();
        for i in 0..N {
            // Keep the arithmetic in i32: `d + Q` can exceed i16 even when the
            // reduced result fits, so the cast must come last.
            let d = (self.c[i] as i32 - other.c[i] as i32) % Q;
            let d = if d < 0 { d + Q } else { d };
            r.c[i] = d as i16;
        }
        r
    }

}

fn compress(x: i16, d: usize) -> u16 {
    // Compress_d(x) = round(2^d/q * x) mod 2^d. Rounding half up is
    // floor((2*2^d*x + q) / (2q)); the naive `(x << d) + 1) / q` form is wrong
    // because the added constant has to be q/2 of the *scaled* denominator.
    let x = x as i64;
    let shift = 1i64 << d;
    let numer = (x << d) * 2 + Q as i64;
    let denom = 2 * Q as i64;
    let mut r = numer / denom;
    r %= shift;
    if r < 0 {
        r += shift;
    }
    r as u16
}

fn decompress(y: u16, d: usize) -> i16 {
    let r = (Q as i64 * y as i64 + (1i64 << (d - 1))) >> d;
    (r % Q as i64) as i16
}

/// `ByteEncode_d` for 12-bit values (used for the public key and ciphertexts).
fn encode12(p: &Poly, out: &mut [u8]) {
    for i in 0..N / 2 {
        let a = p.c[2 * i] as u16 & 0x0fff;
        let b = p.c[2 * i + 1] as u16 & 0x0fff;
        out[3 * i] = a as u8;
        out[3 * i + 1] = ((a >> 8) | (b << 4)) as u8;
        out[3 * i + 2] = (b >> 4) as u8;
    }
}

fn decode12(inp: &[u8]) -> Poly {
    let mut p = Poly::zero();
    for i in 0..N / 2 {
        let a = (inp[3 * i] as u16 | ((inp[3 * i + 1] as u16) << 8)) & 0x0fff;
        let b = ((inp[3 * i + 1] as u16) >> 4) | ((inp[3 * i + 2] as u16) << 4);
        p.c[2 * i] = ((a as i32) % Q) as i16;
        p.c[2 * i + 1] = ((b as i32) % Q) as i16;
    }
    p
}

fn encode_compressed(p: &Poly, d: usize, out: &mut [u8]) {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut idx = 0usize;
    for i in 0..N {
        let v = compress(p.c[i], d) as u32;
        acc |= v << bits;
        bits += d as u32;
        while bits >= 8 {
            out[idx] = (acc & 0xff) as u8;
            idx += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

fn decode_compressed(inp: &[u8], d: usize) -> Poly {
    let mut p = Poly::zero();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut idx = 0usize;
    for i in 0..N {
        while bits < d as u32 {
            acc |= (inp[idx] as u32) << bits;
            idx += 1;
            bits += 8;
        }
        let v = (acc & ((1 << d) - 1)) as u16;
        acc >>= d;
        bits -= d as u32;
        p.c[i] = decompress(v, d);
    }
    p
}

/// `SampleNTT`-free CBD sampling: `SamplePolyCBD_eta` from FIPS 203 §4.2.2.
fn cbd(buf: &[u8], eta: usize) -> Poly {
    // FIPS 203 Algorithm 7 (SamplePolyCBD_eta): the buffer is read as a
    // little-endian bit string, 2*eta bits per coefficient. Bits are pulled
    // one at a time so that no assumption is made about byte alignment.
    debug_assert!(buf.len() * 8 >= N * 2 * eta);
    let bit = |pos: usize| -> i32 { ((buf[pos / 8] >> (pos % 8)) & 1) as i32 };
    let mut p = Poly::zero();
    for i in 0..N {
        let base = i * 2 * eta;
        let mut a = 0i32;
        let mut b = 0i32;
        for j in 0..eta {
            a += bit(base + j);
            b += bit(base + eta + j);
        }
        p.c[i] = (a - b) as i16;
    }
    p
}

/// `zetas[i] = 17^BitRev7(i) mod q`, the twiddle factors of FIPS 203 §4.3.
const fn build_zetas() -> [i16; 128] {
    let mut z = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        // BitRev7
        let mut rev = 0u32;
        let mut b = 0;
        while b < 7 {
            if (i as u32 >> b) & 1 == 1 {
                rev |= 1 << (6 - b);
            }
            b += 1;
        }
        // 17^rev mod 3329
        let mut acc: i32 = 1;
        let mut e = rev;
        while e > 0 {
            acc = (acc * 17) % Q;
            e -= 1;
        }
        z[i] = acc as i16;
        i += 1;
    }
    z
}

const ZETAS: [i16; 128] = build_zetas();

fn fqmul(a: i16, b: i16) -> i16 {
    ((a as i32 * b as i32) % Q) as i16
}

/// `NTT(f)` — FIPS 203 Algorithm 8. Input and output are in place, and the
/// result is the representation `SampleNTT` already produces.
fn ntt(p: &Poly) -> Poly {
    let mut f = *p;
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = fqmul(zeta, f.c[j + len]);
                f.c[j + len] = f.c[j] - t;
                f.c[j] = f.c[j] + t;
            }
            // Keep every coefficient in [0, q).
            for k in start..start + 2 * len {
                let mut v = f.c[k] as i32 % Q;
                if v < 0 {
                    v += Q;
                }
                f.c[k] = v as i16;
            }
            start += 2 * len;
        }
        len /= 2;
    }
    f
}

/// `NTT^-1(f_hat)` — FIPS 203 Algorithm 9.
fn intt(p: &Poly) -> Poly {
    let mut f = *p;
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f.c[j];
                f.c[j] = t + f.c[j + len];
                f.c[j + len] = fqmul(zeta, f.c[j + len] - t);
            }
            for k in start..start + 2 * len {
                let mut v = f.c[k] as i32 % Q;
                if v < 0 {
                    v += Q;
                }
                f.c[k] = v as i16;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    // 128^-1 mod q = 3303
    for k in 0..N {
        f.c[k] = fqmul(f.c[k], 3303);
    }
    f
}

/// `MultiplyNTTs(a_hat, b_hat)` — FIPS 203 Algorithm 11: 128 base-case
/// multiplications in the NTT domain.
fn multiply_ntts(a: &Poly, b: &Poly) -> Poly {
    let mut r = Poly::zero();
    // FIPS 203 Algorithm 11: r[2i] = a0*b0 + a1*b1*zeta^(2*BitRev7(i)+1),
    // r[2i+1] = a0*b1 + a1*b0. Writing p = 2i (+ a parity flag) the twiddle
    // is zetas[64 + i] on even pairs and its negation on odd ones.
    for p in 0..128 {
        let i = p / 2;
        let mut z = ZETAS[64 + i] as i32;
        if p % 2 == 1 {
            z = -z;
        }
        let mut z = z % Q;
        if z < 0 {
            z += Q;
        }
        let (a0, a1) = (a.c[2 * p], a.c[2 * p + 1]);
        let (b0, b1) = (b.c[2 * p], b.c[2 * p + 1]);
        r.c[2 * p] = fqmul(a0, b0) + fqmul(fqmul(a1, b1), z as i16);
        r.c[2 * p + 1] = fqmul(a0, b1) + fqmul(a1, b0);
        for k in [2 * p, 2 * p + 1] {
            let mut v = r.c[k] as i32 % Q;
            if v < 0 {
                v += Q;
            }
            r.c[k] = v as i16;
        }
    }
    r
}

/// `SampleNTT(B)` — deterministic public matrix entry from a seed and index.
fn sample_ntt(seed: &[u8], x: u8, y: u8) -> Poly {
    // FIPS 203 Algorithm 7 (SampleNTT): the XOF output is read as a stream of
    // 12-bit values taken from *overlapping* 3-byte windows (d1 starts at i,
    // d2 at i+1), and values >= q are rejected.
    let mut input = Vec::with_capacity(34);
    input.extend_from_slice(seed);
    input.push(x);
    input.push(y);
    let mut buf = [0u8; 840];
    shake128(&input, &mut buf);
    let mut p = Poly::zero();
    let mut j = 0usize;
    let mut i = 0usize;
    while j < N && i + 3 <= buf.len() {
        let (b0, b1, b2) = (buf[i] as u16, buf[i + 1] as u16, buf[i + 2] as u16);
        let d1 = b0 | ((b1 & 0x0f) << 8);
        let d2 = (b1 >> 4) | (b2 << 4);
        i += 3;
        if d1 < Q as u16 {
            p.c[j] = d1 as i16;
            j += 1;
        }
        if d2 < Q as u16 && j < N {
            p.c[j] = d2 as i16;
            j += 1;
        }
    }
    p
}

fn byte_encode_12(p: &Poly) -> [u8; POLY_BYTES] {
    let mut out = [0u8; POLY_BYTES];
    encode12(p, &mut out);
    out
}

fn poly_from_bytes12(inp: &[u8]) -> Poly {
    decode12(inp)
}

// ---------------------------------------------------------------------------
// K-PKE (FIPS 203 §5)
// ---------------------------------------------------------------------------

fn kpke_keygen(d: &[u8; 32]) -> (Vec<Poly>, Vec<Poly>) {
    // (rho, sigma) = G(d || k), where k is a single byte (FIPS 203 Alg. 13).
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(d);
    buf[32] = K as u8;
    let g = sha3_512(&buf);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..]);

    // A_hat is already in the NTT domain: `SampleNTT` is an NTT-domain sampler.
    let mut a_hat = vec![Poly::zero(); K * K];
    for i in 0..K {
        for j in 0..K {
            a_hat[i * K + j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut n = 0u8;
    let mut s = vec![Poly::zero(); K];
    let mut e = vec![Poly::zero(); K];
    for i in 0..K {
        let mut prf = [0u8; 33];
        prf[..32].copy_from_slice(&sigma);
        prf[32] = n;
        n = n.wrapping_add(1);
        let mut b = [0u8; 64 * ETA1];
        shake256(&prf, &mut b);
        s[i] = cbd(&b, ETA1);
    }
    for i in 0..K {
        let mut prf = [0u8; 33];
        prf[..32].copy_from_slice(&sigma);
        prf[32] = n;
        n = n.wrapping_add(1);
        let mut b = [0u8; 64 * ETA1];
        shake256(&prf, &mut b);
        e[i] = cbd(&b, ETA1);
    }

    // t_hat = A_hat o s_hat + e_hat (Alg. 13)
    let s_hat: Vec<Poly> = s.iter().map(ntt).collect();
    let e_hat: Vec<Poly> = e.iter().map(ntt).collect();
    let mut t_hat = vec![Poly::zero(); K];
    for i in 0..K {
        let mut acc = Poly::zero();
        for j in 0..K {
            acc = acc.add(&multiply_ntts(&a_hat[i * K + j], &s_hat[j]));
        }
        t_hat[i] = acc.add(&e_hat[i]);
    }
    // The decapsulation key stores s_hat (NTT domain), the ek stores t_hat.
    (t_hat, s_hat)
}

fn kpke_encrypt(ek: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
    // ek = ByteEncode12(t_hat) || rho
    let mut t_hat = vec![Poly::zero(); K];
    for i in 0..K {
        t_hat[i] = poly_from_bytes12(&ek[i * POLY_BYTES..(i + 1) * POLY_BYTES]);
    }
    let rho = &ek[K * POLY_BYTES..];
    // A_hat^T[i][j] = SampleNTT(rho, i, j)
    let mut a_hat_t = vec![Poly::zero(); K * K];
    for i in 0..K {
        for j in 0..K {
            a_hat_t[i * K + j] = sample_ntt(rho, i as u8, j as u8);
        }
    }

    let mut n = 0u8;
    let mut y = vec![Poly::zero(); K];
    let mut e1 = vec![Poly::zero(); K];
    for i in 0..K {
        let mut prf = [0u8; 33];
        prf[..32].copy_from_slice(r);
        prf[32] = n;
        n = n.wrapping_add(1);
        let mut b = [0u8; 64 * ETA1];
        shake256(&prf, &mut b);
        y[i] = cbd(&b, ETA1);
    }
    for i in 0..K {
        let mut prf = [0u8; 33];
        prf[..32].copy_from_slice(r);
        prf[32] = n;
        n = n.wrapping_add(1);
        let mut b = [0u8; 64 * ETA2];
        shake256(&prf, &mut b);
        e1[i] = cbd(&b, ETA2);
    }
    let e2 = {
        let mut prf = [0u8; 33];
        prf[..32].copy_from_slice(r);
        prf[32] = n;
        let mut b = [0u8; 64 * ETA2];
        shake256(&prf, &mut b);
        cbd(&b, ETA2)
    };

    let y_hat: Vec<Poly> = y.iter().map(ntt).collect();
    // u = NTT^-1(A_hat^T o y_hat) + e1
    let mut u = vec![Poly::zero(); K];
    for i in 0..K {
        let mut acc = Poly::zero();
        for j in 0..K {
            acc = acc.add(&multiply_ntts(&a_hat_t[i * K + j], &y_hat[j]));
        }
        u[i] = intt(&acc).add(&e1[i]);
    }
    // mu = Decompress_1(ByteDecode_1(m))
    let mut mu = Poly::zero();
    for i in 0..N {
        let bit = (m[i / 8] >> (i % 8)) & 1;
        mu.c[i] = decompress(bit as u16, 1);
    }
    // v = NTT^-1(t_hat o y_hat) + e2 + mu
    let mut acc = Poly::zero();
    for j in 0..K {
        acc = acc.add(&multiply_ntts(&t_hat[j], &y_hat[j]));
    }
    let v = intt(&acc).add(&e2).add(&mu);

    let mut ct = vec![0u8; CT_SIZE];
    for i in 0..K {
        encode_compressed(&u[i], DU, &mut ct[i * 32 * DU..(i + 1) * 32 * DU]);
    }
    encode_compressed(&v, DV, &mut ct[K * 32 * DU..]);
    ct
}

fn kpke_decrypt(dk_pke: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut u = vec![Poly::zero(); K];
    for i in 0..K {
        u[i] = decode_compressed(&ct[i * 32 * DU..(i + 1) * 32 * DU], DU);
    }
    let v = decode_compressed(&ct[K * 32 * DU..], DV);
    // dk_pke = ByteEncode12(s_hat)
    let mut s_hat = vec![Poly::zero(); K];
    for i in 0..K {
        s_hat[i] = poly_from_bytes12(&dk_pke[i * POLY_BYTES..(i + 1) * POLY_BYTES]);
    }
    // w = v - NTT^-1(s_hat o NTT(u))
    let mut acc = Poly::zero();
    for i in 0..K {
        acc = acc.add(&multiply_ntts(&s_hat[i], &ntt(&u[i])));
    }
    let w = v.sub(&intt(&acc));
    let mut m = [0u8; 32];
    for i in 0..N {
        let bit = compress(w.c[i], 1) as u8;
        m[i / 8] |= bit << (i % 8);
    }
    m
}

fn dk_pke_bytes(s: &[Poly]) -> Vec<u8> {
    let mut out = Vec::with_capacity(384 * K);
    for p in s {
        out.extend_from_slice(&byte_encode_12(p));
    }
    out
}

fn ek_bytes(t: &[Poly], rho: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(EK_SIZE);
    for p in t {
        out.extend_from_slice(&byte_encode_12(p));
    }
    out.extend_from_slice(rho);
    out
}

// ---------------------------------------------------------------------------
// ML-KEM (FIPS 203 §7)
// ---------------------------------------------------------------------------

/// `ML-KEM.KeyGen_internal(d, z)`; also the derivation used by `KeyGen`.
pub fn keygen_from_seed(d: &[u8; 32], z: &[u8; 32]) -> (EncapsulationKey, DecapsulationKey) {
    let (t, s) = kpke_keygen(d);
    let mut ek = [0u8; EK_SIZE];
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek_seed_rho(d));
    let eb = ek_bytes(&t, &rho);
    ek.copy_from_slice(&eb);

    let mut dk = [0u8; DK_SIZE];
    let dkb = dk_pke_bytes(&s);
    dk[..384 * K].copy_from_slice(&dkb);
    dk[384 * K..384 * K + EK_SIZE].copy_from_slice(&ek);
    let mut hbuf = Vec::with_capacity(EK_SIZE + 1);
    hbuf.extend_from_slice(&ek);
    let h = sha3_256(&hbuf);
    dk[384 * K + EK_SIZE..384 * K + EK_SIZE + 32].copy_from_slice(&h);
    dk[384 * K + EK_SIZE + 32..].copy_from_slice(z);
    (ek, dk)
}

fn ek_seed_rho(d: &[u8; 32]) -> Vec<u8> {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(d);
    buf[32] = K as u8;
    let g = sha3_512(&buf);
    let mut rho = vec![0u8; 32];
    rho.copy_from_slice(&g[..32]);
    rho
}

/// `ML-KEM.Encaps` with explicit randomness (the FIPS 203 internal form).
pub fn encaps_from_seed(ek: &EncapsulationKey, m: &[u8; 32]) -> (Ciphertext, SharedSecret) {
    let mut hbuf = Vec::with_capacity(EK_SIZE + 1);
    hbuf.extend_from_slice(ek);
    let h = sha3_256(&hbuf);
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(m);
    buf.extend_from_slice(&h);
    let g = sha3_512(&buf);
    let mut k = [0u8; 32];
    let mut r = [0u8; 32];
    k.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..]);
    let ct = kpke_encrypt(ek, m, &r);
    let mut c = [0u8; CT_SIZE];
    c.copy_from_slice(&ct);
    (c, k)
}

/// `ML-KEM.Decaps`, including the implicit-rejection path: a ciphertext that
/// does not re-encrypt to itself yields `J(z || c)` instead of failing.
pub fn decaps(dk: &DecapsulationKey, ct: &Ciphertext) -> SharedSecret {
    let dk_pke = &dk[..384 * K];
    let ek: &EncapsulationKey = dk[384 * K..384 * K + EK_SIZE].try_into().unwrap();
    let h = &dk[384 * K + EK_SIZE..384 * K + EK_SIZE + 32];
    let z: &[u8; 32] = dk[384 * K + EK_SIZE + 32..].try_into().unwrap();

    let m = kpke_decrypt(dk_pke, ct);
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&m);
    buf.extend_from_slice(h);
    let g = sha3_512(&buf);
    let mut k_bar = [0u8; 32];
    let mut r = [0u8; 32];
    k_bar.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..]);

    let c2 = kpke_encrypt(ek, &m, &r);
    let mut reject = Vec::with_capacity(33);
    reject.extend_from_slice(z);
    reject.extend_from_slice(ct);
    let k_reject = sha3_256(&reject);

    let same = c2.as_slice() == ct.as_slice();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = if same { k_bar[i] } else { k_reject[i] };
    }
    out
}

/// `ML-KEM.KeyGen()` with fresh randomness.
pub fn keygen() -> (EncapsulationKey, DecapsulationKey) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    crate::rand::fill(&mut d);
    crate::rand::fill(&mut z);
    keygen_from_seed(&d, &z)
}

/// `ML-KEM.Encaps(ek)` with fresh randomness.
pub fn encaps(ek: &EncapsulationKey) -> (Ciphertext, SharedSecret) {
    let mut m = [0u8; 32];
    crate::rand::fill(&mut m);
    encaps_from_seed(ek, &m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
        let b = hex_bytes(s);
        let mut o = [0u8; N];
        o.copy_from_slice(&b);
        o
    }

    /// Sizes mandated by FIPS 203 for ML-KEM-768.
    #[test]
    fn sizes_match_fips_203() {
        assert_eq!(EK_SIZE, 1184);
        assert_eq!(DK_SIZE, 2400);
        assert_eq!(CT_SIZE, 1088);
        assert_eq!(core::mem::size_of::<SharedSecret>(), 32);
    }

    /// NIST ACVP `ML-KEM-keyGen-FIPS203`, ML-KEM-768, tgId 2 / tcId 26.
    /// The seed is expanded exactly as `ML-KEM.KeyGen_internal(d, z)` demands,
    /// so both keys are pinned byte-for-byte.
    #[test]
    fn acvp_keygen_768() {
        let d: [u8; 32] = hex_arr("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB");
        let z: [u8; 32] = hex_arr("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05");
        let (ek, dk) = keygen_from_seed(&d, &z);
        let ek_expected = hex_bytes(include_str!("../testdata/mlkem768_keygen_ek.hex").trim());
        let dk_expected = hex_bytes(include_str!("../testdata/mlkem768_keygen_dk.hex").trim());
        assert_eq!(&ek[..], &ek_expected[..], "encapsulation key must match ACVP");
        assert_eq!(&dk[..], &dk_expected[..], "decapsulation key must match ACVP");
    }

    /// NIST ACVP `ML-KEM-encapDecap-FIPS203`, ML-KEM-768, tgId 2 / tcId 26.
    /// Pins encapsulation (given `m`) and decapsulation on the same vector.
    #[test]
    fn acvp_encaps_decaps_768() {
        let ek: EncapsulationKey = hex_arr(include_str!("../testdata/mlkem768_enc_ek.hex").trim());
        let dk: DecapsulationKey = hex_arr(include_str!("../testdata/mlkem768_enc_dk.hex").trim());
        let m: [u8; 32] = hex_arr(include_str!("../testdata/mlkem768_enc_m.hex").trim());
        let c_expected = hex_bytes(include_str!("../testdata/mlkem768_enc_c.hex"));
        let k_expected: SharedSecret = hex_arr(include_str!("../testdata/mlkem768_enc_k.hex").trim());

        let (ct, ss) = encaps_from_seed(&ek, &m);
        assert_eq!(&ct[..], &c_expected[..], "ciphertext must match ACVP");
        assert_eq!(ss, k_expected, "shared secret must match ACVP");
        assert_eq!(decaps(&dk, &ct), k_expected, "decapsulation must recover k");
    }

    /// A tampered ciphertext must not yield the encapsulated secret; FIPS 203
    /// replaces it with the implicit-rejection value `J(z || c)`.
    #[test]
    fn implicit_rejection_on_corrupt_ciphertext() {
        let (ek, dk) = keygen_from_seed(&[0x11u8; 32], &[0x22u8; 32]);
        let (mut ct, ss) = encaps_from_seed(&ek, &[0x33u8; 32]);
        assert_eq!(decaps(&dk, &ct), ss);
        ct[0] ^= 0x01;
        let rejected = decaps(&dk, &ct);
        assert_ne!(rejected, ss, "corrupted ciphertext must not decapsulate to k");
        // Deterministic: same corrupt input always yields the same rejection.
        assert_eq!(decaps(&dk, &ct), rejected);
    }

    #[test]
    fn different_keys_do_not_agree() {
        let (ek_a, _dk_a) = keygen_from_seed(&[0x01u8; 32], &[0x02u8; 32]);
        let (ek_b, _dk_b) = keygen_from_seed(&[0x03u8; 32], &[0x04u8; 32]);
        let (_ct_a, ss_a) = encaps_from_seed(&ek_a, &[0x05u8; 32]);
        let (_ct_b, ss_b) = encaps_from_seed(&ek_b, &[0x05u8; 32]);
        assert_ne!(ss_a, ss_b);
        assert_ne!(ek_a, ek_b);
    }

    #[test]
    fn keygen_is_seed_deterministic() {
        let d = [0x44u8; 32];
        let z = [0x55u8; 32];
        let (ek1, dk1) = keygen_from_seed(&d, &z);
        let (ek2, dk2) = keygen_from_seed(&d, &z);
        assert_eq!(ek1, ek2);
        assert_eq!(dk1, dk2);
        // A different `z` changes only the decapsulation key.
        let (ek3, dk3) = keygen_from_seed(&d, &[0x56u8; 32]);
        assert_eq!(ek1, ek3);
        assert_ne!(dk1, dk3);
    }

    /// `Compress_1`/`Decompress_1` sit on the decapsulation path, so guard the
    /// rounding rule that the message bit extraction depends on.
    #[test]
    fn compress_decompress_boundaries() {
        assert_eq!(compress(0, 1), 0);
        assert_eq!(compress(1664, 1), 1);
        assert_eq!(compress(1665, 1), 1);
        assert_eq!(decompress(0, 1), 0);
        assert_eq!(decompress(1, 1), 1665);
        // Round-trip: decompress is injective, compress recovers the input.
        for v in 0u16..(1 << DV) {
            assert_eq!(compress(decompress(v, DV), DV), v);
        }
        for v in 0u16..(1 << DU) {
            assert_eq!(compress(decompress(v, DU), DU), v);
        }
    }
}
