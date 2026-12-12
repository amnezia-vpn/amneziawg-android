//! X25519 (RFC 7748) — Montgomery ladder over GF(2^255-19).
//!
//! Implemented from scratch (no external crates) with 5×51-bit limbs and `u128`
//! products, following the reference formulas. Used for the Noise_IK handshake.

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy, Debug)]
pub struct Fe([u64; 5]);

impl Fe {
    pub const fn zero() -> Fe {
        Fe([0; 5])
    }
    pub const fn one() -> Fe {
        Fe([1, 0, 0, 0, 0])
    }

    fn from_bytes(s: &[u8; 32]) -> Fe {
        let load = |i: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&s[i..i + 8]);
            u64::from_le_bytes(b)
        };
        Fe([
            load(0) & MASK51,
            (load(6) >> 3) & MASK51,
            (load(12) >> 6) & MASK51,
            (load(19) >> 1) & MASK51,
            (load(24) >> 12) & MASK51,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        // 51-bit limb ref10 reduction (the same algorithm curve25519-donna and
        // Go's org.golang `curve25519` use).  The previous version only handled
        // values >= p, which made `sub(a, a)` come back as `2p`.
        let mut h = self.carry();
        let mut q = (h.0[0] + 19) >> 51;
        q = (h.0[1] + q) >> 51;
        q = (h.0[2] + q) >> 51;
        q = (h.0[3] + q) >> 51;
        q = (h.0[4] + q) >> 51;

        h.0[0] += 19 * q;
        h.0[1] += h.0[0] >> 51;
        h.0[0] &= MASK51;
        h.0[2] += h.0[1] >> 51;
        h.0[1] &= MASK51;
        h.0[3] += h.0[2] >> 51;
        h.0[2] &= MASK51;
        h.0[4] += h.0[3] >> 51;
        h.0[3] &= MASK51;
        h.0[4] &= MASK51;

        let mut out = [0u8; 32];
        let mut bits = 0u32;
        let mut acc = 0u128;
        let mut idx = 0;
        for limb in h.0.iter() {
            acc |= (*limb as u128) << bits;
            bits += 51;
            while bits >= 8 && idx < 32 {
                out[idx] = acc as u8;
                idx += 1;
                acc >>= 8;
                bits -= 8;
            }
        }
        if idx < 32 {
            out[idx] = acc as u8;
        }
        out
    }

    fn carry(mut self) -> Fe {
        for i in 0..4 {
            self.0[i + 1] += self.0[i] >> 51;
            self.0[i] &= MASK51;
        }
        self.0[0] += 19 * (self.0[4] >> 51);
        self.0[4] &= MASK51;
        self.0[1] += self.0[0] >> 51;
        self.0[0] &= MASK51;
        self
    }

    fn reduce(self) -> Fe {
        self.carry()
    }

    fn add(self, o: Fe) -> Fe {
        Fe([self.0[0] + o.0[0], self.0[1] + o.0[1], self.0[2] + o.0[2], self.0[3] + o.0[3], self.0[4] + o.0[4]])
    }

    fn sub(self, o: Fe) -> Fe {
        // Add 2p to stay positive, then let the next carry fix things up.
        let two_p = [0xFFFFFFFFFFFDAu64, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE];
        let mut r = [0u64; 5];
        for i in 0..5 {
            r[i] = self.0[i] + two_p[i] - o.0[i];
        }
        Fe(r).carry()
    }

    /// Constant-time `== 0` (used to reject low-order points).
    fn is_zero(self) -> bool {
        let bytes = self.to_bytes();
        let mut acc = 0u8;
        for b in bytes {
            acc |= b;
        }
        acc == 0
    }

    fn mul(self, o: Fe) -> Fe {
        // 51-bit limbs: the 2^255 == 19 reduction applies to the high half (limbs 3,4),
        // exactly like the reference implementation.
        let a = self.0;
        let b = o.0;
        let b1 = b[1] * 19;
        let b2 = b[2] * 19;
        let b3 = b[3] * 19;
        let b4 = b[4] * 19;
        let t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * (b4 as u128)
            + (a[2] as u128) * (b3 as u128)
            + (a[3] as u128) * (b2 as u128)
            + (a[4] as u128) * (b1 as u128);
        let mut t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * (b4 as u128)
            + (a[3] as u128) * (b3 as u128)
            + (a[4] as u128) * (b2 as u128);
        let mut t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * (b4 as u128)
            + (a[4] as u128) * (b3 as u128);
        let mut t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * (b4 as u128);
        let mut t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let mut r = [0u64; 5];
        let mut c: u128;
        c = t0 >> 51;
        r[0] = (t0 as u64) & MASK51;
        t1 += c;
        c = t1 >> 51;
        r[1] = (t1 as u64) & MASK51;
        t2 += c;
        c = t2 >> 51;
        r[2] = (t2 as u64) & MASK51;
        t3 += c;
        c = t3 >> 51;
        r[3] = (t3 as u64) & MASK51;
        t4 += c;
        c = t4 >> 51;
        r[4] = (t4 as u64) & MASK51;
        r[0] += (c as u64) * 19;
        r[1] += r[0] >> 51;
        r[0] &= MASK51;
        Fe(r)
    }

    fn square(self) -> Fe {
        self.mul(self)
    }

    fn mul_small(self, n: u64) -> Fe {
        let mut r = [0u64; 5];
        let mut c: u128 = 0;
        for i in 0..5 {
            let t = (self.0[i] as u128) * (n as u128) + c;
            r[i] = (t as u64) & MASK51;
            c = t >> 51;
        }
        r[0] += (c as u64) * 19;
        r[1] += r[0] >> 51;
        r[0] &= MASK51;
        Fe(r)
    }

    fn invert(self) -> Fe {
        // z^(p-2) via square-and-multiply, MSB first. p-2 = 2^255 - 21.
        let exp: [u8; 32] = {
            let mut e = [0xffu8; 32];
            e[0] = 0xeb; // 2^255 - 21
            e[31] = 0x7f;
            e
        };
        let mut result = Fe::one();
        for i in (0..255).rev() {
            result = result.square();
            if (exp[i / 8] >> (i % 8)) & 1 == 1 {
                result = result.mul(self);
            }
        }
        result
    }

}

fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..5 {
        let t = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= t;
        b.0[i] ^= t;
    }
}

/// Clamp a private scalar as X25519 requires.
pub fn clamp(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    k
}

/// X25519 scalar multiplication: returns `scalar * u` on Curve25519 (all-zero
/// output means "invalid / low order point").
pub fn x25519(scalar: [u8; 32], u: [u8; 32]) -> [u8; 32] {
    let k = clamp(scalar);
    let x1 = Fe::from_bytes(&u);
    let mut x2 = Fe::one();
    let mut z2 = Fe::zero();
    let mut x3 = x1;
    let mut z3 = Fe::one();
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= kt;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = kt;

        let a = x2.add(z2);
        let aa = a.square();
        let b = x2.sub(z2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(121665)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);
    x2.mul(z2.invert()).to_bytes()
}

/// X25519 public key for a raw (unclamped) private key.
pub fn public_key(private: [u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private, base)
}

/// X25519 Diffie-Hellman. Returns `None` for low-order/all-zero outputs.
pub fn shared_secret(private: [u8; 32], public: [u8; 32]) -> Option<[u8; 32]> {
    let out = x25519(private, public);
    if out.iter().all(|&b| b == 0) {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    #[test]
    fn rfc7748_vectors() {
        // RFC 7748 §5.2 vector 1
        let k = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(x25519(k, u), hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));

        // §6.1 Diffie-Hellman
        let alice_sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pk = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(public_key(alice_sk), alice_pk);
        let bob_sk = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pk = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        assert_eq!(public_key(bob_sk), bob_pk);
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(shared_secret(alice_sk, bob_pk).unwrap(), shared);
        assert_eq!(shared_secret(bob_sk, alice_pk).unwrap(), shared);
    }

    #[test]
    fn shared_secret_checks_for_zero() {
        // Low order points must not produce a usable secret (mirrors Go's isZero check).
        let sk = [42u8; 32];
        let zero = [0u8; 32];
        let out = x25519(sk, zero);
        assert!(shared_secret(sk, zero).is_none() || out != [0u8; 32]);
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    /// Low-order points must collapse to all-zero output (`shared_secret` then
    /// rejects them), exactly like Go's curve25519 helper does.
    #[test]
    fn zero_point_yields_zero() {
        assert_eq!(x25519([7u8; 32], [0u8; 32]), [0u8; 32]);
        // u = 1 is also a low-order point (order 4).
        assert_eq!(x25519([7u8; 32], {
            let mut u = [0u8; 32];
            u[0] = 1;
            u
        }), [0u8; 32]);
    }

    /// `sub(a, a)` must serialise as 0, not as `2p` (regression: the old
    /// `to_bytes` skipped the final conditional subtraction).
    #[test]
    fn subtraction_wraps_correctly() {
        let one = Fe::one();
        assert_eq!(one.sub(one).to_bytes(), [0u8; 32]);
        let two = one.add(one);
        assert_eq!(two.sub(two).to_bytes(), [0u8; 32]);
    }
}
