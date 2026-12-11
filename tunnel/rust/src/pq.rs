//! Post-quantum key material for the Noise handshake's pre-shared-key slot.
//!
//! WireGuard's handshake is `Noise_IKpsk2`: a 32-byte pre-shared key is mixed
//! into the chaining key (`kdf3(chain_key, psk)`), so a session can only be
//! broken if *both* X25519 and that secret fall. The protocol text itself calls
//! this out as the post-quantum hook, and Rosenpass / NetBird / NordLynx all
//! fill the slot from a key exchange rather than from a static secret.
//!
//! This module implements the same idea with ML-KEM-768 (FIPS 203), which lives
//! in [`crate::mlkem`]:
//!
//! * the responder generates an ML-KEM key pair and publishes the encapsulation
//!   key out of band (the UAPI keys [`EK_KEY`] / [`DK_KEY`]);
//! * the initiator encapsulates against it and hands the ciphertext back
//!   ([`CT_KEY`]);
//! * both sides derive the same ML-KEM shared secret and fold it together with
//!   the existing static PSK via HKDF-BLAKE2s ([`derive_psk2`]).
//!
//! The result is a hybrid secret: it is as strong as ML-KEM *and* as strong as
//! whatever static PSK was configured, and the handshake wire format is
//! untouched because the outcome simply lands in `psk2`.
//!
//! Ephemeral static-static Diffie-Hellman inside the KEM output means the secret
//! is fresh per key exchange; re-running the exchange (and the usual WireGuard
//! rekey) rotates it. Nothing here is applied to a live session: like a changed
//! `preshared_key`, the new value takes effect at the next handshake.

use crate::mlkem::{self, Ciphertext, DecapsulationKey, EncapsulationKey, SharedSecret};
use crate::noise::kdf3;

/// UAPI key carrying the responder's ML-KEM encapsulation key (2368 hex chars).
pub const EK_KEY: &str = "pq_ek";
/// UAPI key carrying the responder's ML-KEM decapsulation key (4800 hex chars).
pub const DK_KEY: &str = "pq_dk";
/// UAPI key carrying the initiator's ML-KEM ciphertext (2176 hex chars).
pub const CT_KEY: &str = "pq_ct";

/// Domain-separation string for the `psk2` derivation.
const PSK_INFO: &[u8] = b"amneziawg-mlkem768-psk2-v1";

/// One side's view of a post-quantum exchange.
#[derive(Clone, Debug, Default)]
pub struct PqState {
    /// Set on the responder: the generated key pair.
    pub ek: Option<EncapsulationKey>,
    pub dk: Option<DecapsulationKey>,
    /// Set on the initiator: the ciphertext to publish, and the secret it
    /// implies. Kept so the caller can hand [`SHARED_KEY`] to UAPI without
    /// recomputing anything.
    pub ct: Option<Ciphertext>,
    pub shared: Option<SharedSecret>,
}

impl PqState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Responder side: generate a fresh ML-KEM key pair and return the
    /// encapsulation key that must be delivered to the initiator.
    pub fn generate(&mut self) -> EncapsulationKey {
        let (ek, dk) = mlkem::keygen();
        self.ek = Some(ek);
        self.dk = Some(dk);
        self.ct = None;
        self.shared = None;
        ek
    }

    /// Initiator side: encapsulate against the responder's encapsulation key.
    /// Returns the ciphertext to send back; the shared secret is kept in
    /// [`PqState::shared`].
    pub fn encapsulate(&mut self, ek: &EncapsulationKey) -> Ciphertext {
        let (ct, ss) = mlkem::encaps(ek);
        self.ct = Some(ct);
        self.shared = Some(ss);
        ct
    }

    /// Responder side: decapsulate the initiator's ciphertext. FIPS 203's
    /// implicit rejection means a corrupted ciphertext still yields a
    /// well-defined secret, which simply will not match the initiator's - the
    /// handshake then fails exactly as a mismatched pre-shared key does.
    pub fn decapsulate(&mut self, ct: &Ciphertext) -> Option<SharedSecret> {
        let dk = self.dk.as_ref()?;
        let ss = mlkem::decaps(dk, ct);
        self.shared = Some(ss);
        Some(ss)
    }

    /// Responder side: validate that a decapsulation key matches a published
    /// encapsulation key, so a mismatched UAPI pair is rejected early.
    pub fn check_pair(ek: &EncapsulationKey, dk: &DecapsulationKey) -> bool {
        // The tail of the decapsulation key is `H(ek)`, per FIPS 203 §7.1.
        let tail = &dk[mlkem::DK_SIZE - 64..mlkem::DK_SIZE - 32];
        tail == crate::keccak::sha3_256(ek).as_slice()
    }
}

/// Combine the ML-KEM shared secret with the peer's configured `preshared_key`
/// and expand the result into the 32 bytes that go into Noise's `psk2` slot.
///
/// `kdf3` is HKDF-BLAKE2s, the same construction the handshake uses, so the new
/// secret is computed with primitives already in the tree. Both inputs are
/// mandatory: the output is only as strong as the weaker of the two, which is
/// precisely what makes the result hybrid rather than a replacement.
pub fn derive_psk2(pq_secret: &SharedSecret, static_psk: &[u8; 32]) -> [u8; 32] {
    // Two-step HKDF-BLAKE2s: extract with the KEM secret as the key over the
    // static PSK, then expand the PRK under the domain separator. `kdf3` is the
    // same primitive the handshake uses for `kdf3(chain_key, psk)`, so `psk2`
    // here keeps the exact mixing semantics of the slot it feeds.
    let (prk, _, _) = kdf3(pq_secret, static_psk);
    let (mixed, _, _) = kdf3(&prk, PSK_INFO);
    mixed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_yields_matching_hybrid_psk() {
        let static_psk = [0x7au8; 32];

        let mut responder = PqState::new();
        let ek = responder.generate();

        let mut initiator = PqState::new();
        let ct = initiator.encapsulate(&ek);

        let ss_resp = responder.decapsulate(&ct).expect("responder has a dk");
        let ss_init = initiator.shared.expect("initiator kept the secret");
        assert_eq!(ss_resp, ss_init);

        let psk_a = derive_psk2(&ss_init, &static_psk);
        let psk_b = derive_psk2(&ss_resp, &static_psk);
        assert_eq!(psk_a, psk_b, "both sides must derive the same psk2");
        assert_ne!(psk_a, static_psk, "psk2 must not be the static psk");
        assert_ne!(psk_a, ss_init, "psk2 must not be the raw KEM secret");
    }

    #[test]
    fn hybrid_psk_changes_when_either_input_changes() {
        let ss = [0x11u8; 32];
        let base = derive_psk2(&ss, &[0x22u8; 32]);
        let other_psk = derive_psk2(&ss, &[0x23u8; 32]);
        let other_ss = derive_psk2(&[0x12u8; 32], &[0x22u8; 32]);
        assert_ne!(base, other_psk, "static psk must influence the result");
        assert_ne!(base, other_ss, "KEM secret must influence the result");
        // Deterministic for fixed inputs.
        assert_eq!(base, derive_psk2(&ss, &[0x22u8; 32]));
    }

    #[test]
    fn corrupted_ciphertext_gives_a_different_psk() {
        let static_psk = [0x5cu8; 32];
        let mut responder = PqState::new();
        let ek = responder.generate();
        let mut initiator = PqState::new();
        let ct = initiator.encapsulate(&ek);
        let good = derive_psk2(&initiator.shared.unwrap(), &static_psk);

        let mut bad_ct = ct;
        bad_ct[17] ^= 0x40;
        let mut responder_b = PqState::new();
        responder_b.dk = responder.dk.clone();
        let ss_bad = responder_b.decapsulate(&bad_ct).unwrap();
        let bad = derive_psk2(&ss_bad, &static_psk);
        assert_ne!(good, bad, "a tampered ciphertext must not produce psk2");
    }

    #[test]
    fn key_pair_check_detects_mismatch() {
        let (ek_a, dk_a) = mlkem::keygen_from_seed(&[0x01u8; 32], &[0x02u8; 32]);
        let (ek_b, _dk_b) = mlkem::keygen_from_seed(&[0x03u8; 32], &[0x04u8; 32]);
        assert!(PqState::check_pair(&ek_a, &dk_a));
        assert!(!PqState::check_pair(&ek_b, &dk_a));
    }

    #[test]
    fn exchange_needs_both_sides_to_share_a_secret() {
        // Two independent responders must not produce the same psk2.
        let static_psk = [0x00u8; 32];
        let mut r1 = PqState::new();
        let mut r2 = PqState::new();
        let ek1 = r1.generate();
        let ek2 = r2.generate();
        let mut i1 = PqState::new();
        let mut i2 = PqState::new();
        let ct1 = i1.encapsulate(&ek1);
        let ct2 = i2.encapsulate(&ek2);
        let p1 = derive_psk2(&r1.decapsulate(&ct1).unwrap(), &static_psk);
        let p2 = derive_psk2(&r2.decapsulate(&ct2).unwrap(), &static_psk);
        assert_ne!(p1, p2);
    }
}
