//! AmneziaWG userspace tunnel — a pure-Rust re-implementation of the
//! `amneziawg-go` device used by the Android GUI.
//!
//! Layer map:
//! * [`blake2s`], [`chacha`], [`curve25519`] — the (dependency-free) crypto primitives.
//! * [`noise`] — Noise_IKpsk2 handshake + AmneziaWG obfuscation (S1–S4, H1–H4, header protection).
//! * [`obf`]  — the `I1`–`I5` CPS chains and random junk packets.
//! * [`device`] — the tunnel state machine (peers, timers, transport encryption, UAPI).
//! * [`tun`], [`bind`] — OS integration (TUN fd, UDP sockets, `SO_MARK`).
//! * [`jni`] — the Android entry points (same symbols as the old Go library).

pub mod noise_helpers;
pub mod noise_proto;
pub mod cookie;
pub mod keypair;
pub mod queue;
pub mod constants;
pub mod keccak;
pub mod mlkem;
pub mod pq;
pub mod types;
pub mod allowedips;
pub mod bind;
pub mod blake2s;
pub mod chacha;
pub mod curve25519;
pub mod timers;
pub mod peer;
pub mod index_table;
pub mod send;
pub mod receive;
pub mod device;
pub mod jni;
pub mod noise;
pub mod obf;
pub mod rand;
pub mod replay;
pub mod tun;
pub mod transport;
pub mod uapi;
