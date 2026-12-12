//! AmneziaWG tunnel core for the Android client.
//!
//! The protocol work is done by the vendored [`awgtun`] engine
//! (`vendor/awgtun`): Cloudflare's BoringTun core plus the AmneziaWG 2.0, 3.0
//! and 3.1 extensions that `amneziawg-go` defines, including the `Jc`/`Jmin`/
//! `Jmax` junk datagrams, the `S1`-`S4` paddings, the `H1`-`H4` header ranges,
//! the `I1`-`I5` signature packets and header protection.
//!
//! This crate is only the Android packaging of that engine:
//!
//! * [`jni`] — the `Java_org_amnezia_awg_GoBackend_*` symbols the Kotlin/Java
//!   backend links against, speaking the same UAPI text format it already
//!   used with `amneziawg-go`.
//! * the `libawg_tunnel.so` artefact the Gradle build packages.

pub mod jni;

/// Re-export so the Java-visible symbol names keep their historical prefix.
pub use jni as gobackend;

/// Version banner shown by the app's settings screen.
pub const VERSION: &str = jni::VERSION;
