//! Port of `device/keypair.go`.

use crate::replay::ReplayFilter;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

pub struct Keypair {
    pub send_nonce: AtomicU64,
    pub send: [u8; 32],
    pub receive: [u8; 32],
    pub replay_filter: std::sync::Mutex<ReplayFilter>,
    pub is_initiator: bool,
    pub created: Instant,
    pub local_index: u32,
    pub remote_index: u32,
}

impl Keypair {
    pub fn new(send: [u8; 32], receive: [u8; 32], is_initiator: bool, local_index: u32, remote_index: u32) -> Keypair {
        Keypair {
            send_nonce: AtomicU64::new(0),
            send,
            receive,
            replay_filter: std::sync::Mutex::new(ReplayFilter::default()),
            is_initiator,
            created: Instant::now(),
            local_index,
            remote_index,
        }
    }

    /// `RejectAfterMessages`
    pub fn expired_messages(&self) -> bool {
        self.send_nonce.load(Ordering::Relaxed) >= crate::constants::REJECT_AFTER_MESSAGES
    }
}

/// `type Keypairs struct { current, previous *Keypair; next atomic.Pointer[Keypair] }`
#[derive(Default)]
pub struct Keypairs {
    pub current: Option<Arc<Keypair>>,
    pub previous: Option<Arc<Keypair>>,
    pub next: Option<Arc<Keypair>>,
}

impl Keypairs {
    /// `(kp *Keypairs) Current() *Keypair`
    pub fn current(&self) -> Option<Arc<Keypair>> {
        self.current.clone()
    }
}

pub struct KeypairsLock(pub RwLock<Keypairs>);

impl KeypairsLock {
    pub fn new() -> Self {
        KeypairsLock(RwLock::new(Keypairs::default()))
    }
}
