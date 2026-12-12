//! Port of `device/constants.go` (values taken from amneziawg-go v3.1).

use std::time::Duration;

pub const MAX_CONTENT_SIZE: usize = 1 << 16;
pub const MAX_SEGMENT_SIZE: usize = 1 << 16;

pub const MESSAGE_KEEPALIVE_SIZE: usize = 32;
pub const MIN_MESSAGE_SIZE: usize = MESSAGE_KEEPALIVE_SIZE;
pub const MAX_MESSAGE_SIZE: usize = MAX_SEGMENT_SIZE;

pub const MAX_QUEUE_STAGED: usize = 128;

pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const REKEY_TIMEOUT_JITTER_MAX_MS: u32 = 334;
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_TIMER_HANDSHAKES: u32 = 90 / 5;
pub const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);
pub const HANDSHAKE_INITATION_RATE: Duration = Duration::from_millis(20);
pub const PADDING_MULTIPLE: usize = 16;
pub const DEFAULT_UDP_WINDOW: u32 = 500;
pub const MAX_PEERS: usize = 1 << 16;

pub const UNDER_LOAD_QUEUE_SIZE: usize = 64;
pub const UNDER_LOAD_AFTER_TIME: Duration = Duration::from_secs(1);

pub const DEFAULT_MTU: usize = 1420;
pub const MAX_MTU: usize = 65535;
