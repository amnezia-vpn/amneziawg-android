//! Port of `device/timers.go` ("based heavily on timers.c from the kernel").
//!
//! Go's `time.AfterFunc` becomes one parked thread per timer: it waits on a
//! condvar until the deadline, and `Mod`/`Del` bump a generation counter so a
//! stale wake-up is ignored. `DelSync` additionally waits for a running
//! callback, matching the Go `runningLock` dance.

use crate::peer::Peer;
use crate::types::AtomicUintRange;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

struct TimerData {
    /// `timer.duration`: zero means "not pending".
    duration: Duration,
    deadline: Option<Instant>,
    generation: u64,
    shutdown: bool,
}

pub struct Timer {
    data: Mutex<TimerData>,
    cv: Condvar,
    /// Serialises `DelSync` against a running expiration function.
    running: Mutex<()>,
    spawned: Mutex<bool>,
}

pub type ExpirationFn = fn(&Arc<Peer>, Duration);

/// `device.timings struct { rekeyAfterTimeSec; rekeyTimeoutSec; rejectAfterTimeSec; keepaliveTimeoutSec; maxHandshakeAttemps AtomicUintRange }`
#[derive(Default)]
pub struct Timings {
    pub rekey_after_time_sec: AtomicUintRange,
    pub rekey_timeout_sec: AtomicUintRange,
    pub reject_after_time_sec: AtomicUintRange,
    pub keepalive_timeout_sec: AtomicUintRange,
    pub max_handshake_attemps: AtomicUintRange,
}

pub struct TimerHandle {
    pub timer: Arc<Timer>,
    pub expire: ExpirationFn,
    pub peer: Weak<Peer>,
}

impl Timer {
    pub fn new() -> Arc<Timer> {
        Arc::new(Timer {
            data: Mutex::new(TimerData { duration: Duration::ZERO, deadline: None, generation: 0, shutdown: false }),
            cv: Condvar::new(),
            running: Mutex::new(()),
            spawned: Mutex::new(false),
        })
    }

    /// Starts the timer thread on first use (Go starts it in `NewTimer`).
    pub fn attach(self: &Arc<Self>, peer: Weak<Peer>, expire: ExpirationFn) {
        let mut spawned = self.spawned.lock().unwrap();
        if *spawned {
            return;
        }
        *spawned = true;
        let timer = self.clone();
        let _ = std::thread::Builder::new()
            .name("awg-timer".into())
            .spawn(move || timer.run(peer, expire));
    }

    fn run(&self, peer: Weak<Peer>, expire: ExpirationFn) {
        let mut data = self.data.lock().unwrap();
        loop {
            if data.shutdown {
                return;
            }
            let deadline = match data.deadline {
                Some(d) => d,
                None => {
                    data = self.cv.wait(data).unwrap();
                    continue;
                }
            };
            let now = Instant::now();
            if deadline > now {
                let (guard, _) = self.cv.wait_timeout(data, deadline - now).unwrap();
                data = guard;
                continue;
            }
            // Fire.
            let duration = data.duration;
            let generation = data.generation;
            data.deadline = None;
            data.duration = Duration::ZERO;
            drop(data);

            {
                let _running = self.running.lock().unwrap();
                // A `Mod`/`Del` after the snapshot cancels this firing, exactly
                // like the Go `modifyingLock`/`duration == 0` check.
                let still_current = {
                    let d = self.data.lock().unwrap();
                    d.generation == generation
                };
                if still_current {
                    if let Some(p) = peer.upgrade() {
                        expire(&p, duration);
                    }
                }
            }

            data = self.data.lock().unwrap();
        }
    }

    /// `(timer *Timer) Mod(d)`
    pub fn mod_(&self, d: Duration) {
        let mut data = self.data.lock().unwrap();
        data.duration = d;
        data.deadline = Some(Instant::now() + d);
        data.generation = data.generation.wrapping_add(1);
        self.cv.notify_all();
    }

    /// `(timer *Timer) Del()`
    pub fn del(&self) {
        let mut data = self.data.lock().unwrap();
        data.duration = Duration::ZERO;
        data.deadline = None;
        data.generation = data.generation.wrapping_add(1);
        self.cv.notify_all();
    }

    /// `(timer *Timer) DelSync()`
    pub fn del_sync(&self) {
        self.del();
        let _guard = self.running.lock().unwrap();
        self.del();
    }

    /// `(timer *Timer) IsPending()`
    pub fn is_pending(&self) -> bool {
        self.data.lock().unwrap().duration > Duration::ZERO
    }

    pub fn shutdown(&self) {
        let mut data = self.data.lock().unwrap();
        data.shutdown = true;
        data.deadline = None;
        self.cv.notify_all();
    }
}

// ---------------------------------------------------------------------------
// Expiration functions (one per timer, mirroring timers.go)
// ---------------------------------------------------------------------------

/// `expiredRetransmitHandshake(peer, d)`
pub fn expired_retransmit_handshake(peer: &Arc<Peer>, d: Duration) {
    let max_attempts = peer.max_handshake_attempts();
    if peer.handshake_attempts() > max_attempts {
        peer.device()
            .log_verbosef(&format!("{} - Handshake did not complete after {} attempts, giving up", peer, max_attempts + 2));
        if peer.timers_active() {
            peer.timers.send_keepalive.del();
        }
        crate::send::flush_staged_packets(&peer.arc_for_timers());
        if peer.timers_active() && !peer.timers.zero_key_material.is_pending() {
            peer.timers.zero_key_material.mod_(peer.device().keychain_expire_time() * 3);
        }
    } else {
        peer.add_handshake_attempt();
        peer.device().log_verbosef(&format!(
            "{} - Handshake did not complete after {} seconds, retrying (try {})",
            peer,
            d.as_secs(),
            peer.handshake_attempts() + 1
        ));
        peer.mark_endpoint_src_for_clearing();
        let _ = crate::send::send_handshake_initiation(&peer.arc_for_timers(), true);
    }
}

/// `expiredSendKeepalive(peer, d)`
pub fn expired_send_keepalive(peer: &Arc<Peer>, _d: Duration) {
    crate::send::send_keepalive(&peer.arc_for_timers());
    if peer.need_another_keepalive() {
        peer.set_need_another_keepalive(false);
        if peer.timers_active() {
            let t = peer.send_keepalive_timeout();
            peer.timers.send_keepalive.mod_(t);
        }
    }
}

/// `expiredNewHandshake(peer, d)`
pub fn expired_new_handshake(peer: &Arc<Peer>, d: Duration) {
    peer.device().log_verbosef(&format!(
        "{} - Retrying handshake because we stopped hearing back after {} seconds",
        peer,
        d.as_secs()
    ));
    peer.mark_endpoint_src_for_clearing();
    let _ = crate::send::send_handshake_initiation(&peer.arc_for_timers(), false);
}

/// `expiredZeroKeyMaterial(peer, d)`
pub fn expired_zero_key_material(peer: &Arc<Peer>, d: Duration) {
    peer.device().log_verbosef(&format!(
        "{} - Removing all keys, since we haven't received a new one in {} seconds",
        peer,
        d.as_secs()
    ));
    peer.zero_and_flush_all();
}

/// `expiredPersistentKeepalive(peer, d)`
pub fn expired_persistent_keepalive(peer: &Arc<Peer>, _d: Duration) {
    if !peer.persistent_keepalive_interval.load().is_zero() {
        crate::send::send_keepalive(&peer.arc_for_timers());
    }
}
