//! Port of `device/channels.go`, `device/pools.go` and
//! `device/queueconstants_android.go`.
//!
//! Go channels become bounded `VecDeque`s guarded by a mutex plus a condvar
//! pair. The zero-value sentinel (`c <- nil`) that stops the sequential
//! sender/receiver is modelled as `Option::None`.

use crate::noise_proto::{MESSAGE_TRANSPORT_HEADER_SIZE, POLY1305_TAG_SIZE};
use std::sync::{Condvar, Mutex};

/// `queueconstants_android.go`
pub const QUEUE_STAGED_SIZE: usize = 128;
pub const QUEUE_OUTBOUND_SIZE: usize = 1024;
pub const QUEUE_INBOUND_SIZE: usize = 1024;
pub const QUEUE_HANDSHAKE_SIZE: usize = 1024;
pub const MAX_SEGMENT_SIZE: usize = (1 << 16) - 1;
pub const PREALLOCATED_BUFFERS_PER_POOL: usize = 4096;

/// A bounded channel of `T` with the semantics the device routines rely on:
/// blocking send/recv, non-blocking `try_send`, `len()`, close-on-shutdown.
pub struct Channel<T> {
    inner: Mutex<ChannelInner<T>>,
    can_send: Condvar,
    can_recv: Condvar,
    capacity: usize,
}

struct ChannelInner<T> {
    items: std::collections::VecDeque<T>,
    closed: bool,
}

impl<T> Channel<T> {
    pub fn new(capacity: usize) -> Self {
        Channel {
            inner: Mutex::new(ChannelInner { items: std::collections::VecDeque::new(), closed: false }),
            can_send: Condvar::new(),
            can_recv: Condvar::new(),
            capacity,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Blocking send; returns false once the channel is closed.
    pub fn send(&self, item: T) -> bool {
        let mut inner = self.inner.lock().unwrap();
        while inner.items.len() >= self.capacity && !inner.closed {
            inner = self.can_send.wait(inner).unwrap();
        }
        if inner.closed {
            return false;
        }
        inner.items.push_back(item);
        self.can_recv.notify_one();
        true
    }

    /// `select { case c <- v: default: }`
    pub fn try_send(&self, item: T) -> Result<(), T> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed || inner.items.len() >= self.capacity {
            return Err(item);
        }
        inner.items.push_back(item);
        self.can_recv.notify_one();
        Ok(())
    }

    /// Blocking receive; `None` once the channel is closed and drained.
    /// Non-blocking receive (`select { case v := <-c: ... default: }`).
    pub fn try_recv(&self) -> Option<T> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(item) = inner.items.pop_front() {
            self.can_send.notify_one();
            return Some(item);
        }
        None
    }

    /// Drain semantics of `<-c` used by `flushOutboundQueue`/`flushInboundQueue`:
    /// identical to `try_recv`, named after the Go call site.
    pub fn recv_drain(&self) -> Option<T> {
        self.try_recv()
    }

    pub fn recv(&self) -> Option<T> {
        let mut inner = self.inner.lock().unwrap();
        loop {
            if let Some(item) = inner.items.pop_front() {
                self.can_send.notify_one();
                return Some(item);
            }
            if inner.closed {
                return None;
            }
            inner = self.can_recv.wait(inner).unwrap();
        }
    }

    /// Close from the sender side (`close(c)`).
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        self.can_recv.notify_all();
        self.can_send.notify_all();
    }

    /// Drain everything that is currently queued.
    pub fn drain(&self) -> Vec<T> {
        let mut inner = self.inner.lock().unwrap();
        let out: Vec<T> = inner.items.drain(..).collect();
        self.can_send.notify_all();
        out
    }
}

/// `sync.WaitGroup` for the queue ref-counting (`outboundQueue.wg`).
#[derive(Default)]
pub struct WaitGroup {
    count: Mutex<usize>,
    cv: Condvar,
}

impl WaitGroup {
    pub fn new() -> Self {
        WaitGroup { count: Mutex::new(0), cv: Condvar::new() }
    }
    pub fn add(&self, n: usize) {
        let mut c = self.count.lock().unwrap();
        *c += n;
    }
    pub fn done(&self) {
        let mut c = self.count.lock().unwrap();
        *c = c.saturating_sub(1);
        if *c == 0 {
            self.cv.notify_all();
        }
    }
    pub fn wait(&self) {
        let mut c = self.count.lock().unwrap();
        while *c > 0 {
            c = self.cv.wait(c).unwrap();
        }
    }
    pub fn count(&self) -> usize {
        *self.count.lock().unwrap()
    }
}

/// `type WaitPool struct { pool sync.Pool; cond sync.Cond; count, max uint32 }`
///
/// `sync.Pool` is a GC-friendly cache; in Rust the elements are simply moved
/// back and forth, and `max` bounds the number of live elements exactly like
/// the Go version does (`count` of `Get` calls not yet `Put` back).
pub struct WaitPool<T> {
    free: Mutex<Vec<T>>,
    cv: Condvar,
    count: Mutex<u32>,
    max: u32,
    factory: fn() -> T,
}

impl<T> WaitPool<T> {
    pub fn new(max: u32, factory: fn() -> T) -> Self {
        WaitPool {
            free: Mutex::new(Vec::new()),
            cv: Condvar::new(),
            count: Mutex::new(0),
            max,
            factory,
        }
    }

    /// `(p *WaitPool) Get()`
    pub fn get(&self) -> T {
        if self.max != 0 {
            let mut count = self.count.lock().unwrap();
            while *count >= self.max {
                count = self.cv.wait(count).unwrap();
            }
            *count += 1;
        }
        let item = self.free.lock().unwrap().pop();
        item.unwrap_or_else(self.factory)
    }

    /// `(p *WaitPool) Put(x)`
    pub fn put(&self, item: T) {
        self.free.lock().unwrap().push(item);
        if self.max == 0 {
            return;
        }
        let mut count = self.count.lock().unwrap();
        *count = count.saturating_sub(1);
        self.cv.notify_one();
    }
}

/// `[MaxMessageSize]byte` buffers.
pub type MessageBuffer = Box<[u8; MAX_SEGMENT_SIZE]>;

pub fn new_message_buffer() -> MessageBuffer {
    Box::new([0u8; MAX_SEGMENT_SIZE])
}

/// `MessageKeepaliveSize`-derived sizes used by the receive path.
pub const TRANSPORT_OVERHEAD: usize = MESSAGE_TRANSPORT_HEADER_SIZE + POLY1305_TAG_SIZE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_semantics() {
        let c: Channel<u32> = Channel::new(2);
        assert!(c.try_send(1).is_ok());
        assert!(c.try_send(2).is_ok());
        assert!(c.try_send(3).is_err(), "full channel rejects try_send");
        assert_eq!(c.recv(), Some(1));
        assert!(c.try_send(3).is_ok());
        c.close();
        assert_eq!(c.recv(), Some(2));
        assert_eq!(c.recv(), Some(3));
        assert_eq!(c.recv(), None, "closed and drained");
    }

    #[test]
    fn wait_pool_bounds_allocations() {
        let pool: WaitPool<Vec<u8>> = WaitPool::new(2, Vec::new);
        let a = pool.get();
        let b = pool.get();
        pool.put(a);
        pool.put(b);
        let _a = pool.get();
        let _b = pool.get();
    }
}
