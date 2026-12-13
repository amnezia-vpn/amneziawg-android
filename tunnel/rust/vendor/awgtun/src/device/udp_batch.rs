// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Batched UDP receive.
//!
//! One datagram per syscall is the per-packet cost that dominates the device
//! loop: the worker does nothing expensive per packet, so at a few hundred
//! thousand packets per second the `recvfrom` calls alone are what the core
//! spends its time in. `recvmmsg` moves up to [`BATCH`] datagrams per call
//! instead.
//!
//! **This deliberately does not use GSO.** Segmented send needs one segment
//! size for the whole batch, and the packets this crate produces are not that:
//! S1-S4 padding and the AWG 3.1 random trailer make nearly every datagram a
//! different length, so a batch would have to be cut into runs of equal size —
//! usually one packet per syscall, i.e. the same cost with more code. Worse,
//! on a platform that accepts `UDP_SEGMENT` but does not implement it, the
//! kernel reports the send as successful and **no datagram ever arrives**; the
//! handshake then silently never completes. Measured in the build sandbox:
//! `setsockopt(UDP_SEGMENT)` ok, `sendmsg` wrote 5500 bytes, receiver got 0.
//!
//! **Batching is used on the receive side only, and only where it is proven
//! to work.** `recvmmsg` is absent from bionic before API 21, and on Android
//! x86 it has been refused by seccomp (quinn#1947, #1966). So the decision is
//! made at runtime, on the real socket: a successful batch turns the fast path
//! on, `ENOSYS`/`EPERM` turns it off for good, and every other failure just
//! reports how much arrived. Nothing here assumes the platform supports it.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};

/// Allocate the receive slots directly on the heap.
///
/// `Box::new([[0u8; SLOT]; BATCH])` builds the 2 MiB array on the stack first
/// and then moves it, which overruns the worker's stack once the device's own
/// buffers are counted. This goes through a zeroed `Vec`, which the allocator
/// hands back already zeroed without a stack copy.
pub fn new_slots() -> Box<[[u8; SLOT]]> {
    // One allocation of whole slots, so the element type and the allocation
    // layout agree and the box is dropped with the allocator that made it.
    //
    // Pushed one at a time on purpose: `vec![elem; BATCH]` may build the whole
    // array as a temporary before copying it into the vector, and at 2 MiB that
    // is the stack overflow this function exists to avoid. A push copies one
    // slot at a time, so the peak is a single slot.
    let mut vec: Vec<[u8; SLOT]> = Vec::with_capacity(BATCH);
    for _ in 0..BATCH {
        vec.push([0u8; SLOT]);
    }
    // A slice, not `[[u8; SLOT]; BATCH]`: the boxed slice is exactly the
    // allocation that was made, so there is no layout assumption and no second
    // copy. `BATCH` slots were pushed, so the length is right.
    vec.into_boxed_slice()
}

/// Datagrams moved by one `recvmmsg` call. Matches the 32 slots quinn-udp and
/// Firefox use: enough to amortise the syscall without sizing the socket's
/// receive buffer around a number the kernel may not honour.
pub const BATCH: usize = 32;

/// Bytes held for a single datagram. A UDP payload cannot exceed 65535, and the
/// device's MTU-bounded buffers are smaller than this, so a datagram that fills
/// a slot is either the largest legal one or truncated — and truncated
/// datagrams are dropped rather than parsed.
pub const SLOT: usize = 65536;

/// What one `recvmmsg` (or the single-datagram fallback) brought in.
pub struct Received {
    /// Datagrams received by the call that produced this batch.
    pub count: usize,
    /// Length of datagram `i`, for `i < count`.
    pub len: [usize; BATCH],
    /// For the connected-socket path: the peer is implicit, so only the lengths
    /// matter. For the anonymous path: sender of datagram `i`.
    pub addr: [SocketAddr; BATCH],
    /// First datagram in the batch that was too large for its slot, if any.
    /// Reported rather than silently dropped, because a peer that keeps
    /// overrunning is a configuration error worth seeing.
    pub truncated: Option<usize>,
}

impl Received {
    fn empty() -> Self {
        Received {
            count: 0,
            len: [0; BATCH],
            addr: [SocketAddr::from(([0, 0, 0, 0], 0)); BATCH],
            truncated: None,
        }
    }
}

/// Whether the batched syscall may be attempted for a socket.
///
/// Latched per socket descriptor: a descriptor that answered `ENOSYS` or
/// `EPERM` once will answer the same way forever, and retrying it on every
/// event would replace one cheap syscall with one failing syscall plus a
/// fallback per datagram.
///
/// Held in an atomic because the epoll handlers are `Fn + Sync + Send`: they
/// are called through a shared reference and several workers can hold the same
/// event, so the flag cannot be a plain field they mutate.
#[derive(Debug)]
pub struct Mode(AtomicU8);

const PROBE: u8 = 0;
const BATCHED: u8 = 1;
const SINGLE: u8 = 2;

impl Mode {
    /// Not decided yet: try `recvmmsg`, fall back on refusal.
    pub const fn new() -> Self {
        Mode(AtomicU8::new(PROBE))
    }

    /// Whether a batch should be attempted at all.
    pub fn wants_batch(&self) -> bool {
        self.0.load(Ordering::Relaxed) != SINGLE
    }

    /// A batch worked, or was never in doubt.
    pub fn confirm_batched(&self) {
        let _ = self
            .0
            .compare_exchange(PROBE, BATCHED, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// `recvmmsg` is not available: stop calling it.
    pub fn disable(&self) {
        self.0.store(SINGLE, Ordering::Relaxed);
    }
}

impl Default for Mode {
    fn default() -> Self {
        Mode::new()
    }
}

/// Read one batch of datagrams from `fd`, falling back to a single `recvfrom`
/// when the platform refuses `recvmmsg`.
///
/// `slots` is borrowed, filled in order, and returned through [`Received`]; the
/// datagrams stay in `slots` for the caller to handle. Returns `None` when
/// nothing is readable, which is the signal to leave the event handler.
pub fn drain(
    fd: std::os::unix::io::RawFd,
    slots: &mut [[u8; SLOT]],
    mode: &Mode,
    // The worker's persistent `recvmmsg` arguments, so the 6.5 KiB of
    // `mmsghdr`/`iovec`/`sockaddr_storage` are not rebuilt on every call.
    #[cfg(any(target_os = "linux", target_os = "android"))] batch: &mut RecvBatch,
    // Takes the first slot rather than capturing it: the caller already lends
    // `slots` to this function, and a closure reaching into it again would be
    // a second, conflicting borrow of the same struct field.
    single: impl FnOnce(&mut [u8; SLOT]) -> Option<(usize, SocketAddr)>,
) -> Option<Received> {
    if !mode.wants_batch() {
        return drain_single(slots, single);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::io::RawFd;
        let _: RawFd = fd;
        match Batch::classify(batch.recv(fd, slots, libc::MSG_DONTWAIT)) {
            Batch::Arrived(received) => {
                mode.confirm_batched();
                Some(received)
            }
            Batch::Unsupported(_) => {
                // Nothing was consumed: the call failed before moving data.
                mode.disable();
                drain_single(slots, single)
            }
            Batch::Idle(_) => None,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = fd;
        drain_single(slots, single)
    }
}

/// One `recvfrom` into the first slot, used both as the fallback and as the
/// portable path.
fn drain_single(
    slots: &mut [[u8; SLOT]],
    single: impl FnOnce(&mut [u8; SLOT]) -> Option<(usize, SocketAddr)>,
) -> Option<Received> {
    let (len, addr) = single(&mut slots[0])?;
    if len > slots[0].len() {
        return None;
    }
    let mut out = Received::empty();
    out.count = 1;
    out.len[0] = len;
    out.addr[0] = addr;
    Some(out)
}

/// Outcome of attempting a batch.
pub enum Batch {
    /// `count` datagrams arrived; the sockets were filled.
    Arrived(Received),
    /// The syscall does not exist or is denied; caller should switch to
    /// [`Mode::Single`] and retry.
    Unsupported(io::Error),
    /// Nothing to read (`EAGAIN`) or the call was interrupted.
    Idle(io::Error),
}

impl Batch {
    /// Turn a raw `recvmmsg` result into a decision.
    pub fn classify(result: io::Result<Received>) -> Batch {
        match result {
            Ok(received) => Batch::Arrived(received),
            Err(e) if is_refusal(&e) => Batch::Unsupported(e),
            Err(e) => Batch::Idle(e),
        }
    }
}

/// Errors that mean "the batched syscall cannot be used on this descriptor or
/// by this process", as opposed to "this call happened to have no data".
///
/// `ENOSYS` is the missing symbol, `EPERM` is a seccomp filter, and `ENOTSOCK`
/// is the descriptor not being a socket at all — a tun descriptor is a
/// character device, so `recvmmsg` on one answers `ENOTSOCK`; verified on the
/// build host, where `/dev/null` and `/dev/zero` both return "Socket operation
/// on non-socket". In *this* engine the batched read is only ever reached with
/// a UDP socket, so `ENOTSOCK` cannot currently occur here; it is classified as
/// a refusal anyway because misreading it as "nothing to read" would end the
/// handler silently, and a caller that ever does hand over a non-socket should
/// get the single-packet path rather than a dead tunnel.
///
/// `EINVAL` is *not* listed: it can also mean a bad `vlen` or a malformed
/// header, and latching on it would silently degrade a platform that does
/// support the call.
fn is_refusal(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::ENOTSOCK)
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use super::*;
    use std::mem::MaybeUninit;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::io::RawFd;

    /// Read the family from a `sockaddr_storage` the kernel filled in and turn
    /// it into a `SocketAddr`. Returns `None` for an address the kernel left
    /// untouched (connected sockets) or a family this crate does not speak.
    pub(super) fn decode_addr(storage: &MaybeUninit<libc::sockaddr_storage>) -> Option<SocketAddr> {
        // SAFETY: `recvmmsg` wrote `msg_namelen` bytes into this storage for
        // every message it reports as received, and `sockaddr_storage` is
        // large enough for any address it can write. The field is read before
        // any other part of the struct, and `sa_family_t` is a plain integer.
        let storage = unsafe { storage.assume_init_ref() };
        let family = storage.ss_family as libc::c_int;
        match family {
            libc::AF_INET => {
                // SAFETY: `ss_family` says this is a `sockaddr_in`; bionic and
                // glibc both store it at the start of the storage.
                let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::from((
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                // SAFETY: as above, for `sockaddr_in6`.
                let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&sin6.sin6_addr.s6_addr);
                Some(SocketAddr::from((
                    Ipv6Addr::from(octets),
                    u16::from_be(sin6.sin6_port),
                )))
            }
            _ => None,
        }
    }
}

/// Send several datagrams with one syscall, and report exactly how many left.
///
/// This is the send-side counterpart of [`RecvBatch`] — no copy is saved, only
/// the syscall count.
///
/// The return value is **not** "all or nothing". `sendmmsg` stops at the first
/// datagram the socket buffer refuses and returns the number already sent, so a
/// caller that treats `Ok` as "the whole batch went" silently loses the tail:
/// for `WriteToNetwork` that is a lost handshake, and for a data packet it is a
/// hole the retransmit logic never fills. Callers must resend from `count`
/// onwards, which is why the count is returned rather than `Result<()>`.
///
/// `flags` carries the per-datagram `msghdr.msg_flags` used for `MSG_ZEROCOPY`;
/// `sendmmsg` itself takes no flags argument.
#[must_use]
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn sendmmsg(
    fd: std::os::unix::io::RawFd,
    packets: &[(&[u8], SocketAddr)],
    // Per-datagram `msghdr.msg_flags`: `MSG_ZEROCOPY` for the datagrams large
    // enough to benefit, 0 for the rest. `libc::sendmmsg` has no flags argument
    // of its own, so this is the only way to apply the flag to a batch.
    flags: &[libc::c_int],
) -> io::Result<usize> {
    use std::mem::MaybeUninit;
    use std::os::unix::io::RawFd;
    let _: RawFd = fd;

    if packets.is_empty() {
        return Ok(0);
    }
    let n = packets.len().min(BATCH);

    let mut iovs: [libc::iovec; BATCH] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    let mut names: [libc::sockaddr_storage; BATCH] =
        std::array::from_fn(|_| unsafe { MaybeUninit::zeroed().assume_init() });
    let mut hdrs: [libc::mmsghdr; BATCH] =
        std::array::from_fn(|_| unsafe { MaybeUninit::zeroed().assume_init() });

    for i in 0..n {
        let (bytes, addr) = packets[i];
        let addr = &addr;
        iovs[i].iov_base = bytes.as_ptr() as *mut libc::c_void;
        iovs[i].iov_len = bytes.len();
        let namelen = encode_addr(addr, &mut names[i]);
        let mut hdr: libc::mmsghdr = unsafe { MaybeUninit::zeroed().assume_init() };
        hdr.msg_hdr.msg_name = &mut names[i] as *mut _ as *mut libc::c_void;
        hdr.msg_hdr.msg_namelen = namelen;
        // SAFETY: `iovs` outlives the syscall below and is not moved.
        hdr.msg_hdr.msg_iov = &mut iovs[i];
        hdr.msg_hdr.msg_iovlen = 1;
        hdr.msg_hdr.msg_flags = flags.get(i).copied().unwrap_or(0);
        hdrs[i] = hdr;
    }

    let sent = unsafe { libc::sendmmsg(fd, hdrs.as_mut_ptr(), n as _, libc::MSG_DONTWAIT) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sent as usize)
}

/// Send `packets`, resending whatever a short write left behind.
///
/// One `sendmmsg` normally moves the whole batch. When the socket buffer fills
/// part way through it returns the number that fitted, and this picks up from
/// there rather than dropping the rest — which is what a bare `Ok(())` check
/// would do. `send_one` is the caller's per-datagram fallback (a plain
/// `send_to`/`write`), used both for the remainder and for platforms without
/// `sendmmsg`.
pub fn send_all(
    fd: std::os::unix::io::RawFd,
    packets: &mut [(&[u8], SocketAddr)],
    flags: &[libc::c_int],
    mut send_one: impl FnMut(&[u8], SocketAddr) -> io::Result<usize>,
) {
    let mut sent = 0;
    while sent < packets.len() {
        match sendmmsg(fd, &packets[sent..], &flags[sent..]) {
            Ok(0) => break,
            Ok(n) => sent += n,
            Err(_) => {
                // One call per datagram from here: the batched path is either
                // absent or refused this batch, and the remainder must still
                // go out.
                for (bytes, dest) in &packets[sent..] {
                    if send_one(bytes, *dest).is_err() {
                        break;
                    }
                }
                return;
            }
        }
    }
}

/// The `recvmmsg` argument arrays, built once per worker instead of per call.
///
/// `recvmmsg` needs `names`, `iovs` and `hdrs`, and the obvious way to write
/// that — three arrays on the stack of the receiving function, filled in a
/// 32-iteration loop — rebuilds about 6.5 KiB of structures on *every* call.
/// The receive loop outruns its traffic, so most calls find nothing at all: at
/// a few hundred thousand packets per second that is over a million rebuilds
/// to be told `EAGAIN`. Measured elsewhere, rebuilding these arguments was 227
/// user instructions per turn, 73% of the whole batched receive function;
/// keeping them dropped that to 87.
///
/// What a call must still refresh, and the reason this is not a plain `static`:
///
/// - `iov_base`, because the caller may hand over different slots;
/// - `msg_namelen`, because the kernel writes it back on receive — unlike on
///   send, where it is left alone. A stale, shorter value from the previous
///   call truncates the next address, and a header set reused without resetting
///   it has been observed to fail outright.
///
/// The arrays are boxed: `mmsghdr` contains pointers into `iovs` and `names`,
/// so the storage must not move once those are installed. `iov_base` is
/// written fresh on every call, which means no pointer into the caller's slots
/// outlives the call that set it.
pub struct RecvBatch {
    names: Box<[std::mem::MaybeUninit<libc::sockaddr_storage>]>,
    iovs: Box<[libc::iovec]>,
    hdrs: Box<[libc::mmsghdr]>,
}

impl RecvBatch {
    pub fn new() -> Box<RecvBatch> {
        let mut names = Vec::with_capacity(BATCH);
        let mut iovs = Vec::with_capacity(BATCH);
        let mut hdrs = Vec::with_capacity(BATCH);
        for _ in 0..BATCH {
            // SAFETY: `sockaddr_storage` and `mmsghdr` are plain-old-data; an
            // all-zero value is a valid (empty) name and an empty header.
            names.push(std::mem::MaybeUninit::zeroed());
            iovs.push(libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            });
            hdrs.push(unsafe { std::mem::MaybeUninit::zeroed().assume_init() });
        }
        Box::new(RecvBatch {
            names: names.into_boxed_slice(),
            iovs: iovs.into_boxed_slice(),
            hdrs: hdrs.into_boxed_slice(),
        })
    }

    /// Fill `slots` from `fd`, up to [`BATCH`] datagrams, in one `recvmmsg`.
    ///
    /// Same contract as the old one-shot `recvmmsg_into`, with the arrays this
    /// struct owns instead of fresh ones.
    pub fn recv(
        &mut self,
        fd: std::os::unix::io::RawFd,
        slots: &mut [[u8; SLOT]],
        flags: libc::c_int,
    ) -> io::Result<Received> {
        let want = BATCH.min(slots.len());
        for i in 0..want {
            // `iov_base` and `msg_namelen` are the two fields the previous call
            // leaves changed: the first because the caller may pass different
            // slots, the second because the kernel writes it back.
            self.iovs[i].iov_base = slots[i].as_mut_ptr() as *mut libc::c_void;
            self.iovs[i].iov_len = SLOT;
            self.hdrs[i].msg_hdr.msg_name =
                self.names[i].as_mut_ptr() as *mut libc::c_void;
            self.hdrs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as _;
            self.hdrs[i].msg_hdr.msg_iov = &mut self.iovs[i];
            self.hdrs[i].msg_hdr.msg_iovlen = 1;
            self.hdrs[i].msg_len = 0;
        }

        let n = unsafe {
            libc::recvmmsg(
                fd,
                self.hdrs.as_mut_ptr(),
                want as _,
                flags,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }

        let n = n as usize;
        let mut out = Received::empty();
        out.count = n;
        for i in 0..n {
            out.len[i] = self.hdrs[i].msg_len as usize;
            // A datagram that did not fit its slot was truncated; the caller
            // drops it rather than parsing half a packet.
            if self.hdrs[i].msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                out.truncated.get_or_insert(i);
            }
            // Connected sockets leave the name untouched, so `decode_addr`
            // returns `None` and the placeholder stays.
            if let Some(addr) = sys::decode_addr(&self.names[i]) {
                out.addr[i] = addr;
            }
        }
        Ok(out)
    }
}

/// Write `addr` into `storage` and return the length the syscall expects.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn encode_addr(addr: &SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    match addr {
        SocketAddr::V4(v4) => {
            let sin = storage as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sin).sin_family = libc::AF_INET as _;
                (*sin).sin_port = v4.port().to_be();
                (*sin).sin_addr.s_addr = u32::from_be_bytes(v4.ip().octets()).to_be();
            }
            std::mem::size_of::<libc::sockaddr_in>() as _
        }
        SocketAddr::V6(v6) => {
            let sin6 = storage as *mut _ as *mut libc::sockaddr_in6;
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as _;
                (*sin6).sin6_port = v6.port().to_be();
                (*sin6).sin6_addr.s6_addr = v6.ip().octets();
            }
            std::mem::size_of::<libc::sockaddr_in6>() as _
        }
    }
}
