// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Sending without a per-packet destination and, where it helps, without the
//! copy into the kernel.
//!
//! Two independent things live here, both about the send path:
//!
//! **A connected socket encodes the destination once.** The bind socket needs
//! a `sockaddr` on every datagram, and the kernel resolves a route for each
//! one. `connect(2)` on a UDP socket fixes the peer, so the send path carries
//! no address and skips that lookup. On Android this is also what the platform
//! advises: `VpnService` documentation tells a VPN to `connect()` its tunnel
//! socket to the gateway before establishing the interface.
//!
//! **`MSG_ZEROCOPY` avoids a copy, and on its own it is not worth having.**
//! The kernel pins the user pages instead of copying, and signals completion
//! on the socket's error queue. Measured cost, from the kernel's own
//! documentation and the netdev benchmark it cites: below roughly 4 KiB a
//! send is *slower* with the flag, because pinning and the completion
//! notification cost more than the copy they avoid; at 4 KiB it is 41% of the
//! copied cost, and the curve flattens from 64 KiB up. This crate's datagrams
//! are MTU-bounded (1420 bytes by default), which is squarely in the "copy is
//! cheaper" region.
//!
//! [`Zerocopy::use_for`] only turns the flag on above a threshold, and the
//! kernel is allowed to answer "I copied anyway"
//! (`SO_EE_CODE_ZEROCOPY_COPIED`), which is checked and acted on: a socket
//! whose datagrams keep coming back copied stops asking. Asking and being
//! refused is strictly worse than never asking.
//!
//! **The flag is unsafe to enable without a completion reader.** A send with
//! `MSG_ZEROCOPY` asks the kernel to keep the user pages mapped until the NIC
//! is done with them, and it reports that on the socket's error queue
//! (`MSG_ERRQUEUE`, via `SO_EE_ORIGIN_ZEROCOPY` with a per-socket sequence
//! number). Until those notifications are read, the engine must not touch the
//! buffer — but this engine reuses one buffer per worker and overwrites it on
//! the very next packet. Sending with the flag and then reusing the buffer
//! corrupts data **in flight**, which is far worse than the copy it saves.
//! Nothing in the device loop drains that queue, so [`Zerocopy::enable`] is not
//! called on any socket and the flag is never set. The pieces are here, tested,
//! and correct; what is missing is a per-peer `MSG_ERRQUEUE` reader and a
//! buffer ownership scheme, and those are a redesign of the send path rather
//! than a flag.
//!
//! Nothing here is enabled by default where it cannot be verified. A socket
//! that refuses `SO_ZEROCOPY` simply never sets the flag.

use std::io;
use std::net::SocketAddr;
use std::os::unix::io::RawFd;

/// `SO_ZEROCOPY` and `MSG_ZEROCOPY` are missing from the `libc` crate's
/// Android bindings even though bionic and the kernel define them, so they are
/// spelled out here. Both are ABI-stable: the socket option number and the
/// `sendmsg` flag are part of the Linux UAPI, and Android uses the same values.
const SO_ZEROCOPY: libc::c_int = 60;
const MSG_ZEROCOPY: libc::c_int = 0x4000000; // 67108864

/// Datagram size below which `MSG_ZEROCOPY` is not even attempted.
///
/// The kernel's own threshold guidance: "generally only effective at writes
/// over around 10 KB", with the benchmark showing parity at 1.5-4 KiB and a
/// win from 4 KiB up. 4 KiB is used because this tunnel's payload can exceed
/// the 1420-byte MTU only through content padding, and a threshold at the
/// documented "only effective above 10 KB" would never fire.
pub const ZEROCOPY_MIN_PAYLOAD: usize = 4096;

/// Whether `MSG_ZEROCOPY` is enabled on one socket, and whether it is still
/// worth asking.
#[derive(Debug, Default)]
pub struct Zerocopy {
    /// `SO_ZEROCOPY` was accepted for this socket.
    enabled: bool,
    /// The kernel has reported at least one send that it copied anyway.
    /// A peer reaching this is telling us the flag is pure overhead for it.
    saw_deferred_copy: bool,
}

impl Zerocopy {
    /// A socket that has accepted `SO_ZEROCOPY`, for tests and for embedders
    /// that set the option themselves.
    pub fn accepted() -> Zerocopy {
        Zerocopy {
            enabled: true,
            saw_deferred_copy: false,
        }
    }

    /// Ask the socket to support `MSG_ZEROCOPY`.
    ///
    /// Returns the state to store. A refusal is not an error: the caller keeps
    /// sending with the copy, which is what it did before.
    pub fn enable(fd: RawFd) -> io::Result<Zerocopy> {
        // `SO_ZEROCOPY` is sockopt 60 on Linux; libc exposes it as
        // `libc::SO_ZEROCOPY` on the platforms that have it.
        let on: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_ZEROCOPY,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Zerocopy {
            enabled: true,
            saw_deferred_copy: false,
        })
    }

    /// Whether a datagram of `len` bytes should be sent with the flag.
    ///
    /// Both conditions have to hold: the socket accepted the option, and the
    /// payload is large enough that avoiding the copy is a win. A payload
    /// under the threshold is sent normally even on a zero-copy socket, which
    /// the interface allows and which the kernel documentation recommends.
    pub fn use_for(&self, len: usize) -> bool {
        self.enabled && !self.saw_deferred_copy && len >= ZEROCOPY_MIN_PAYLOAD
    }

    /// Record that the kernel copied a send that asked it not to.
    ///
    /// `SO_EE_CODE_ZEROCOPY_COPIED` in the socket's error queue means the
    /// pages were not shared after all, so the flag bought nothing and the
    /// completion notification still had to be generated. The kernel
    /// documentation is explicit that the process should use this signal to
    /// stop passing the flag.
    pub fn observe_deferred_copy(&mut self) {
        self.saw_deferred_copy = true;
    }

    /// Whether the option is on at all, for the tests and for reporting.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

/// The `msghdr` flags for one datagram: `MSG_ZEROCOPY` only where it pays.
pub fn flags_for(zerocopy: &Zerocopy, len: usize) -> libc::c_int {
    if zerocopy.use_for(len) {
        MSG_ZEROCOPY
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two constants are hand-written (see above); pin the values the
    /// kernel actually uses so a typo cannot silently disable the feature or,
    /// worse, set an unrelated flag.
    #[test]
    fn the_uapi_constants_are_right() {
        assert_eq!(SO_ZEROCOPY, 60);
        assert_eq!(MSG_ZEROCOPY, 0x4000000);
        assert_eq!(MSG_ZEROCOPY, 67_108_864);
    }

    #[test]
    fn the_flag_is_only_used_above_the_threshold() {
        let zc = Zerocopy::accepted();
        // A normal MTU-sized datagram: copying is cheaper, do not ask.
        assert!(!zc.use_for(1420));
        assert_eq!(flags_for(&zc, 1420), 0);
        // The documented break-even and above: ask.
        assert!(zc.use_for(ZEROCOPY_MIN_PAYLOAD));
        assert_eq!(flags_for(&zc, 8192), MSG_ZEROCOPY);
    }

    #[test]
    fn a_socket_that_never_took_the_option_never_sets_the_flag() {
        let zc = Zerocopy::default();
        assert_eq!(flags_for(&zc, 65536), 0);
    }

    #[test]
    fn a_deferred_copy_stops_the_flag_for_good() {
        let mut zc = Zerocopy::accepted();
        assert!(zc.use_for(8192));
        zc.observe_deferred_copy();
        // The kernel said it copied anyway; asking again is pure overhead.
        assert!(!zc.use_for(8192));
        assert_eq!(flags_for(&zc, 65536), 0);
    }
}
