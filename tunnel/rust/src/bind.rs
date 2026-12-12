//! UDP transport for the tunnel (the AmneziaWG "bind").
//!
//! Two flavours:
//!  * [`UdpSocket`] — a plain blocking socket with `SO_MARK` support, used by the
//!    JNI backend. The app calls `VpnService.protect()` on the exposed fds, or we
//!    set the VPN's `fwmark` through `SO_MARK` (`awgGetSocketV4/V6` analogue).
//!  * the same socket pair is used for every family we could open (v4 and/or v6).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::RawFd;
use std::sync::Arc;

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const u8, len: u32) -> i32;
    fn getsockname(fd: i32, addr: *mut u8, len: *mut u32) -> i32;
    fn recvfrom(fd: i32, buf: *mut u8, len: usize, flags: i32, addr: *mut u8, alen: *mut u32) -> isize;
    fn sendto(fd: i32, buf: *const u8, len: usize, flags: i32, addr: *const u8, alen: u32) -> isize;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const core::ffi::c_void, len: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
}

/// `struct pollfd` (Linux/Android: 8 bytes per entry).
#[repr(C)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

pub const POLLIN: i16 = 0x001;

/// Block until `fd` is readable or `timeout_ms` elapses (>= 0: readable, 0:
/// timeout, < 0: error).  `EINTR` is retried, so callers can use this with
/// short timeouts and still notice shutdown flags.
pub fn wait_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = PollFd { fd, events: POLLIN, revents: 0 };
    loop {
        pfd.revents = 0;
        let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            // POLLERR / POLLHUP / POLLNVAL must not turn into a hot loop.
            if pfd.revents & POLLIN != 0 {
                return Ok(true);
            }
            return Err(io::Error::new(io::ErrorKind::Other, "socket not readable"));
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_DGRAM: i32 = 2;
const SOL_SOCKET: i32 = 1;
const SO_MARK: i32 = 36;
const EINTR: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6 {
    family: u16,
    port: u16,
    flowinfo: u32,
    addr: [u8; 16],
    scope_id: u32,
}

fn sockaddr(addr: SocketAddr) -> ([u8; 28], u32) {
    let mut buf = [0u8; 28];
    match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn {
                family: AF_INET as u16,
                port: v4.port().to_be(),
                addr: v4.ip().octets(),
                zero: [0; 8],
            };
            let bytes: [u8; 16] = unsafe { core::mem::transmute(sa) };
            buf[..16].copy_from_slice(&bytes);
            (buf, 16)
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 {
                family: AF_INET6 as u16,
                port: v6.port().to_be(),
                flowinfo: 0,
                addr: v6.ip().octets(),
                scope_id: v6.scope_id(),
            };
            let bytes: [u8; 28] = unsafe { core::mem::transmute(sa) };
            buf.copy_from_slice(&bytes);
            (buf, 28)
        }
    }
}

fn from_sockaddr(buf: &[u8], len: u32) -> Option<SocketAddr> {
    if len < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if family as i32 == AF_INET && len >= 16 {
        let port = u16::from_be_bytes([buf[2], buf[3]]);
        let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
        return Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
    }
    if family as i32 == AF_INET6 && len >= 28 {
        let port = u16::from_be_bytes([buf[2], buf[3]]);
        let mut oct = [0u8; 16];
        oct.copy_from_slice(&buf[8..24]);
        let scope = u32::from_ne_bytes([buf[24], buf[25], buf[26], buf[27]]);
        return Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(oct), port, 0, scope)));
    }
    None
}

pub struct UdpSock {
    fd: RawFd,
    pub port: u16,
    pub is_v6: bool,
}

impl UdpSock {
    pub fn open(port: u16, v6: bool) -> io::Result<UdpSock> {
        let domain = if v6 { AF_INET6 } else { AF_INET };
        let fd = unsafe { socket(domain, SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let bind_addr = if v6 {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))
        } else {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
        };
        let (sa, slen) = sockaddr(bind_addr);
        if unsafe { bind(fd, sa.as_ptr(), slen) } < 0 {
            let e = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(e);
        }
        // Read the actual port (when binding to 0).
        let mut out = [0u8; 28];
        let mut outlen: u32 = 28;
        let actual_port = if unsafe { getsockname(fd, out.as_mut_ptr(), &mut outlen) } == 0 {
            from_sockaddr(&out, outlen).map(|a| a.port()).unwrap_or(port)
        } else {
            port
        };
        // Non-blocking + retry on EINTR is handled in recv().
        unsafe {
            let flags = fcntl(fd, F_GETFL as i32);
            if flags >= 0 {
                fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
        Ok(UdpSock { fd, port: actual_port, is_v6: v6 })
    }

    pub fn set_mark(&self, mark: u32) -> io::Result<()> {
        let val = mark as i32;
        let rc = unsafe { setsockopt(self.fd, SOL_SOCKET, SO_MARK, &val as *const i32 as *const _, 4) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        loop {
            let mut sa = [0u8; 28];
            let mut salen: u32 = 28;
            let n = unsafe { recvfrom(self.fd, buf.as_mut_ptr(), buf.len(), 0, sa.as_mut_ptr(), &mut salen) };
            if n >= 0 {
                return Ok(from_sockaddr(&sa, salen).map(|a| (n as usize, a)));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(EINTR) => continue,
                Some(11) => return Ok(None), // EAGAIN on Linux
                _ => return Err(err),
            }
        }
    }

    pub fn send(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        let (sa, slen) = sockaddr(to);
        loop {
            let n = unsafe { sendto(self.fd, buf.as_ptr(), buf.len(), 0, sa.as_ptr(), slen) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
    }

    pub fn send_many(&self, bufs: &[Vec<u8>], to: SocketAddr) -> io::Result<()> {
        for b in bufs {
            self.send(b, to)?;
        }
        Ok(())
    }
}

impl Drop for UdpSock {
    fn drop(&mut self) {
        unsafe {
            close(self.fd);
        }
    }
}

const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0o4000;

/// A pair (or single) of UDP sockets sharing one port.
pub struct Bind {
    pub v4: Option<Arc<UdpSock>>,
    pub v6: Option<Arc<UdpSock>>,
}

impl Bind {
    pub fn open(port: u16) -> io::Result<Bind> {
        let mut v4 = None;
        let mut v6 = None;
        let mut last_err = None;
        for attempt in 0..10 {
            let p = if attempt == 0 { port } else { port };
            match UdpSock::open(p, false) {
                Ok(s) => {
                    let actual = s.port;
                    // Try to grab the same port on v6.
                    match UdpSock::open(actual, true) {
                        Ok(s6) => {
                            v4 = Some(Arc::new(s));
                            v6 = Some(Arc::new(s6));
                            break;
                        }
                        Err(e) => {
                            // Keep going with v4 only.
                            last_err = Some(e);
                            v4 = Some(Arc::new(s));
                            break;
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        }
        if v4.is_none() {
            // IPv6-only fallback (rare, e.g. IPv6-only hosts).
            match UdpSock::open(port, true) {
                Ok(s) => v6 = Some(Arc::new(s)),
                Err(e) => return Err(last_err.unwrap_or(e)),
            }
        }
        Ok(Bind { v4, v6 })
    }

    pub fn port(&self) -> u16 {
        self.v4.as_ref().map(|s| s.port).or_else(|| self.v6.as_ref().map(|s| s.port)).unwrap_or(0)
    }

    pub fn set_mark(&self, mark: u32) -> io::Result<()> {
        if let Some(s) = &self.v4 {
            s.set_mark(mark)?;
        }
        if let Some(s) = &self.v6 {
            s.set_mark(mark)?;
        }
        Ok(())
    }

    pub fn send(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        match (to, &self.v4, &self.v6) {
            (SocketAddr::V4(_), Some(s), _) => s.send(buf, to),
            (SocketAddr::V6(_), _, Some(s)) => s.send(buf, to),
            _ => Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "no matching socket family")),
        }
    }

    pub fn fd_for(&self, peer: SocketAddr) -> Option<RawFd> {
        match peer {
            SocketAddr::V4(_) => self.v4.as_ref().map(|s| s.raw_fd()),
            SocketAddr::V6(_) => self.v6.as_ref().map(|s| s.raw_fd()),
        }
    }
}

/// A tiny stream of received datagrams usable from several threads: each socket
/// has exactly one reader thread, which forwards into a channel.
pub fn spawn_reader(
    sock: Arc<UdpSock>,
    mut on_packet: impl FnMut(Vec<u8>, SocketAddr) + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name(format!("awg-udp-{}", if sock.is_v6 { "v6" } else { "v4" }))
        .spawn(move || {
            let mut buf = vec![0u8; 1 << 16];
            loop {
                match sock.recv(&mut buf) {
                    Ok(Some((n, from))) => on_packet(buf[..n].to_vec(), from),
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    Err(e) => {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        } else {
                            break;
                        }
                    }
                }
            }
        })
        .expect("spawn udp reader")
}

pub fn ip_of(addr: SocketAddr) -> IpAddr {
    addr.ip()
}
