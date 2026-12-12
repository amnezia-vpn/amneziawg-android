//! TUN device access.
//!
//! Android gives `VpnService` TUN file descriptors that are fully configured by
//! the framework. We either:
//!  * attach to such an fd (`from_fd`, the path used by the app / JNI), or
//!  * create one ourselves through `/dev/net/tun` (native CLI, root).

use std::io;
use std::os::unix::io::{AsRawFd, RawFd};

pub struct TunDevice {
    fd: RawFd,
    owns: bool,
    pub mtu: usize,
    pub name: String,
}

extern "C" {
    fn read(fd: i32, buf: *mut u8, len: usize) -> isize;
    fn write(fd: i32, buf: *const u8, len: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn if_nametoindex(name: *const u8) -> u32;
}

const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0o4000;

#[cfg(target_pointer_width = "64")]
const TUNSETIFF: u64 = 0x4004_54ca;
#[cfg(not(target_pointer_width = "64"))]
const TUNSETIFF: u64 = 0x4004_54ca;

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    _pad: [u8; 22],
}

const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;

impl TunDevice {
    /// Wrap an fd owned by somebody else (a `VpnService`-established TUN).
    pub fn from_fd(fd: RawFd, mtu: usize) -> io::Result<TunDevice> {
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid tun fd"));
        }
        let name = name_for_fd(fd).unwrap_or_else(|| "tun0".to_string());
        // Ensure EAGAIN semantics so the reader thread can poll cleanly.
        unsafe {
            let flags = fcntl(fd, F_GETFL);
            if flags >= 0 {
                fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
        Ok(TunDevice { fd, owns: false, mtu, name })
    }

    /// Open `/dev/net/tun` and create a named interface (root only).
    pub fn create(name: &str, mtu: usize) -> io::Result<TunDevice> {
        let path = std::ffi::CString::new("/dev/net/tun").unwrap();
        let fd = unsafe { open(path.as_ptr() as *const u8, 0x2 /* O_RDWR */) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut req = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
        let n = name.as_bytes();
        let len = core::cmp::min(n.len(), 15);
        req.name[..len].copy_from_slice(&n[..len]);
        if unsafe { ioctl(fd, TUNSETIFF, &mut req as *mut IfReq as u64) } < 0 {
            let e = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(e);
        }
        unsafe {
            let flags = fcntl(fd, F_GETFL);
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
        Ok(TunDevice {
            fd,
            owns: true,
            mtu,
            name: String::from_utf8_lossy(&req.name).trim_end_matches('\0').to_string(),
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Block until the tun has a packet ready (or the timeout expires).
    pub fn wait_readable(&self, timeout_ms: i32) -> io::Result<bool> {
        crate::bind::wait_readable(self.fd, timeout_ms)
    }

    pub fn ifindex(&self) -> u32 {
        let mut c = [0u8; 16];
        let n = self.name.as_bytes();
        let l = core::cmp::min(n.len(), 15);
        c[..l].copy_from_slice(&n[..l]);
        unsafe { if_nametoindex(c.as_ptr()) }
    }

    /// Read one IP packet. Returns `WouldBlock` when no packet is pending.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { read(self.fd, buf.as_mut_ptr(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { write(self.fd, buf.as_ptr(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        if self.owns {
            unsafe {
                close(self.fd);
            }
        }
    }
}

impl AsRawFd for TunDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

extern "C" {
    fn open(path: *const u8, flags: i32, ...) -> i32;
}

fn name_for_fd(fd: RawFd) -> Option<String> {
    // /proc/self/fdinfo/<fd> contains "iff: tun0". Not fatal if unavailable.
    let path = format!("/proc/self/fdinfo/{fd}");
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("iff:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}
