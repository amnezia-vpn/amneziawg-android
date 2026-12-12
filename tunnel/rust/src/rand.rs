//! Randomness source.
//!
//! On Android/Linux we read `getrandom(2)`; on other hosts we fall back to
//! `/dev/urandom`. A tiny locked RNG state mirrors the kernel buffer so that we
//! do not need a syscall per 16-byte cookie; every 256 bytes we refresh from the
//! OS, which keeps the security properties of the kernel CSPRNG.

use std::sync::Mutex;

static POOL: Mutex<Option<Pool>> = Mutex::new(None);

struct Pool {
    buf: [u8; 256],
    pos: usize,
}

impl Pool {
    fn refill(&mut self) {
        os_fill(&mut self.buf);
        self.pos = 0;
    }
    fn next(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            self.refill();
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }
}

#[cfg(target_os = "android")]
mod sys {
    use std::os::raw::{c_int, c_void};

    // The crate deliberately has no dependencies (it builds with `--offline`
    // and has to cross-compile cheaply for four ABIs), so `getrandom(2)` is
    // declared here instead of pulling in the `libc` crate. The signature is
    // the one bionic exposes for API 23+, and `minSdk` is 24.
    extern "C" {
        pub fn getrandom(buf: *mut c_void, buflen: usize, flags: c_int) -> isize;
    }
}

fn os_fill(dst: &mut [u8]) {
    #[cfg(target_os = "android")]
    {
        unsafe {
            // getrandom(2) is available since Android 6.0 (API 23).
            let mut off = 0;
            while off < dst.len() {
                let n = sys::getrandom(
                    dst[off..].as_mut_ptr() as *mut _,
                    dst.len() - off,
                    0,
                );
                if n <= 0 {
                    break;
                }
                off += n as usize;
            }
            if off == dst.len() {
                return;
            }
        }
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, dst))
            .expect("no usable randomness source");
    }
    #[cfg(not(target_os = "android"))]
    {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, dst))
            .expect("no usable randomness source");
    }
}

/// Fill `dst` with random bytes.
pub fn fill(dst: &mut [u8]) {
    let mut guard = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let pool = guard.get_or_insert_with(|| {
        let mut buf = [0u8; 256];
        os_fill(&mut buf);
        Pool { buf, pos: 0 }
    });
    for b in dst.iter_mut() {
        *b = pool.next();
    }
}

pub fn u32() -> u32 {
    let mut b = [0u8; 4];
    fill(&mut b);
    u32::from_le_bytes(b)
}

/// `runtime.fastrandn(n uint32) uint32` — uniform in `[0, n)`.
pub fn fastrandn(n: u32) -> u32 {
    if n <= 1 {
        return 0;
    }
    u32() % n
}
