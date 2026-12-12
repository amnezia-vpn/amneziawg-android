//! Optional transport wrappers around the WireGuard datagram stream.
//!
//! The tunnel core speaks UDP datagrams (`Bind`). Two configuration switches
//! change how those datagrams reach the peer:
//!
//! | switch            | on the wire                                   |
//! |-------------------|-----------------------------------------------|
//! | `TransportMode::Udp`  | the datagrams themselves (default, RFC-compatible) |
//! | `TransportMode::Tcp`  | a length-prefixed stream inside a TCP connection |
//!
//! `Tcp` is what the settings screen calls "UDP-over-TCP": the tunnel's UDP
//! payload is carried by a reliable, ordered TCP byte stream. That is the mode
//! that needs a warning label, because nesting a reliable transport under an
//! unreliable payload reintroduces head-of-line blocking and the classic
//! TCP-over-TCP retransmission loop. `TCP_NODELAY` is set on every accepted and
//! dialled socket so Nagle's algorithm cannot add its own delay on top of that.
//!
//! The other switch ("TCP-over-UDP") is the ordinary, safe direction — TCP from
//! the applications rides inside the tunnel's UDP datagrams — and therefore
//! needs no on-wire change at all: it is simply the default transport. The knob
//! exists so the two modes can be presented as a choice, and enabling it is
//! checked against `Tcp` (the two are mutually exclusive).
//!
//! Framing (both directions of the TCP stream):
//!
//! ```text
//! 0        4                                    4+len
//! +--------+------------------------------------+
//! | len u32| datagram (len bytes)               |
//! +--------+------------------------------------+
//! ```
//!
//! `len` is big endian and bounded by [`MAX_TCP_PAYLOAD`]; a longer prefix is
//! treated as a corrupt stream and the connection is dropped.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::bind::UdpSock;

/// Largest datagram we are willing to frame. `MAX_SEGMENT_SIZE` is 65535 and a
/// transport packet adds a 16 byte header plus the Poly1305 tag, so anything
/// beyond this is a corrupt or hostile stream.
pub const MAX_TCP_PAYLOAD: usize = 1 << 17;

/// `4 + MAX_TCP_PAYLOAD` is what we are ready to buffer for one frame.
const READ_BUF: usize = MAX_TCP_PAYLOAD + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportMode {
    /// Datagrams on the wire (default; what every WireGuard peer expects).
    Udp,
    /// Datagrams framed inside one TCP connection per peer.
    Tcp,
}

impl TransportMode {
    pub fn as_uapi(self) -> &'static str {
        match self {
            TransportMode::Udp => "udp",
            TransportMode::Tcp => "tcp",
        }
    }

    pub fn parse(value: &str) -> Result<TransportMode, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "udp" | "0" | "off" | "false" => Ok(TransportMode::Udp),
            "tcp" | "1" | "on" | "true" => Ok(TransportMode::Tcp),
            other => Err(format!("invalid transport mode: {other}")),
        }
    }
}

/// Per-device transport settings (`[Interface]` keys `TransportMode`,
/// `TcpOverUdp` and `UdpOverTcp` all land here).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportConfig {
    pub mode: TransportModeConfig,
    /// "Режим TCP-over-UDP" — the safe direction, no wire change.
    pub tcp_over_udp: bool,
    /// "Режим UDP-over-TCP" — frames in TCP, with `TCP_NODELAY`.
    pub udp_over_tcp: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportModeConfig {
    #[default]
    Udp,
    Tcp,
}

impl TransportConfig {
    /// Resolve the switches into the effective mode. The explicit mode wins;
    /// otherwise `UdpOverTcp` selects TCP and everything else is plain UDP.
    pub fn mode(&self) -> TransportMode {
        match self.mode {
            TransportModeConfig::Tcp => TransportMode::Tcp,
            TransportModeConfig::Udp if self.udp_over_tcp => TransportMode::Tcp,
            TransportModeConfig::Udp => TransportMode::Udp,
        }
    }

    /// The two switches are opposites, so turning both on is a configuration
    /// error rather than something to silently resolve.
    pub fn validate(&self) -> Result<(), String> {
        if self.tcp_over_udp && self.udp_over_tcp {
            return Err("tcp_over_udp and udp_over_tcp are mutually exclusive".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// stream helpers
// ---------------------------------------------------------------------------

/// Disable Nagle's algorithm on *both* ends of a link.
///
/// This is the whole point of the "UDP-over-TCP" warning: without it the kernel
/// coalesces our small frames and every datagram waits for an ACK before the
/// next one leaves, which turns a 14 ms path into a 40+ ms one and makes the
/// tunnel useless for anything latency-sensitive.
fn set_nodelay(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    debug_assert!(stream.nodelay()?);
    Ok(())
}

/// One established framed stream: a reader thread feeds received datagrams into
/// `on_datagram`, `send` writes frames.
pub struct TcpLink {
    /// Read half. Only the reader thread touches it.
    reader: Mutex<TcpStream>,
    /// Write half. Kept separate from the read half: the reader thread parks in
    /// `read` for up to the read timeout, and a sender must never wait for that.
    writer: Mutex<TcpStream>,
    peer: SocketAddr,
    pub last_activity: Mutex<Instant>,
    pub frames_sent: AtomicU64,
    pub frames_received: AtomicU64,
    closed: AtomicBool,
    /// Bytes of a frame that were read but do not form a whole frame yet.
    ///
    /// `read` hands whatever the kernel has; a frame can arrive split across
    /// several segments. Those bytes have to survive until the rest arrives,
    /// otherwise the stream desynchronises and the link is dropped.
    partial: Mutex<Vec<u8>>,
}

impl TcpLink {
    fn new(stream: TcpStream, peer: SocketAddr) -> std::io::Result<Arc<TcpLink>> {
        set_nodelay(&stream)?;
        stream.set_nonblocking(false)?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let writer = stream.try_clone()?;
        Ok(Arc::new(TcpLink {
            reader: Mutex::new(stream),
            writer: Mutex::new(writer),
            peer,
            last_activity: Mutex::new(Instant::now()),
            frames_sent: AtomicU64::new(0),
            frames_received: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            partial: Mutex::new(Vec::new()),
        }))
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn send(&self, payload: &[u8]) -> std::io::Result<()> {
        if payload.len() > MAX_TCP_PAYLOAD {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"));
        }
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        let mut stream = self.writer.lock().unwrap();
        // `TCP_NODELAY` is already set, so this goes out as one write.
        stream.write_all(&frame)?;
        self.frames_sent.fetch_add(1, Ordering::Relaxed);
        *self.last_activity.lock().unwrap() = Instant::now();
        Ok(())
    }

    #[cfg(test)]
    fn read_frame_inner(&self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        self.read_frame(buf)
    }

    /// Read one frame, or `Ok(Some(0))` when nothing complete arrived before the
    /// read timeout.
    ///
    /// The stream is a byte stream, not a message stream: a single `read` can
    /// return half a header or half a payload. Whatever was read is kept in
    /// `partial` and the next call resumes from there, so a timeout never eats
    /// bytes and never desynchronises the framing.
    fn read_frame(&self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        let mut partial = self.partial.lock().unwrap();
        let mut stream = self.reader.lock().unwrap();
        loop {
            // Try to assemble a whole frame from what is already buffered.
            if partial.len() >= 4 {
                let len = u32::from_be_bytes([partial[0], partial[1], partial[2], partial[3]]) as usize;
                if len == 0 || len > MAX_TCP_PAYLOAD {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame length"));
                }
                if len > buf.len() {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame larger than buffer"));
                }
                if partial.len() >= 4 + len {
                    buf[..len].copy_from_slice(&partial[4..4 + len]);
                    partial.drain(..4 + len);
                    self.frames_received.fetch_add(1, Ordering::Relaxed);
                    *self.last_activity.lock().unwrap() = Instant::now();
                    return Ok(Some(len));
                }
            }
            // Need more bytes. Read only what the current frame can still need:
            // once the 4-byte prefix is in, the rest is `len` minus what we have.
            let need = if partial.len() >= 4 {
                let len = u32::from_be_bytes([partial[0], partial[1], partial[2], partial[3]]) as usize;
                if len == 0 || len > MAX_TCP_PAYLOAD {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame length"));
                }
                (4 + len).saturating_sub(partial.len())
            } else {
                4 - partial.len()
            };
            let mut chunk = vec![0u8; need];
            match stream.read(&mut chunk) {
                Ok(0) => return Ok(None),
                Ok(n) => partial.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    // Keep what we have; the caller retries on the next loop.
                    return Ok(Some(0));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.writer.lock().unwrap().shutdown(std::net::Shutdown::Both);
        let _ = self.reader.lock().unwrap().shutdown(std::net::Shutdown::Both);
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// the bind replacement
// ---------------------------------------------------------------------------

/// Owns every TCP link of a device plus the listener.
pub struct TcpTransport {
    pub listener: Mutex<Option<TcpListener>>,
    pub links: Mutex<HashMap<SocketAddr, Arc<TcpLink>>>,
    pub port: u16,
    /// Wakeup descriptor so `wait_readable`-style loops can park.
    wake: Mutex<Option<UdpSock>>,
}

impl TcpTransport {
    pub fn open(port: u16) -> std::io::Result<Arc<TcpTransport>> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        listener.set_nonblocking(true)?;
        let actual = listener.local_addr()?.port();
        // A throwaway UDP socket on the same port is only used for `poll()`; it
        // never carries traffic. If the port is taken we simply run without it.
        let wake = UdpSock::open(actual, false).ok();
        Ok(Arc::new(TcpTransport {
            listener: Mutex::new(Some(listener)),
            links: Mutex::new(HashMap::new()),
            port: actual,
            wake: Mutex::new(wake),
        }))
    }

    pub fn set_mark(&self, mark: u32) -> std::io::Result<()> {
        // Best effort: the TCP listener itself has no SO_MARK helper yet, the
        // per-link sockets inherit the process mark on Android.
        let _ = mark;
        Ok(())
    }

    fn wake_fd(&self) -> Option<i32> {
        self.wake.lock().unwrap().as_ref().map(|s| s.raw_fd())
    }

    /// Dial (or reuse) the link for `endpoint`. Blocking, but bounded by the
    /// OS connect timeout; callers are the handshake/data send paths.
    pub fn link_for(&self, endpoint: SocketAddr) -> std::io::Result<Arc<TcpLink>> {
        {
            let links = self.links.lock().unwrap();
            if let Some(link) = links.get(&endpoint) {
                if !link.is_closed() {
                    return Ok(link.clone());
                }
            }
        }
        let stream = TcpStream::connect_timeout(&endpoint, Duration::from_secs(10))?;
        // Set it on the dialling socket before handing it to the link, so even
        // the first handshake frame goes out immediately.
        set_nodelay(&stream)?;
        let link = TcpLink::new(stream, endpoint)?;
        let mut links = self.links.lock().unwrap();
        if let Some(existing) = links.get(&endpoint) {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
        }
        links.insert(endpoint, link.clone());
        Ok(link)
    }

    pub fn send(&self, payload: &[u8], endpoint: SocketAddr) -> std::io::Result<usize> {
        let link = self.link_for(endpoint)?;
        link.send(payload)?;
        Ok(payload.len())
    }

    fn accept_loop(&self, device: Arc<crate::device::Device>) {
        loop {
            if device.is_closed() {
                return;
            }
            let accepted = {
                let guard = self.listener.lock().unwrap();
                match guard.as_ref() {
                    Some(l) => match l.accept() {
                        Ok((stream, addr)) => Some((stream, addr)),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                        Err(_) => None,
                    },
                    None => return,
                }
            };
            match accepted {
                Some((stream, addr)) => match TcpLink::new(stream, addr) {
                    Ok(link) => {
                        device.log_verbosef(&format!("TCP transport: accepted connection from {addr}"));
                        self.links.lock().unwrap().insert(addr, link.clone());
                        let dev = device.clone();
                        let _ = std::thread::Builder::new()
                            .name("awg-tcp-rx".into())
                            .spawn(move || read_loop(link, dev));
                    }
                    Err(e) => device.log_errorf(&format!("TCP transport: cannot set up link: {e}")),
                },
                None => {
                    let _ = std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    /// Spawn the accept thread and the reader threads for already-known links.
    pub fn start(self: &Arc<Self>, device: Arc<crate::device::Device>) {
        let dev = device.clone();
        let me = self.clone();
        let _ = std::thread::Builder::new()
            .name("awg-tcp-listen".into())
            .spawn(move || me.accept_loop(dev));
    }

    pub fn close(&self) {
        if let Some(l) = self.listener.lock().unwrap().take() {
            let _ = l.set_nonblocking(true);
            drop(l);
        }
        for (_, link) in self.links.lock().unwrap().drain() {
            link.close();
        }
        if let Some(wake) = self.wake.lock().unwrap().take() {
            drop(wake);
        }
    }

    pub fn wait_readable(&self, timeout_ms: i32) -> std::io::Result<bool> {
        match self.wake_fd() {
            Some(fd) => crate::bind::wait_readable(fd, timeout_ms),
            None => {
                std::thread::sleep(Duration::from_millis(timeout_ms.max(0) as u64));
                Ok(false)
            }
        }
    }
}

fn read_loop(link: Arc<TcpLink>, device: Arc<crate::device::Device>) {
    let mut buf = vec![0u8; READ_BUF];
    loop {
        if device.is_closed() || link.is_closed() {
            return;
        }
        match link.read_frame(&mut buf) {
            Ok(Some(0)) => continue,
            Ok(Some(n)) => {
                let mut packet = buf[..n].to_vec();
                let from = link.peer();
                crate::receive::receive_incoming_packet(&device, &mut packet, n, from);
            }
            Ok(None) => {
                device.log_verbosef("TCP transport: peer closed the connection");
                link.close();
                return;
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => {
                device.log_errorf(&format!("TCP transport: read failed: {e}"));
                link.close();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_resolution_and_validation() {
        let mut c = TransportConfig::default();
        assert_eq!(c.mode(), TransportMode::Udp);
        c.tcp_over_udp = true;
        assert_eq!(c.mode(), TransportMode::Udp, "TCP-over-UDP needs no wire change");
        assert!(c.validate().is_ok());
        c.udp_over_tcp = true;
        assert!(c.validate().is_err(), "both switches on must be rejected");
        c.tcp_over_udp = false;
        assert_eq!(c.mode(), TransportMode::Tcp);
        assert_eq!(TransportMode::parse("tcp"), Ok(TransportMode::Tcp));
        assert_eq!(TransportMode::parse("on"), Ok(TransportMode::Tcp));
        assert_eq!(TransportMode::parse("udp"), Ok(TransportMode::Udp));
        assert!(TransportMode::parse("sctp").is_err());
    }

    #[test]
    fn nodelay_is_enabled_on_both_ends() {
        // A real pair of transports: the server accepts, the client dials via
        // `link_for`. Both sides must end up with Nagle disabled.
        // `TcpTransport::open` makes the listener non-blocking for the accept
        // loop, so park a plain blocking listener here instead: this test is
        // about `TCP_NODELAY` on both ends, not about the accept loop.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let (stream, peer) = listener.accept().unwrap();
            let link = TcpLink::new(stream, peer).unwrap();
            // Read it back through the link's own socket, after `new` set it.
            let nag = link.reader.lock().unwrap().nodelay().unwrap();
            link.send(b"hello").unwrap();
            std::thread::sleep(Duration::from_millis(300));
            nag
        });

        let client = TcpTransport::open(0).unwrap();
        let link = client.link_for(addr).unwrap();
        let mut buf = vec![0u8; 64];
        // Wait for the greeting frame.
        let mut got = 0;
        for _ in 0..50 {
            match link.read_frame_inner(&mut buf) {
                // `Some(0)` means "nothing complete yet", not "frame of zero
                // bytes": keep waiting instead of asserting on the timeout.
                Ok(Some(0)) | Err(_) => std::thread::sleep(Duration::from_millis(10)),
                Ok(Some(n)) => {
                    got = n;
                    break;
                }
                Ok(None) => panic!("link closed before the greeting"),
            }
        }
        assert_eq!(got, 5, "server greeting must arrive as one frame");
        assert_eq!(&buf[..got], b"hello");
        assert!(handle.join().unwrap(), "accept path must set TCP_NODELAY");
    }

    #[test]
    fn a_frame_split_across_reads_survives_the_timeout() {
        // Regression: `read_frame` used to call `read_exact` on a socket with a
        // read timeout, so a frame that arrived in pieces lost the bytes that
        // had already been read and the whole stream desynchronised. The seeded
        // flake in the loopback test (`A->B failed over the TCP transport`) was
        // exactly this, so a frame delivered in three pieces must still arrive
        // intact and the next frame must still line up.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let write_end = std::net::TcpStream::connect(addr).unwrap();
        let (read_end, _) = listener.accept().unwrap();
        let link = TcpLink::new(read_end, addr).unwrap();

        let payload = b"fragmented frame payload";
        let mut frame = Vec::new();
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);

        // Write the prefix, then a gap longer than the 500 ms read timeout, then
        // the rest, so the reader is forced to time out mid-frame.
        let mut w = &write_end;
        w.write_all(&frame[..2]).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        let mut buf = vec![0u8; 256];
        assert_eq!(link.read_frame(&mut buf).unwrap(), Some(0), "a partial frame must not be reported as complete");
        w.write_all(&frame[2..9]).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(link.read_frame(&mut buf).unwrap(), Some(0), "still incomplete");
        w.write_all(&frame[9..]).unwrap();

        let mut got = 0;
        for _ in 0..50 {
            match link.read_frame(&mut buf).unwrap() {
                Some(0) => std::thread::sleep(Duration::from_millis(10)),
                Some(n) => {
                    got = n;
                    break;
                }
                None => panic!("link closed mid-frame"),
            }
        }
        assert_eq!(got, payload.len(), "the split frame must be reassembled");
        assert_eq!(&buf[..got], payload);

        // And the stream must still be aligned for the frame that follows.
        let next = b"second";
        let mut f2 = Vec::new();
        f2.extend_from_slice(&(next.len() as u32).to_be_bytes());
        f2.extend_from_slice(next);
        w.write_all(&f2).unwrap();
        let mut got2 = 0;
        for _ in 0..50 {
            match link.read_frame(&mut buf).unwrap() {
                Some(0) => std::thread::sleep(Duration::from_millis(10)),
                Some(n) => {
                    got2 = n;
                    break;
                }
                None => panic!("link closed after the split frame"),
            }
        }
        assert_eq!(&buf[..got2], next, "framing must stay aligned after a split frame");
    }

}
