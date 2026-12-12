//! End-to-end test of the tunnel core: two independent `Device`s exchange
//! handshakes and data through two UDP sockets in one process (a "veth pair").
//!
//! On Linux/Android the TUN device is /dev/net/tun. When it is not available
//! (CI sandboxes), the test falls back to a socketpair-backed fd, which is the
//! exact same code path the Android app uses with a `ParcelFileDescriptor`.

use awg_tunnel::blake2s;
use awg_tunnel::curve25519;
use awg_tunnel::device::{DeviceHandle, VERSION};
use awg_tunnel::types::NoisePublicKey;
use awg_tunnel::uapi::hex_encode;
use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

struct TunPair {
    /// the device side of the "tun": must stay open for the fd to remain valid.
    #[allow(dead_code)]
    device_end: UnixStream,
    /// fd handed to the device.
    device_fd: RawFd,
    /// the test acts as the kernel: writes packets into the tunnel and reads them back.
    kernel: UnixStream,
}

fn tun_pair() -> std::io::Result<TunPair> {
    let (a, b) = UnixStream::pair()?;
    // `a` is owned by the device (it sets O_NONBLOCK itself); `b` plays the kernel.
    b.set_nonblocking(true)?;
    Ok(TunPair { device_fd: a.as_raw_fd(), device_end: a, kernel: b })
}

fn b64_to_hex(s: &str) -> String {
    // Base64 (std alphabet) -> hex, without external crates.
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        if c == b'=' {
            continue;
        }
        let v = ALPHA.iter().position(|&x| x == c).expect("base64") as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    hex_encode(&out)
}

fn awg_settings_with(private: [u8; 32], port: u16, peer: [u8; 32], endpoint: &str, extra: &str) -> String {
    // `extra` holds device-level keys, which must precede `public_key`.
    format!(
        "private_key={}\n\
         listen_port={}\n\
         jc=4\n\
         jmin=40\n\
         jmax=120\n\
         s1=32\n\
         s2=24\n\
         s3=16\n\
         s4=8\n\
         h1=100000-200000\n\
         h2=300000-400000\n\
         h3=500000-600000\n\
         h4=700000-800000\n\
         i1=<b 0xdeadbeef><r 8>\n\
         random_trailers=on\n\
         replace_peers=true\n\
         public_key={}\n\
         allowed_ip=0.0.0.0/0\n\
         allowed_ip=::/0\n\
         endpoint={}\n\
         persistent_keepalive_interval=25\n",
        hex_encode(&private),
        port,
        hex_encode(&peer),
        endpoint
    )
    .replacen("replace_peers=true", &format!("{extra}replace_peers=true"), 1)
}

fn awg_settings(private: [u8; 32], port: u16, peer: [u8; 32], endpoint: &str) -> String {
    awg_settings_with(private, port, peer, endpoint, "")
}

fn ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64; // ttl
    p[9] = 17; // udp
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..].copy_from_slice(payload);
    p
}

#[allow(dead_code)]
fn wait_for<F: FnMut() -> bool>(mut f: F, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    f()
}

#[test]
fn two_devices_talk() {
    let a_priv = curve25519::clamp([11u8; 32]);
    let b_priv = curve25519::clamp([22u8; 32]);
    let a_pub = curve25519::public_key(a_priv);
    let b_pub = curve25519::public_key(b_priv);

    // 1) Devices start pointing at placeholder endpoints (port 9 is closed).
    let tun_a = tun_pair().expect("tun pair A");
    let tun_b = tun_pair().expect("tun pair B");
    let dev_a = DeviceHandle::new(
        tun_a.device_fd,
        "tunA",
        &awg_settings(a_priv, 0, b_pub, "127.0.0.1:9"),
    );
    let dev_b = DeviceHandle::new(
        tun_b.device_fd,
        "tunB",
        &awg_settings(b_priv, 0, a_pub, "127.0.0.1:9"),
    );
    let (dev_a, dev_b) = match (dev_a, dev_b) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => panic!("device creation failed: {:?} / {:?}", a.err(), b.err()),
    };
    let port_a = dev_a.device.listen_port();
    let port_b = dev_b.device.listen_port();
    assert!(port_a != 0 && port_b != 0, "listening ports must be assigned");

    // 2) Point each side at the other's real port.
    dev_a
        .device
        .set_peer_endpoint(&NoisePublicKey(b_pub), format!("127.0.0.1:{port_b}").parse().unwrap())
        .unwrap();
    dev_b
        .device
        .set_peer_endpoint(&NoisePublicKey(a_pub), format!("127.0.0.1:{port_a}").parse().unwrap())
        .unwrap();

    // 3) Inject a packet into tunnel A towards 10.0.0.2 (routed to peer B).
    let pkt = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"hello from A");
    write_tun(&tun_a, &pkt);

    // 4) B must receive the plaintext packet on its tun side.
    let mut buf = vec![0u8; 2048];
    let received = wait_read(&tun_b, &mut buf, Duration::from_secs(5));
    assert!(received > 0, "B did not receive the packet");
    assert_eq!(&buf[..received], &pkt[..], "packet corrupted in transit");

    // 5) And the reverse direction.
    let pkt2 = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"pong from B");
    write_tun(&tun_b, &pkt2);
    let received = wait_read(&tun_a, &mut buf, Duration::from_secs(5));
    assert!(received > 0, "A did not receive the packet");
    assert_eq!(&buf[..received], &pkt2[..]);

    // 6) Statistics report the handshake and byte counters. The timestamp is
    // written by the receive thread when the response is consumed, so poll for
    // it instead of assuming it is already visible here.
    let deadline = Instant::now() + Duration::from_secs(10);
    let (cfg_a, hs_secs) = loop {
        let dump = dev_a.device.stats();
        let secs: u64 = dump
            .lines()
            .find_map(|l| l.strip_prefix("last_handshake_time_sec="))
            .map(|v| v.trim().parse().unwrap_or(0))
            .unwrap_or(0);
        if secs > 1_600_000_000 || Instant::now() > deadline {
            break (dump, secs);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(cfg_a.contains(&format!("public_key={}", hex_encode(&b_pub))));
    assert!(cfg_a.contains("s1=32"), "uapi dump should reflect the obfuscation: {cfg_a}");
    assert!(cfg_a.contains("rx_bytes="));
    assert!(hs_secs > 1_600_000_000, "handshake timestamp looks wrong");

    // 7) Reconfigure live (rekey knobs + MAC-only change must not break the tunnel).
    let live = format!("public_key={}\npersistent_keepalive_interval=15\n", hex_encode(&b_pub));
    dev_a.device.ipc_set(&live).unwrap();

    // 8) Version string is exported.
    assert!(VERSION.contains("rust"));

    // 9) The uapi dump has the exact Go layout: `errno` is not part of
    //    `IpcGetOperation`, `preshared_key` is always present, and the bool
    //    flags are emitted even when false.
    assert!(!cfg_a.ends_with("\n\n"), "dump must not end with a blank line");
    assert!(cfg_a.contains(&format!("preshared_key={}\n", "00".repeat(32))));
    assert!(cfg_a.contains("random_trailers=1\n"));
    assert!(cfg_a.contains("disable_cookies=0\n"));
    assert!(cfg_a.contains("protocol_version=1\n"));
    assert!(cfg_a.contains("allowed_ip=0.0.0.0/0\n"));
    assert!(cfg_a.contains("persistent_keepalive_interval=25\n") || cfg_a.contains("persistent_keepalive_interval=15\n"));
    assert!(!cfg_a.contains("errno"), "errno belongs to the IPC framing, not the dump");

    drop(dev_a);
    drop(dev_b);
}

/// Keepalives are `RejectAfterMessages`-free empty transport packets: the
/// receiver must treat them as a valid tail (endpoint refresh + timers), not as
/// a decryption failure, and must not write anything to the tun.
#[test]
fn keepalive_refreshes_endpoint_and_timers() {
    let a_priv = curve25519::clamp([33u8; 32]);
    let b_priv = curve25519::clamp([44u8; 32]);
    let a_pub = curve25519::public_key(a_priv);
    let b_pub = curve25519::public_key(b_priv);

    let tun_a = tun_pair().expect("tun pair A");
    let tun_b = tun_pair().expect("tun pair B");
    let dev_a = DeviceHandle::new(tun_a.device_fd, "tunA", &awg_settings(a_priv, 0, b_pub, "127.0.0.1:9")).unwrap();
    let dev_b = DeviceHandle::new(tun_b.device_fd, "tunB", &awg_settings(b_priv, 0, a_pub, "127.0.0.1:9")).unwrap();
    let port_a = dev_a.device.listen_port();
    let port_b = dev_b.device.listen_port();
    dev_a.device.set_peer_endpoint(&NoisePublicKey(b_pub), format!("127.0.0.1:{port_b}").parse().unwrap()).unwrap();
    dev_b.device.set_peer_endpoint(&NoisePublicKey(a_pub), format!("127.0.0.1:{port_a}").parse().unwrap()).unwrap();

    let peer_a = dev_a.device.lookup_peer(&NoisePublicKey(b_pub)).expect("peer B on A");
    let peer_b = dev_b.device.lookup_peer(&NoisePublicKey(a_pub)).expect("peer A on B");

    // Bring the session up with one data packet.
    let pkt = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"kick");
    write_tun(&tun_a, &pkt);
    let mut buf = vec![0u8; 2048];
    assert!(wait_read(&tun_b, &mut buf, Duration::from_secs(5)) > 0, "kick packet not delivered");
    assert!(wait_for(
        || peer_b.keypairs.lock().unwrap().current().is_some(),
        Duration::from_secs(5)
    ));

    let rx_before = peer_b.rx_bytes.load(std::sync::atomic::Ordering::Relaxed);
    let hs_before = peer_b.last_handshake_nano.load(std::sync::atomic::Ordering::Relaxed);

    // A real keepalive: empty plaintext, sealed under the live session.
    awg_tunnel::send::send_keepalive(&peer_a);

    let got = wait_for(
        || peer_b.rx_bytes.load(std::sync::atomic::Ordering::Relaxed) > rx_before,
        Duration::from_secs(5),
    );
    assert!(got, "keepalive did not reach B (empty packets must not be dropped)");
    // Keepalives carry no data, so B must not write to its tun and must not
    // count them as a completed handshake.
    assert_eq!(wait_read(&tun_b, &mut buf, Duration::from_millis(300)), 0, "keepalive leaked into the tun");
    assert_eq!(
        peer_b.last_handshake_nano.load(std::sync::atomic::Ordering::Relaxed),
        hs_before,
        "keepalive must not be treated as a handshake"
    );

    // S4 shift: changing the transport padding mid-session keeps the tunnel
    // usable (RoutineEncryption re-offsets the header inside the buffer).
    // `s4` is a device-level key, so it must precede any `public_key` section.
    dev_a.device.ipc_set("s4=11").unwrap();
    dev_b.device.ipc_set("s4=11").unwrap();

    let pkt2 = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"after s4 change");
    write_tun(&tun_a, &pkt2);
    let n = wait_read(&tun_b, &mut buf, Duration::from_secs(5));
    assert_eq!(n, pkt2.len(), "packet lost after S4 change");
    assert_eq!(&buf[..n], &pkt2[..], "packet corrupted after S4 change");

    drop(dev_a);
    drop(dev_b);
}

/// "Режим TCP-over-UDP" is the safe direction: the applications' TCP rides in
/// the tunnel's UDP datagrams, so the switch must be accepted, reported, and
/// leave the (already-UDP) transport untouched.
#[test]
fn tcp_over_udp_switch_keeps_datagram_transport() {
    let a_priv = curve25519::clamp([77u8; 32]);
    let b_priv = curve25519::clamp([88u8; 32]);
    let a_pub = curve25519::public_key(a_priv);
    let b_pub = curve25519::public_key(b_priv);

    let tun_a = tun_pair().expect("tun pair A");
    let tun_b = tun_pair().expect("tun pair B");
    let dev_a = DeviceHandle::new(
        tun_a.device_fd,
        "tunA",
        &awg_settings_with(a_priv, 0, b_pub, "127.0.0.1:9", "tcp_over_udp=on\n"),
    )
    .expect("device A");
    let dev_b = DeviceHandle::new(
        tun_b.device_fd,
        "tunB",
        &awg_settings_with(b_priv, 0, a_pub, "127.0.0.1:9", "tcp_over_udp=on\n"),
    )
    .expect("device B");

    // The switch must not change the wire format.
    assert_eq!(dev_a.device.transport_mode(), awg_tunnel::transport::TransportMode::Udp);

    let port_a = dev_a.device.listen_port();
    let port_b = dev_b.device.listen_port();
    dev_a
        .device
        .set_peer_endpoint(&NoisePublicKey(b_pub), format!("127.0.0.1:{port_b}").parse().unwrap())
        .unwrap();
    dev_b
        .device
        .set_peer_endpoint(&NoisePublicKey(a_pub), format!("127.0.0.1:{port_a}").parse().unwrap())
        .unwrap();

    // A TCP segment (IPv4 proto 6) inside the tunnel, which is what this mode
    // is named after.
    let mut tcp = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"GET / HTTP/1.1\r\n\r\n");
    tcp[9] = 6;
    write_tun(&tun_a, &tcp);
    let mut buf = vec![0u8; 2048];
    let n = wait_read(&tun_b, &mut buf, Duration::from_secs(5));
    assert_eq!(n, tcp.len(), "TCP segment did not reach B");
    assert_eq!(&buf[..n], &tcp[..], "TCP segment corrupted in transit");

    let dump = dev_a.device.stats();
    assert!(dump.contains("transport_mode=udp\n"), "dump: {dump}");
    assert!(dump.contains("tcp_over_udp=1\n"), "dump should report the switch: {dump}");

    drop(dev_a);
    drop(dev_b);
}

/// "Режим UDP-over-TCP": the datagrams travel inside framed TCP streams and both
/// ends must still handshake and carry IP packets. Also checks that the two
/// switch keys are validated (they are opposites).
#[test]
fn udp_over_tcp_carries_the_tunnel() {
    let a_priv = curve25519::clamp([55u8; 32]);
    let b_priv = curve25519::clamp([66u8; 32]);
    let a_pub = curve25519::public_key(a_priv);
    let b_pub = curve25519::public_key(b_priv);

    let tun_a = tun_pair().expect("tun pair A");
    let tun_b = tun_pair().expect("tun pair B");
    // Both terminals are started on TCP, with the endpoint left as a
    // placeholder until the real listen ports are known.
    let dev_a = DeviceHandle::new(
        tun_a.device_fd,
        "tunA",
        &awg_settings_with(a_priv, 0, b_pub, "127.0.0.1:9", "udp_over_tcp=on\n"),
    )
    .expect("device A");
    let dev_b = DeviceHandle::new(
        tun_b.device_fd,
        "tunB",
        &awg_settings_with(b_priv, 0, a_pub, "127.0.0.1:9", "udp_over_tcp=on\n"),
    )
    .expect("device B");

    let port_a = dev_a.device.listen_port();
    let port_b = dev_b.device.listen_port();
    assert!(port_a != 0 && port_b != 0, "TCP transport must be listening");
    assert_eq!(
        dev_a.device.transport_mode(),
        awg_tunnel::transport::TransportMode::Tcp,
        "the config switch must select the TCP transport"
    );

    dev_a
        .device
        .set_peer_endpoint(&NoisePublicKey(b_pub), format!("127.0.0.1:{port_b}").parse().unwrap())
        .unwrap();
    dev_b
        .device
        .set_peer_endpoint(&NoisePublicKey(a_pub), format!("127.0.0.1:{port_a}").parse().unwrap())
        .unwrap();

    // A -> B over TCP.
    let pkt = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"hello over tcp");
    write_tun(&tun_a, &pkt);
    let mut buf = vec![0u8; 2048];
    let n = wait_read(&tun_b, &mut buf, Duration::from_secs(10));
    assert_eq!(n, pkt.len(), "A->B failed over the TCP transport");
    assert_eq!(&buf[..n], &pkt[..], "A->B packet corrupted over TCP");

    // B -> A over the same link (the server accepts, the client dialled once).
    let pkt2 = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"pong over tcp");
    write_tun(&tun_b, &pkt2);
    let n = wait_read(&tun_a, &mut buf, Duration::from_secs(10));
    assert_eq!(n, pkt2.len(), "B->A failed over the TCP transport");
    assert_eq!(&buf[..n], &pkt2[..], "B->A packet corrupted over TCP");

    // The uapi dump must report the mode it is actually using.
    let dump = dev_a.device.stats();
    assert!(dump.contains("transport_mode=tcp\n"), "dump should report tcp: {dump}");
    assert!(dump.contains("udp_over_tcp=1\n"), "dump should report the switch");

    // Both switches at once is a configuration error, not a silent choice.
    let err = dev_a
        .device
        .ipc_set("udp_over_tcp=on\ntcp_over_udp=on")
        .expect_err("contradictory switches must be rejected");
    assert!(err.contains("mutually exclusive"), "unexpected error: {err}");

    drop(dev_a);
    drop(dev_b);
}

fn write_tun(tun: &TunPair, packet: &[u8]) {
    // `tun.kernel` is the peer end of the socketpair; writing to it feeds the
    // device reader.
    (&tun.kernel).write_all(packet).expect("write into tun");
}

fn wait_read(tun: &TunPair, buf: &mut [u8], timeout: Duration) -> usize {
    let start = Instant::now();
    loop {
        let mut s = &tun.kernel;
        match s.read(buf) {
            Ok(n) => return n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() > timeout {
                    return 0;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return 0,
        }
    }
}

#[test]
fn blake2s_reexport_is_public() {
    // Guards against accidental API moves in the crypto module.
    assert_eq!(
        blake2s::blake2s256(b"abc")[..4],
        [0x50, 0x8c, 0x5e, 0x8c]
    );
}

#[allow(dead_code)]
fn unused_b64() {
    let _ = b64_to_hex("AAAA");
}
