// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::dev_lock::LockReadGuard;
use super::drop_privileges::get_saved_ids;
use super::{AllowedIP, Device, Error, SocketAddr};
use crate::amnezia::Amnezia3Config;
use crate::device::Action;
use crate::serialization::KeyBytes;
use crate::x25519;
use hex::encode as encode_hex;
use libc::*;
use std::fmt::Write as _;
use std::fs::{create_dir, remove_file};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::Ordering;

const SOCK_DIR: &str = "/var/run/wireguard/";

fn create_sock_dir() {
    let _ = create_dir(SOCK_DIR); // Create the directory if it does not exist

    if let Ok((saved_uid, saved_gid)) = get_saved_ids() {
        unsafe {
            let c_path = std::ffi::CString::new(SOCK_DIR).unwrap();
            // The directory is under the root user, but we want to be able to
            // delete the files there when we exit, so we need to change the owner
            chown(
                c_path.as_bytes_with_nul().as_ptr() as _,
                saved_uid,
                saved_gid,
            );
        }
    }
}

impl Device {
    /// Register the api handler for this Device. The api handler receives stream connections on a Unix socket
    /// with a known path: /var/run/wireguard/{tun_name}.sock.
    pub fn register_api_handler(&mut self) -> Result<(), Error> {
        // Android reaches the configuration through the JNI `apply_uapi` path;
        // `/var/run/wireguard` does not exist there and an app cannot create
        // it, so the listener is skipped when the embedder asks for that.
        if self.config.skip_api_socket {
            return Ok(());
        }

        let path = format!("{}/{}.sock", SOCK_DIR, self.iface.name()?);

        create_sock_dir();

        let _ = remove_file(&path); // Attempt to remove the socket if already exists

        let api_listener = UnixListener::bind(&path).map_err(Error::ApiSocket)?; // Bind a new socket to the path

        self.cleanup_paths.push(path.clone());

        self.queue.new_event(
            api_listener.as_raw_fd(),
            Box::new(move |d, _| {
                // This is the closure that listens on the api unix socket
                let (api_conn, _) = match api_listener.accept() {
                    Ok(conn) => conn,
                    _ => return Action::Continue,
                };

                let mut reader = BufReader::new(&api_conn);
                let mut writer = BufWriter::new(&api_conn);
                let mut cmd = String::new();
                if reader.read_line(&mut cmd).is_ok() {
                    cmd.pop(); // pop the new line character
                    let status = match cmd.as_ref() {
                        // Only two commands are legal according to the protocol, get=1 and set=1.
                        "get=1" => api_get(&mut writer, d),
                        "set=1" => api_set(&mut reader, d),
                        _ => EIO,
                    };
                    // The protocol requires to return an error code as the response, or zero on success
                    writeln!(writer, "errno={}\n", status).ok();
                }
                Action::Continue // Indicates the worker thread should continue as normal
            }),
        )?;

        self.register_monitor(path)?;
        self.register_api_signal_handlers()
    }

    pub fn register_api_fd(&mut self, fd: i32) -> Result<(), Error> {
        let io_file = unsafe { UnixStream::from_raw_fd(fd) };

        self.queue.new_event(
            io_file.as_raw_fd(),
            Box::new(move |d, _| {
                // This is the closure that listens on the api file descriptor

                let mut reader = BufReader::new(&io_file);
                let mut writer = BufWriter::new(&io_file);
                let mut cmd = String::new();
                if reader.read_line(&mut cmd).is_ok() {
                    cmd.pop(); // pop the new line character
                    let status = match cmd.as_ref() {
                        // Only two commands are legal according to the protocol, get=1 and set=1.
                        "get=1" => api_get(&mut writer, d),
                        "set=1" => api_set(&mut reader, d),
                        _ => EIO,
                    };
                    // The protocol requires to return an error code as the response, or zero on success
                    writeln!(writer, "errno={}\n", status).ok();
                } else {
                    // The remote side is likely closed; we should trigger an exit.
                    d.trigger_exit();
                    return Action::Exit;
                }

                Action::Continue // Indicates the worker thread should continue as normal
            }),
        )?;

        Ok(())
    }

    fn register_monitor(&self, path: String) -> Result<(), Error> {
        self.queue.new_periodic_event(
            Box::new(move |d, _| {
                // This is not a very nice hack to detect if the control socket was removed
                // and exiting nicely as a result. We check every 3 seconds in a loop if the
                // file was deleted by stating it.
                // The problem is that on linux inotify can be used quite beautifully to detect
                // deletion, and kqueue EVFILT_VNODE can be used for the same purpose, but that
                // will require introducing new events, for no measurable benefit.
                // TODO: Could this be an issue if we restart the service too quickly?
                let path = std::path::Path::new(&path);
                if !path.exists() {
                    d.trigger_exit();
                    return Action::Exit;
                }

                // Periodically read the mtu of the interface in case it changes
                if let Ok(mtu) = d.iface.mtu() {
                    d.mtu.store(mtu, Ordering::Relaxed);
                }

                Action::Continue
            }),
            std::time::Duration::from_millis(1000),
        )?;

        Ok(())
    }

    fn register_api_signal_handlers(&self) -> Result<(), Error> {
        self.queue
            .new_signal_event(SIGINT, Box::new(move |_, _| Action::Exit))?;

        self.queue
            .new_signal_event(SIGTERM, Box::new(move |_, _| Action::Exit))?;

        Ok(())
    }
}

#[allow(unused_must_use)]
fn api_get(writer: &mut BufWriter<&UnixStream>, d: &Device) -> i32 {
    // get command requires an empty line, but there is no reason to be religious about it
    if let Some(ref k) = d.key_pair {
        writeln!(writer, "own_public_key={}", encode_hex(k.1.as_bytes()));
    }

    if d.listen_port != 0 {
        writeln!(writer, "listen_port={}", d.listen_port);
    }

    if let Some(fwmark) = d.fwmark {
        writeln!(writer, "fwmark={}", fwmark);
    }

    // Empty for a standard WireGuard device, so `get=1` is unchanged there.
    write!(writer, "{}", d.amnezia.to_uapi_block());

    for (k, p) in d.peers.iter() {
        let p = p.lock();
        writeln!(writer, "public_key={}", encode_hex(k.as_bytes()));

        if let Some(ref key) = p.preshared_key() {
            writeln!(writer, "preshared_key={}", encode_hex(key));
        }

        // Report the configured AWG 3.0 range rather than the single interval
        // that happens to be armed, so `showconf` round-trips.
        if let Some(range) = p.keepalive_range() {
            writeln!(writer, "persistent_keepalive_interval={}", range);
        } else if let Some(keepalive) = p.persistent_keepalive() {
            writeln!(writer, "persistent_keepalive_interval={}", keepalive);
        }

        if let Some(ref addr) = p.endpoint().addr {
            writeln!(writer, "endpoint={}", addr);
        }

        for (ip, cidr) in p.allowed_ips() {
            writeln!(writer, "allowed_ip={}/{}", ip, cidr);
        }

        if let Some(time) = p.time_since_last_handshake() {
            writeln!(writer, "last_handshake_time_sec={}", time.as_secs());
            writeln!(writer, "last_handshake_time_nsec={}", time.subsec_nanos());
        }

        let (_, tx_bytes, rx_bytes, ..) = p.tunnel.stats();

        writeln!(writer, "rx_bytes={}", rx_bytes);
        writeln!(writer, "tx_bytes={}", tx_bytes);
    }
    0
}

/// Is this an interface-level AmneziaWG key?
///
/// The names match `Amnezia3Config::parse`, which does the actual parsing;
/// this only decides which lines to route there. `persistent_keepalive_interval`
/// is deliberately absent: it is a peer key upstream and stays one here.
fn is_amnezia_interface_key(key: &str) -> bool {
    matches!(
        key,
        "jc" | "jmin"
            | "jmax"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "i1"
            | "i2"
            | "i3"
            | "i4"
            | "i5"
            | "header_protection_key"
            | "content_padding_addition"
            | "rekey_after_time"
            | "rekey_timeout"
            | "reject_after_time"
            | "keepalive_timeout"
            | "max_handshake_attempts"
            | "random_trailers"
            | "disable_cookies"
            // Android-only transport switches from the AmneziaWG GUI. They are
            // emitted unconditionally by its config serializer, so accepting
            // and ignoring them is what keeps every GUI-generated config
            // loadable; this implementation always runs plain UDP.
            | "tcp_over_udp"
            | "udp_over_tcp"
    )
}

/// Apply the AmneziaWG lines collected from the interface section.
///
/// Incremental, like the rest of the UAPI and like amneziawg-go's
/// `ipcSetDevice`, which seeds itself from the live device (`fromDevice`),
/// overlays the keys present in this operation, and merges the result back
/// (`mergeWithDevice`). A key absent from the block keeps its current value, so
/// `awg set <if> jc 5` changes the junk count and nothing else.
///
/// The overlay is done by re-serializing the current configuration and
/// appending the new lines: `Amnezia3Config::parse` applies lines in order, so
/// later ones win, and the merged block is then validated as a whole. That
/// keeps the cross-field rules (non-overlapping header ranges, S1-S4 >= 12
/// under header protection) atomic — a rejected config leaves the device
/// untouched.
fn apply_amnezia_block(device: &mut Device, block: &str) -> i32 {
    if block.is_empty() {
        return 0;
    }

    let mut merged = device.amnezia.to_uapi_block();
    merged.push_str(block);

    match Amnezia3Config::parse(&merged) {
        Ok(config) => {
            device.set_amnezia_config(config);
            0
        }
        Err(e) => {
            tracing::error!(message = "Invalid AmneziaWG configuration", error = ?e);
            EINVAL
        }
    }
}


impl Device {
    /// Apply a complete UAPI `set=1` body to a live device.
    ///
    /// The socket path serves the same keys through `api_set`; this entry point
    /// exists for embedders (the Android JNI layer) that own the `Device`
    /// directly and already hold the text. Parsing is not duplicated: the body
    /// is replayed through `api_set` over an in-process socket pair, so both
    /// paths accept exactly the same input.
    pub fn apply_uapi(&mut self, body: &str) -> i32 {
        let mut text = body.to_owned();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n'); // the blank line terminates the operation

        // `api_set_body` only needs something to read lines from, so a cursor
        // over the text avoids a socket pair (and the thread to feed it).
        let mut reader = BufReader::new(std::io::Cursor::new(text));
        api_set_body(&mut reader, self)
    }

    /// The UDP socket fds, so an embedder can `protect()` them under Android.
    pub fn socket_fds(&self) -> (i32, i32) {
        use std::os::unix::io::AsRawFd;
        (
            self.udp4.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
            self.udp6.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
        )
    }

    /// The port the UDP sockets are bound to.
    pub fn listen_port(&self) -> u16 {
        self.listen_port
    }
}

fn api_set<R: std::io::Read>(reader: &mut BufReader<R>, d: &mut LockReadGuard<Device>) -> i32 {
    d.try_writeable(
        |device| device.trigger_yield(),
        |device| {
            device.cancel_yield();
            api_set_body(reader, device)
        },
    )
    .unwrap_or(EIO)
}

/// The body of a `set=1` operation, with the device unlocked for writing.
///
/// The reader is generic over `Read` rather than `BufRead` so that both the
/// socket handler and `apply_uapi`'s in-memory cursor fit; `BufReader` itself
/// supplies the buffering.
fn api_set_body<R: std::io::Read>(reader: &mut BufReader<R>, device: &mut Device) -> i32 {
            let mut cmd = String::new();
            // AmneziaWG keys are collected and applied as one block; see
            // `apply_amnezia_block`.
            let mut amnezia_block = String::new();

            // `read_line` reports `Ok(0)` at end of stream, so the loop has to
            // look at the count: an unguarded `is_ok()` would stop silently and
            // report success (or, here, never apply the queued AmneziaWG
            // block) when the input is a cursor rather than a live socket.
            loop {
                cmd.clear();
                let read = match reader.read_line(&mut cmd) {
                    Ok(n) => n,
                    Err(_) => return EIO,
                };
                if read == 0 {
                    // End of stream is also a section boundary.
                    let status = apply_amnezia_block(device, &amnezia_block);
                    return status;
                }
                cmd.pop(); // remove newline if any
                if cmd.is_empty() {
                    return apply_amnezia_block(device, &amnezia_block); // Done
                }
                {
                    let parsed_cmd: Vec<&str> = cmd.splitn(2, '=').collect();
                    if parsed_cmd.len() != 2 {
                        return EPROTO;
                    }

                    let (key, val) = (parsed_cmd[0], parsed_cmd[1]);

                    if is_amnezia_interface_key(key) {
                        let _ = writeln!(amnezia_block, "{}={}", key, val);
                        cmd.clear();
                        continue;
                    }

                    match key {
                        "private_key" => match val.parse::<KeyBytes>() {
                            Ok(key_bytes) => {
                                device.set_key(x25519::StaticSecret::from(key_bytes.0))
                            }
                            Err(_) => return EINVAL,
                        },
                        "listen_port" => match val.parse::<u16>() {
                            Ok(port) => match device.open_listen_socket(port) {
                                Ok(()) => {}
                                Err(_) => return EADDRINUSE,
                            },
                            Err(_) => return EINVAL,
                        },
                        #[cfg(any(
                            target_os = "android",
                            target_os = "fuchsia",
                            target_os = "linux"
                        ))]
                        "fwmark" => match val.parse::<u32>() {
                            Ok(mark) => match device.set_fwmark(mark) {
                                Ok(()) => {}
                                Err(_) => return EADDRINUSE,
                            },
                            Err(_) => return EINVAL,
                        },
                        "replace_peers" => match val.parse::<bool>() {
                            Ok(true) => device.clear_peers(),
                            Ok(false) => {}
                            Err(_) => return EINVAL,
                        },
                        "public_key" => match val.parse::<KeyBytes>() {
                            // Indicates a new peer section. The interface
                            // section is over, so the AmneziaWG config must be
                            // applied before any peer is built from it.
                            Ok(key_bytes) => {
                                let status = apply_amnezia_block(device, &amnezia_block);
                                if status != 0 {
                                    return status;
                                }
                                return api_set_peer(
                                    reader,
                                    device,
                                    x25519::PublicKey::from(key_bytes.0),
                                );
                            }
                            Err(_) => return EINVAL,
                        },
                        _ => return EINVAL,
                    }
                }
                cmd.clear();
            }

            // Every iteration either continues or returns, so the loop is
            // only left through one of the `return`s above.
}

fn api_set_peer<R: std::io::Read>(
    reader: &mut BufReader<R>,
    d: &mut Device,
    pub_key: x25519::PublicKey,
) -> i32 {
    let mut cmd = String::new();

    let mut remove = false;
    let mut replace_ips = false;
    let mut endpoint = None;
    let mut keepalive = None;
    let mut keepalive_range = None;
    let mut public_key = pub_key;
    let mut preshared_key = None;
    let mut allowed_ips: Vec<AllowedIP> = vec![];
    // See `api_set_body`: stop on the count, not on `is_ok()`, so a cursor
    // behaves like a socket that closes after the last line.
    loop {
        cmd.clear();
        let read = match reader.read_line(&mut cmd) {
            Ok(n) => n,
            Err(_) => return EIO,
        };
        if read == 0 {
            d.update_peer(
                public_key,
                remove,
                replace_ips,
                endpoint,
                allowed_ips.as_slice(),
                keepalive,
                keepalive_range,
                preshared_key,
            );
            return 0;
        }
        cmd.pop(); // remove newline if any
        if cmd.is_empty() {
            d.update_peer(
                public_key,
                remove,
                replace_ips,
                endpoint,
                allowed_ips.as_slice(),
                keepalive,
                keepalive_range,
                preshared_key,
            );
            allowed_ips.clear(); //clear the vector content after update
            return 0; // Done
        }
        {
            let parsed_cmd: Vec<&str> = cmd.splitn(2, '=').collect();
            if parsed_cmd.len() != 2 {
                return EPROTO;
            }
            let (key, val) = (parsed_cmd[0], parsed_cmd[1]);
            match key {
                "remove" => match val.parse::<bool>() {
                    Ok(true) => remove = true,
                    Ok(false) => remove = false,
                    Err(_) => return EINVAL,
                },
                "preshared_key" => match val.parse::<KeyBytes>() {
                    Ok(key_bytes) => preshared_key = Some(key_bytes.0),
                    Err(_) => return EINVAL,
                },
                "endpoint" => match val.parse::<SocketAddr>() {
                    Ok(addr) => endpoint = Some(addr),
                    Err(_) => return EINVAL,
                },
                // A plain interval keeps WireGuard's meaning; an AWG 3.0
                // `lo-hi` range randomizes it per keepalive. This key stays
                // per-peer, as it is upstream.
                "persistent_keepalive_interval" => match val.parse::<u16>() {
                    Ok(interval) => keepalive = Some(interval),
                    Err(_) => match crate::amnezia::U32Range::parse(val) {
                        Ok(range) => keepalive_range = Some(range),
                        Err(_) => return EINVAL,
                    },
                },
                "replace_allowed_ips" => match val.parse::<bool>() {
                    Ok(true) => replace_ips = true,
                    Ok(false) => replace_ips = false,
                    Err(_) => return EINVAL,
                },
                "allowed_ip" => match val.parse::<AllowedIP>() {
                    Ok(ip) => allowed_ips.push(ip),
                    Err(_) => return EINVAL,
                },
                "public_key" => {
                    // Indicates a new peer section. Commit changes for current peer, and continue to next peer
                    d.update_peer(
                        public_key,
                        remove,
                        replace_ips,
                        endpoint,
                        allowed_ips.as_slice(),
                        keepalive,
                        keepalive_range,
                        preshared_key,
                    );
                    allowed_ips.clear(); //clear the vector content after update
                    match val.parse::<KeyBytes>() {
                        Ok(key_bytes) => public_key = key_bytes.0.into(),
                        Err(_) => return EINVAL,
                    }
                }
                "protocol_version" => match val.parse::<u32>() {
                    Ok(1) => {} // Only version 1 is legal
                    _ => return EINVAL,
                },
                _ => return EINVAL,
            }
        }
        cmd.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The routing table and the parser must agree: every key routed to the
    /// AmneziaWG block has to be one `Amnezia3Config::parse` accepts, or the
    /// device would reject a config it just claimed to understand.
    #[test]
    fn every_routed_key_is_accepted_by_the_parser() {
        let keys = [
            ("jc", "1"),
            ("jmin", "64"),
            ("jmax", "128"),
            ("s1", "16"),
            ("s2", "16"),
            ("s3", "16"),
            ("s4", "16"),
            ("h1", "100-199"),
            ("h2", "200-299"),
            ("h3", "300-399"),
            ("h4", "400-499"),
            ("i1", "<b 0xff>"),
            ("i2", "<r 8>"),
            ("i3", "<t>"),
            ("i4", "<rc 4>"),
            ("i5", "<rd 4>"),
            (
                "header_protection_key",
                "4242424242424242424242424242424242424242424242424242424242424242",
            ),
            ("content_padding_addition", "1-64"),
            ("rekey_after_time", "100-140"),
            ("rekey_timeout", "3-9"),
            ("reject_after_time", "170-200"),
            ("keepalive_timeout", "8-15"),
            ("max_handshake_attempts", "10-20"),
        ];

        let mut block = String::new();
        for (key, value) in keys {
            assert!(is_amnezia_interface_key(key), "{} should be routed", key);
            let _ = writeln!(block, "{}={}", key, value);
        }

        Amnezia3Config::parse(&block).expect("every routed key parses");
    }

    /// WireGuard's own interface keys must not be swallowed by the AmneziaWG
    /// block, and the peer-scoped keepalive must stay in the peer section.
    #[test]
    fn wireguard_keys_are_not_routed_to_the_amnezia_block() {
        for key in [
            "private_key",
            "listen_port",
            "fwmark",
            "replace_peers",
            "public_key",
            "preshared_key",
            "endpoint",
            "allowed_ip",
            "replace_allowed_ips",
            "remove",
            "protocol_version",
            "persistent_keepalive_interval",
            // A device knows its own MTU and `peer_amnezia_config` uses it, so
            // accepting the key here would report a value through `get=1` that
            // nothing honors. It stays available to the FFI and JNI surfaces,
            // which have no interface to ask.
            "mtu",
        ] {
            assert!(!is_amnezia_interface_key(key), "{} must not be routed", key);
        }
    }

    /// The AmneziaWG block is incremental, as amneziawg-go's is: a `set=1` that
    /// touches one key must not reset the others to their defaults.
    #[test]
    fn an_amnezia_block_overlays_the_current_configuration() {
        let current = Amnezia3Config::parse(
            "jc=3\njmin=64\njmax=256\ns1=16\ns2=16\ns3=16\ns4=16\n\
             h1=1000-1099\nh2=2000-2099\nh3=3000-3099\nh4=4000-4099\n",
        )
        .expect("valid starting configuration");

        // What `apply_amnezia_block` builds: the live config re-serialized,
        // then the keys from this operation.
        let mut merged = current.to_uapi_block();
        merged.push_str("jc=5\n");
        let updated = Amnezia3Config::parse(&merged).expect("the overlay is valid");

        assert_eq!(updated.junk.count, 5, "the touched key changes");
        assert_eq!(updated.junk.min_size, 64, "untouched junk fields survive");
        assert_eq!(updated.paddings.s2, 16, "untouched padding survives");
        assert_eq!(
            updated.headers.init.start, 1000,
            "untouched headers survive"
        );
    }
}
