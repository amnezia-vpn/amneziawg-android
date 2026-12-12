//! Port of `device/receive.go`.

use crate::device::{Device, QueueHandshakeElement, QueueInboundElementsContainer};
use crate::keypair::Keypair;
use crate::noise_proto::*;
use crate::types::HEADER_CIPHER_NONCE_SIZE;
use crate::peer::Peer;
use crate::uapi::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub const IPV4_OFFSET_SRC: usize = 12;
pub const IPV4_OFFSET_TOTAL_LENGTH: usize = 2;
pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_OFFSET_SRC: usize = 8;
pub const IPV6_OFFSET_PAYLOAD_LENGTH: usize = 4;
pub const IPV6_HEADER_LEN: usize = 40;

/// `applyHash(dst, src, hash)`
pub fn apply_hash(dst: &mut [u8], src: &[u8], hash: &[u8]) {
    for i in 0..dst.len() {
        dst[i] = src[i] ^ hash[i];
    }
}

/// `(peer *Peer) keepKeyFreshReceiving()`
pub fn keep_key_fresh_receiving(peer: &Arc<Peer>) {
    if peer.timers.sent_last_minute_handshake.load(Ordering::Relaxed) {
        return;
    }
    let device = peer.device();
    let current = peer.keypairs.lock().unwrap().current();
    if let Some(keypair) = current {
        if keypair.is_initiator && keypair.created.elapsed() > device.key_refresh_timeout_receiving() {
            peer.timers.sent_last_minute_handshake.store(true, Ordering::Relaxed);
            let _ = crate::send::send_handshake_initiation(peer, false);
        }
    }
}

/// `(device *Device) DeterminePacketTypeAndPadding(packet, typeHash)`
/// -> `(msgSize, msgType, padding)`
pub fn determine_packet_type_and_padding(device: &Device, packet: &[u8], type_hash: &[u8; 4]) -> (usize, u32, usize) {
    let size = packet.len();
    let random_trailers = device.random_trailers.load(Ordering::Relaxed);

    let checks = [
        (&device.paddings_init, MESSAGE_INITIATION_TYPE, MESSAGE_INITIATION_SIZE),
        (&device.paddings_response, MESSAGE_RESPONSE_TYPE, MESSAGE_RESPONSE_SIZE),
        (&device.paddings_cookie, MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_COOKIE_REPLY_SIZE),
    ];
    for (padding_cell, msg_type, msg_size) in checks {
        let padding = padding_cell.load(Ordering::Relaxed) as usize;
        let expected = padding + msg_size;
        if size == expected || (random_trailers && size > expected) {
            if padding + 4 > size {
                continue;
            }
            let mut header = [0u8; 4];
            apply_hash(&mut header, &packet[padding..padding + 4], type_hash);
            let header = u32::from_le_bytes(header);
            if device.header_range(msg_type).contains(header) {
                return (msg_size, msg_type, padding);
            }
        }
    }

    let padding = device.paddings_transport.load(Ordering::Relaxed) as usize;
    let expected = padding + MESSAGE_TRANSPORT_SIZE;
    if size >= expected {
        let mut header = [0u8; 4];
        apply_hash(&mut header, &packet[padding..padding + 4], type_hash);
        let header = u32::from_le_bytes(header);
        if device.header_range(MESSAGE_TRANSPORT_TYPE).contains(header) {
            return (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, padding);
        }
    }

    (0, MESSAGE_UNKNOWN_TYPE, 0)
}

/// `(device *Device) RoutineReceiveIncoming(maxBatchSize, recv)` — handles one
/// datagram and pushes it into the right queue. `buf` is the caller's buffer,
/// `size` the number of valid bytes.
pub fn receive_incoming_packet(device: &Arc<Device>, buf: &mut [u8], size: usize, endpoint: SocketAddr) {
    if size < crate::constants::MIN_MESSAGE_SIZE {
        return;
    }
    if size < HEADER_CIPHER_NONCE_SIZE {
        return;
    }

    // `cip, err := device.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])`
    let mut type_hash = [0u8; 4];
    let mut cip = device.header_protection_cipher(&buf[..HEADER_CIPHER_NONCE_SIZE]);
    if let Some(cip) = cip.as_mut() {
        cip.apply(&mut type_hash);
    }

    let (msg_size, msg_type, padding) = determine_packet_type_and_padding(device, &buf[..size], &type_hash);
    if msg_type == MESSAGE_UNKNOWN_TYPE || padding >= size {
        return;
    }
    let end = if msg_type == MESSAGE_TRANSPORT_TYPE { size } else { padding + msg_size };
    if end > size || padding + 4 > end {
        return;
    }
    let packet = &mut buf[padding..end];

    if cip.is_some() {
        let mut header = [0u8; 4];
        header.copy_from_slice(&packet[..4]);
        apply_hash(&mut packet[..4], &header, &type_hash);
    }

    match msg_type {
        MESSAGE_TRANSPORT_TYPE => {
            if packet.len() < MESSAGE_TRANSPORT_SIZE {
                return;
            }
            if let Some(c) = cip.as_mut() {
                c.apply(&mut packet[4..MESSAGE_TRANSPORT_HEADER_SIZE]);
            }
            let receiver = u32::from_le_bytes(packet[MESSAGE_TRANSPORT_OFFSET_RECEIVER..MESSAGE_TRANSPORT_OFFSET_COUNTER].try_into().unwrap());
            let entry = device.index_table.lookup(receiver);
            let keypair = match entry.keypair {
                Some(k) => k,
                None => return,
            };
            if keypair.created.elapsed() >= device.keychain_expire_time() {
                return;
            }
            let peer = match entry.peer {
                Some(p) => p,
                None => return,
            };
            let elem = device.get_inbound_element();
            {
                let mut e = elem.lock().unwrap();
                e.packet = Some(packet.to_vec());
                // The buffer is returned by the receiver when it is done.
                e.buffer = Some(device.get_message_buffer());
                e.keypair = Some(keypair);
                e.endpoint = Some(endpoint);
                e.counter = 0;
                e.padding = padding as u32;
            }
            let container = device.get_inbound_elements_container();
            container.lock().unwrap().elems.push(elem);
            if peer.is_running.load(Ordering::Relaxed) {
                // Same hand-off as send.go: the container arrives locked and
                // `RoutineDecryption` unlocks it after the batch is opened.
                container.lock().unwrap().reset_ready();
                device.queue.decryption.send(Some(container.clone()));
                peer.inbound.send(Some(container));
            } else {
                device.put_inbound_elements_container(container);
            }
        }
        MESSAGE_INITIATION_TYPE
        | MESSAGE_RESPONSE_TYPE
        | MESSAGE_COOKIE_REPLY_TYPE => {
            let expected = match msg_type {
                MESSAGE_INITIATION_TYPE => MESSAGE_INITIATION_SIZE,
                MESSAGE_RESPONSE_TYPE => MESSAGE_RESPONSE_SIZE,
                _ => MESSAGE_COOKIE_REPLY_SIZE,
            };
            if packet.len() != expected {
                return;
            }
            if let Some(c) = cip.as_mut() {
                c.apply(&mut packet[4..expected]);
            }
            let elem = QueueHandshakeElement {
                msg_type,
                packet: packet.to_vec(),
                endpoint,
                buffer: Some(device.get_message_buffer()),
            };
            // `select { case device.queue.handshake.c <- elem: default: }`
            let _ = device.queue.handshake.try_send(elem);
        }
        _ => {}
    }
}

/// `(device *Device) RoutineDecryption(id)` — one element (`elem.packet`,
/// `elem.counter`, `elem.keypair`).
pub fn decrypt_element(packet: &[u8], keypair: &Keypair) -> Option<Vec<u8>> {
    let packet = packet;
    if packet.len() < MESSAGE_TRANSPORT_OFFSET_CONTENT {
        return None;
    }
    let counter = u64::from_le_bytes(packet[MESSAGE_TRANSPORT_OFFSET_COUNTER..MESSAGE_TRANSPORT_OFFSET_CONTENT].try_into().ok()?);
    let content = &packet[MESSAGE_TRANSPORT_OFFSET_CONTENT..];
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    crate::chacha::aead_open(&keypair.receive, &nonce, content, &[])
}

/// `(device *Device) RoutineDecryption(id)` — the loop body for a container.
///
/// `elemsContainer.Lock()` is held until the batch is decrypted; the unlock is
/// what releases it to `RoutineSequentialReceiver`.
pub fn decrypt_container(container: &QueueInboundElementsContainer) {
    let elems = container.lock().unwrap().elems.clone();
    for elem in elems {
        let mut e = elem.lock().unwrap();
        let keypair = match &e.keypair {
            Some(k) => k.clone(),
            None => {
                e.packet = None;
                continue;
            }
        };
        let packet = match e.packet.take() {
            Some(p) => p,
            None => continue,
        };
        e.counter = if packet.len() >= MESSAGE_TRANSPORT_OFFSET_CONTENT {
            u64::from_le_bytes(packet[MESSAGE_TRANSPORT_OFFSET_COUNTER..MESSAGE_TRANSPORT_OFFSET_CONTENT].try_into().unwrap())
        } else {
            0
        };
        e.packet = decrypt_element(&packet, &keypair);
    }
    // `elemsContainer.Unlock()` — release the batch to the sequential receiver.
    container.lock().unwrap().mark_ready();
}

/// `(peer *Peer) keepKeyFreshReceiving` is called from the sequential receiver;
/// this helper is the `ReceivedWithKeypair` half of that routine.
pub fn received_with_keypair(peer: &Arc<Peer>, received_keypair: &Arc<Keypair>) -> bool {
    peer.received_with_keypair(received_keypair)
}

/// `(peer *Peer) RoutineSequentialReceiver(maxBatchSize)` — loop over
/// `peer.queue.inbound.c`; a `None` container terminates the routine.
pub fn routine_sequential_receiver(device: Arc<Device>, peer: Arc<Peer>) {
    device.log_verbosef(&format!("{} - Routine: sequential receiver - started", peer.name()));
    while let Some(container) = peer.inbound.recv() {
        let container = match container {
            Some(c) => c,
            None => break,
        };
        sequential_receive_batch(&device, &peer, &container);
    }
    peer.stopping.done();
    device.log_verbosef(&format!("{} - Routine: sequential receiver - stopped", peer.name()));
}

/// `(peer *Peer) RoutineSequentialReceiver(maxBatchSize)` — one batch.
pub fn sequential_receive_batch(device: &Arc<Device>, peer: &Arc<Peer>, container: &QueueInboundElementsContainer) {
    let mut valid_tail_packet: Option<usize> = None;
    let mut data_packet_received = false;
    let mut rx_bytes_len = 0u64;
    let mut tun_packets: Vec<Vec<u8>> = Vec::new();

    {
        // `elemsContainer.Lock()`: wait for the decryption worker's unlock.
        // The guard must be dropped before blocking, otherwise the worker can
        // never take the container mutex to release the batch.
        let gate = container.lock().unwrap().gate.clone();
        gate.wait();
        let elems = container.lock().unwrap().elems.clone();
        for (i, elem) in elems.iter().enumerate() {
            let e = elem.lock().unwrap();
            // `elem.packet == nil` means decryption failed. An empty *non-nil*
            // packet is a keepalive: it still validates the counter and updates
            // the endpoint/timers, it just produces no TUN write.
            let packet = match e.packet.clone() {
                Some(p) => p,
                None => continue,
            };
            let keypair = match e.keypair.clone() {
                Some(k) => k,
                None => continue,
            };
            {
                let mut replay = keypair.replay_filter.lock().unwrap();
                if !replay.validate_counter(e.counter, crate::constants::REJECT_AFTER_MESSAGES) {
                    continue;
                }
            }

            valid_tail_packet = Some(i);
            if peer.received_with_keypair(&keypair) {
                if let Some(ep) = e.endpoint {
                    if device.endpoint_roaming_allowed() {
                        peer.set_endpoint_from_packet(ep);
                    }
                }
                peer.timers_handshake_complete();
                crate::send::send_staged_packets(peer);
            }
            rx_bytes_len += (packet.len() + crate::constants::MIN_MESSAGE_SIZE) as u64;

            let udp_window = e.padding + MESSAGE_TRANSPORT_HEADER_SIZE as u32 + packet.len() as u32;
            if peer.udp_window.load(Ordering::Relaxed) < udp_window {
                peer.udp_window.store(udp_window, Ordering::Relaxed);
            }

            // `len(elem.packet) == 0 || elem.packet[0] == 0`
            if packet.is_empty() || packet[0] == 0 {
                device.log_verbosef(&format!("{} - Receiving keepalive packet", peer.name()));
                continue;
            }
            data_packet_received = true;

            let trimmed = match packet[0] >> 4 {
                4 => {
                    if packet.len() < IPV4_HEADER_LEN {
                        continue;
                    }
                    let length = u16::from_be_bytes([packet[IPV4_OFFSET_TOTAL_LENGTH], packet[IPV4_OFFSET_TOTAL_LENGTH + 1]]) as usize;
                    if length > packet.len() || length < IPV4_HEADER_LEN {
                        continue;
                    }
                    let src = IpAddr::V4([
                        packet[IPV4_OFFSET_SRC],
                        packet[IPV4_OFFSET_SRC + 1],
                        packet[IPV4_OFFSET_SRC + 2],
                        packet[IPV4_OFFSET_SRC + 3],
                    ]);
                    if device.allowedips.read().unwrap().lookup(src) != Some(peer.id) {
                                device.log_verbosef(&format!("IPv4 packet with disallowed source address from {}", peer.name()));
                        continue;
                    }
                    packet[..length].to_vec()
                }
                6 => {
                    if packet.len() < IPV6_HEADER_LEN {
                        continue;
                    }
                    let length = u16::from_be_bytes([packet[IPV6_OFFSET_PAYLOAD_LENGTH], packet[IPV6_OFFSET_PAYLOAD_LENGTH + 1]]) as usize
                        + IPV6_HEADER_LEN;
                    if length > packet.len() {
                        continue;
                    }
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&packet[IPV6_OFFSET_SRC..IPV6_OFFSET_SRC + 16]);
                    let src = IpAddr::V6(a);
                    if device.allowedips.read().unwrap().lookup(src) != Some(peer.id) {
                        device.log_verbosef(&format!("IPv6 packet with disallowed source address from {}", peer.name()));
                        continue;
                    }
                    packet[..length].to_vec()
                }
                _ => {
                    device.log_verbosef(&format!("Packet with invalid IP version from {}", peer.name()));
                    continue;
                }
            };
            tun_packets.push(trimmed);
        }
    }

    peer.rx_bytes.fetch_add(rx_bytes_len, Ordering::Relaxed);
    if valid_tail_packet.is_some() {
        let endpoint = {
            let c = container.lock().unwrap();
            valid_tail_packet.and_then(|i| c.elems.get(i).and_then(|e| e.lock().unwrap().endpoint))
        };
        if let Some(ep) = endpoint {
            if device.endpoint_roaming_allowed() {
                peer.set_endpoint_from_packet(ep);
            }
        }
        keep_key_fresh_receiving(peer);
        peer.timers_any_authenticated_packet_traversal();
        peer.timers_any_authenticated_packet_received();
    }
    if data_packet_received {
        peer.timers_data_received();
    }
    for p in tun_packets {
        if let Err(e) = device.tun.write(&p) {
            if !device.is_closed() {
                device.log_errorf(&format!("Failed to write packets to TUN device: {e}"));
            }
        }
    }
    device.put_inbound_elements_container(container.clone());
}

/// `(device *Device) RoutineHandshake(id)` — one element.
pub fn handle_handshake_element(device: &Arc<Device>, elem: &QueueHandshakeElement) {
    let _ = elem.buffer.as_ref();
    // cookie fields and ratelimiting
    match elem.msg_type {
        MESSAGE_COOKIE_REPLY_TYPE => {
            let reply = match MessageCookieReply::unmarshal(&elem.packet) {
                Some(r) => r,
                None => {
                    device.log_verbosef("Failed to decode cookie reply");
                    return;
                }
            };
            let entry = device.index_table.lookup(reply.receiver);
            let peer = match entry.peer {
                Some(p) => p,
                None => return,
            };
            if peer.is_running.load(Ordering::Relaxed) {
                device.log_verbosef(&format!("Receiving cookie response from {}", elem.endpoint));
                if !peer.cookie_generator.consume_reply(&reply) {
                    device.log_verbosef("Could not decrypt invalid cookie response");
                }
            }
            return;
        }
        MESSAGE_INITIATION_TYPE | MESSAGE_RESPONSE_TYPE => {
            if !device.cookie_checker.check_mac1(&elem.packet) {
                device.log_verbosef("Received packet with invalid mac1");
                return;
            }
            let disable_cookies = device.disable_cookies.load(Ordering::Relaxed);
            if !disable_cookies && device.is_under_load() {
                if !device.cookie_checker.check_mac2(&elem.packet, &ip_bytes(elem.endpoint.ip())) {
                    send_handshake_cookie(device, elem);
                    return;
                }
                if !device.rate_allow(elem.endpoint.ip()) {
                    return;
                }
            }
        }
        _ => {
            device.log_errorf("Invalid packet ended up in the handshake queue");
            return;
        }
    }

    match elem.msg_type {
        MESSAGE_INITIATION_TYPE => {
            let msg = match MessageInitiation::unmarshal(&elem.packet) {
                Some(mut m) => {
                    // Go: `msg.Type = elem.msgType` (the wire value is H1).
                    m.msg_type = elem.msg_type;
                    m
                }
                None => {
                    device.log_errorf("Failed to decode initiation message");
                    return;
                }
            };
            let peer = match device.consume_message_initiation(&msg) {
                Some(p) => p,
                None => {
                    device.log_verbosef(&format!("Received invalid initiation message from {}", elem.endpoint));
                    return;
                }
            };
            peer.timers_any_authenticated_packet_traversal();
            peer.timers_any_authenticated_packet_received();
            if device.endpoint_roaming_allowed() {
                peer.set_endpoint_from_packet(elem.endpoint);
            }
            device.log_verbosef(&format!("{} - Received handshake initiation", peer.name()));
            peer.rx_bytes.fetch_add(elem.packet.len() as u64, Ordering::Relaxed);
            let _ = crate::send::send_handshake_response(device, &peer);
        }
        MESSAGE_RESPONSE_TYPE => {
            let msg = match MessageResponse::unmarshal(&elem.packet) {
                Some(mut m) => {
                    m.msg_type = elem.msg_type;
                    m
                }
                None => {
                    device.log_errorf("Failed to decode response message");
                    return;
                }
            };
            let peer = match device.consume_message_response(&msg) {
                Some(p) => p,
                None => {
                    device.log_verbosef(&format!("Received invalid response message from {}", elem.endpoint));
                    return;
                }
            };
            if device.endpoint_roaming_allowed() {
                peer.set_endpoint_from_packet(elem.endpoint);
            }
            device.log_verbosef(&format!("{} - Received handshake response", peer.name()));
            peer.rx_bytes.fetch_add(elem.packet.len() as u64, Ordering::Relaxed);
            peer.timers_any_authenticated_packet_traversal();
            peer.timers_any_authenticated_packet_received();
            if let Err(e) = device.begin_symmetric_session(&peer) {
                device.log_errorf(&format!("{} - Failed to derive keypair: {}", peer.name(), e));
                return;
            }
            peer.timers_session_derived();
            peer.timers_handshake_complete();
            peer.send_keepalive();
        }
        _ => {}
    }
}

/// `(device *Device) RoutineHandshake(id)` — loop over `device.queue.handshake.c`.
pub fn routine_handshake(device: Arc<Device>) {
    device.log_verbosef("Routine: handshake worker - started");
    while let Some(elem) = device.queue.handshake.recv() {
        handle_handshake_element(&device, &elem);
        if let Some(buf) = elem.buffer {
            device.put_message_buffer(buf);
        }
    }
    device.workers.done();
    device.log_verbosef("Routine: handshake worker - stopped");
}

/// `(device *Device) RoutineDecryption(id)` — loop over `device.queue.decryption.c`.
pub fn routine_decryption(device: Arc<Device>) {
    device.log_verbosef("Routine: decryption worker - started");
    while let Some(container) = device.queue.decryption.recv() {
        match container {
            Some(c) => decrypt_container(&c),
            None => break,
        }
    }
    device.workers.done();
    device.log_verbosef("Routine: decryption worker - stopped");
}

/// `(device *Device) SendHandshakeCookie(initiatingElem)`
pub fn send_handshake_cookie(device: &Arc<Device>, elem: &QueueHandshakeElement) {
    device.log_verbosef(&format!(
        "Sending cookie response for denied handshake message for {}",
        elem.endpoint
    ));
    if elem.packet.len() < 8 {
        return;
    }
    let sender = u32::from_le_bytes(elem.packet[4..8].try_into().unwrap());
    let msg_type = device.headers_cookie.load().pick_one();
    let reply = match device
        .cookie_checker
        .create_reply(&elem.packet, sender, &ip_bytes(elem.endpoint.ip()), msg_type)
    {
        Some(r) => r,
        None => {
            device.log_errorf("Failed to create cookie reply");
            return;
        }
    };

    let padding = device.paddings_cookie.load(Ordering::Relaxed) as usize;
    let trailer_len = crate::send::device_random_trailer(device, padding + MESSAGE_COOKIE_REPLY_SIZE);
    let mut buf = vec![0u8; padding + MESSAGE_COOKIE_REPLY_SIZE + trailer_len];
    crate::rand::fill(&mut buf[..padding]);
    let payload = reply.marshal();
    buf[padding..padding + MESSAGE_COOKIE_REPLY_SIZE].copy_from_slice(&payload);

    if let Some(mut cip) = device.header_protection_cipher(&buf[..HEADER_CIPHER_NONCE_SIZE]) {
        cip.apply(&mut buf[padding..padding + MESSAGE_COOKIE_REPLY_SIZE]);
    }
    crate::rand::fill(&mut buf[padding + MESSAGE_COOKIE_REPLY_SIZE..]);
    let _ = device.net.bind.read().unwrap().as_ref().map(|b| b.send(&buf, elem.endpoint));
}

/// `endpoint.DstToBytes()` / `endpoint.DstIP()`
pub fn ip_bytes(ip: std::net::IpAddr) -> Vec<u8> {
    match ip {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// `(device *Device) flushInboundQueue(q)` — drains a stopped peer's queue.
pub fn flush_inbound_queue(device: &Arc<Device>, peer: &Arc<Peer>) {
    while let Some(c) = peer.inbound.recv_drain() {
        if let Some(c) = c {
            device.put_inbound_elements_container(c);
        }
    }
}

/// Timestamp helper kept for parity with the Go `time.Since` calls.
pub fn since(t: std::time::Instant) -> Duration {
    t.elapsed()
}
