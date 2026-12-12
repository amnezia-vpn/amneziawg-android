//! Port of `device/send.go`.
//!
//! Outbound flow (same stages, same order):
//! 1. TUN queue, 2. routing (sequential), 3. nonce assignment (sequential),
//! 4. encryption (parallel), 5. transmission (sequential).

use crate::device::{Device, QueueOutboundElement, QueueOutboundElementsContainer};
use crate::keypair::Keypair;
use crate::noise_proto::*;
use crate::types::HEADER_CIPHER_NONCE_SIZE;
use crate::peer::Peer;
use crate::uapi::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// IPv4/IPv6 header offsets used by the routing switch.
pub const IPV4_OFFSET_DST: usize = 16;
pub const IPV6_OFFSET_DST: usize = 24;
pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;

/// `func (device *Device) randomTrailer(packetSize int) int`
pub fn device_random_trailer(device: &Device, packet_size: usize) -> usize {
    if !device.random_trailers.load(Ordering::Relaxed) {
        return 0;
    }
    let udp_window = crate::constants::DEFAULT_UDP_WINDOW as usize;
    if udp_window < packet_size {
        return 0;
    }
    crate::rand::u32() as usize % (udp_window - packet_size)
}

/// `func (peer *Peer) randomTrailer(packetSize int) int`
pub fn random_trailer(peer: &Arc<Peer>, packet_size: usize) -> usize {
    peer.random_trailer(packet_size)
}

/// `calculatePaddingSize(packetSize, mtu int) int`
pub fn calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + crate::constants::PADDING_MULTIPLE - 1) & !(crate::constants::PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let mut padded = (last_unit + crate::constants::PADDING_MULTIPLE - 1) & !(crate::constants::PADDING_MULTIPLE - 1);
    if padded > mtu {
        padded = mtu;
    }
    padded - last_unit
}

/// `func (peer *Peer) randomPaddingAddition(packetSize int) int`; `None` is Go's `-1`.
pub fn random_padding_addition(device: &Device, peer: &Peer, packet_size: usize) -> Option<usize> {
    let addition = device.content_padding_addition.load();
    if addition.is_zero() {
        return None;
    }
    let udp_window = peer.udp_window.load(Ordering::Relaxed) as usize;
    if udp_window < packet_size {
        return Some(0);
    }
    Some(core::cmp::min(addition.pick_one() as usize, udp_window - packet_size))
}

/// `(peer *Peer) SendKeepalive()`
pub fn send_keepalive(peer: &Arc<Peer>) {
    let device = peer.device();
    if peer.staged.len() == 0 && peer.is_running.load(Ordering::Relaxed) {
        let elem = device.new_outbound_element();
        elem.lock().unwrap().is_keepalive = true;
        let container = device.get_outbound_elements_container();
        container.lock().unwrap().elems.push(elem);
        // `select { case staged <- c: default: free it }` — the guard must be
        // dropped before `send_staged_packets` takes the same mutex.
        let pushed = {
            let mut staged = peer.staged.elems.lock().unwrap();
            if staged.len() < peer.staged.capacity {
                staged.push_back(container.clone());
                true
            } else {
                false
            }
        };
        if pushed {
            device.log_verbosef(&format!("{} - Sending keepalive packet", peer.name()));
        } else {
            device.put_outbound_elements_container(container);
        }
    }
    send_staged_packets(peer);
}

/// `(peer *Peer) SendHandshakeInitiation(isRetry bool) error`
pub fn send_handshake_initiation(peer: &Arc<Peer>, is_retry: bool) -> Result<(), String> {
    let device = peer.device();
    if !is_retry {
        peer.timers.handshake_attempts.store(0, Ordering::Relaxed);
        peer.timers.max_handshake_attempts.store(device.max_handshake_attemps(), Ordering::Relaxed);
    }

    let timeout = device.rekey_min_timeout();
    {
        let hs = peer.handshake.lock().unwrap();
        if hs.last_sent_handshake.map(|t| t.elapsed() < timeout).unwrap_or(false) {
            return Ok(());
        }
    }
    {
        let mut hs = peer.handshake.lock().unwrap();
        if hs.last_sent_handshake.map(|t| t.elapsed() < timeout).unwrap_or(false) {
            return Ok(());
        }
        hs.last_sent_handshake = Some(Instant::now());
    }

    device.log_verbosef(&format!("{} - Sending handshake initiation", peer.name()));

    // Go assigns the sender index inside `CreateMessageInitiation`:
    //   device.indexTable.Delete(handshake.localIndex)
    //   msg.Sender, err = device.indexTable.NewIndexForHandshake(peer, handshake)
    //   handshake.localIndex = msg.Sender
    let mut msg = {
        let mut hs = peer.handshake.lock().unwrap();
        create_message_initiation(device.as_ref(), &mut hs)?
    };
    {
        let mut hs = peer.handshake.lock().unwrap();
        device.index_table.delete(hs.local_index);
        let index = device.index_table.new_index_for_handshake(
            crate::index_table::PeerRef::Weak(Arc::downgrade(peer)),
            peer.handshake.clone(),
        )?;
        hs.local_index = index;
        msg.sender = index;
    }

    let mut send_buffer: Vec<Vec<u8>> = Vec::new();
    {
        let ipackets = device.ipackets.lock().unwrap();
        for chain in ipackets.iter().flatten() {
            let p = chain.obfuscate(&[]);
            if !p.is_empty() {
                send_buffer.push(p);
            }
        }
    }
    send_buffer.extend(device.junk_packets());

    let padding = device.paddings_init.load(Ordering::Relaxed) as usize;
    let payload = msg.marshal();
    let trailer_len = random_trailer(peer, padding + MESSAGE_INITIATION_SIZE);
    let mut buf = vec![0u8; padding + MESSAGE_INITIATION_SIZE + trailer_len];
    crate::rand::fill(&mut buf[..padding]);
    buf[padding..padding + MESSAGE_INITIATION_SIZE].copy_from_slice(&payload);
    peer.cookie_generator.add_macs(&mut buf[padding..padding + MESSAGE_INITIATION_SIZE]);

    peer.timers_any_authenticated_packet_traversal();
    peer.timers_any_authenticated_packet_sent();

    if let Some(mut cip) = device.header_protection_cipher(&buf[..HEADER_CIPHER_NONCE_SIZE]) {
        cip.apply(&mut buf[padding..padding + MESSAGE_INITIATION_SIZE]);
    }
    crate::rand::fill(&mut buf[padding + MESSAGE_INITIATION_SIZE..]);

    send_buffer.push(buf);
    let refs: Vec<&[u8]> = send_buffer.iter().map(|b| b.as_slice()).collect();
    let res = peer.send_buffers(&refs);
    if let Err(e) = &res {
        device.log_errorf(&format!("{} - Failed to send handshake initiation: {}", peer.name(), e));
    }
    peer.timers_handshake_initiated();
    res
}

/// `(peer *Peer) SendHandshakeResponse() error`
pub fn send_handshake_response(device: &Arc<Device>, peer: &Arc<Peer>) -> Result<(), String> {
    {
        let mut hs = peer.handshake.lock().unwrap();
        hs.last_sent_handshake = Some(Instant::now());
    }
    device.log_verbosef(&format!("{} - Sending handshake response", peer.name()));

    let response = device.create_message_response(peer)?;

    let padding = device.paddings_response.load(Ordering::Relaxed) as usize;
    let trailer_len = random_trailer(peer, padding + MESSAGE_RESPONSE_SIZE);
    let mut buf = vec![0u8; padding + MESSAGE_RESPONSE_SIZE + trailer_len];
    crate::rand::fill(&mut buf[..padding]);
    buf[padding..padding + MESSAGE_RESPONSE_SIZE].copy_from_slice(&response.marshal());
    peer.cookie_generator.add_macs(&mut buf[padding..padding + MESSAGE_RESPONSE_SIZE]);

    device.begin_symmetric_session(peer)?;

    peer.timers_session_derived();
    peer.timers_any_authenticated_packet_traversal();
    peer.timers_any_authenticated_packet_sent();

    if let Some(mut cip) = device.header_protection_cipher(&buf[..HEADER_CIPHER_NONCE_SIZE]) {
        cip.apply(&mut buf[padding..padding + MESSAGE_RESPONSE_SIZE]);
    }
    crate::rand::fill(&mut buf[padding + MESSAGE_RESPONSE_SIZE..]);

    let res = peer.send_buffers(&[buf.as_slice()]);
    if let Err(e) = &res {
        device.log_errorf(&format!("{} - Failed to send handshake response: {}", peer.name(), e));
    }
    res
}

/// `(peer *Peer) keepKeyFreshSending()`
pub fn keep_key_fresh_sending(peer: &Arc<Peer>) {
    let device = peer.device();
    let current = peer.keypairs.lock().unwrap().current();
    let keypair = match current {
        Some(k) => k,
        None => return,
    };
    let nonce = keypair.send_nonce.load(Ordering::Relaxed);
    if nonce > crate::constants::REKEY_AFTER_MESSAGES
        || (keypair.is_initiator && keypair.created.elapsed() > device.key_refresh_timeout_sending())
    {
        let _ = send_handshake_initiation(peer, false);
    }
}

/// `(device *Device) RoutineEncryption(id)` — one container.
///
/// The container is released (`elemsContainer.Unlock()`) once the whole batch is
/// sealed, which is what hands it to `RoutineSequentialSender`.
pub fn encrypt_container(device: &Arc<Device>, container: &QueueOutboundElementsContainer) {
    let elems = container.lock().unwrap().elems.clone();
    for elem in elems.iter() {
        let mut e = elem.lock().unwrap();
        // `if p := device.paddings.transport.Load(); p != elem.padding` — the
        // header offset moved because S4 changed while the packet was staged.
        // Only elements whose payload still lives in their pool buffer can be
        // re-offset; ours always do (see `read_from_tun`).
        let new_padding = device.paddings_transport.load(Ordering::Relaxed);
        if new_padding != e.padding {
            let payload = e.packet.take().unwrap_or_default();
            let old_offset = e.padding as usize + MESSAGE_TRANSPORT_HEADER_SIZE;
            let new_offset = new_padding as usize + MESSAGE_TRANSPORT_HEADER_SIZE;
            match e.buffer.as_mut() {
                Some(buffer) if new_offset + payload.len() <= buffer.len() => {
                    buffer[new_offset..new_offset + payload.len()].copy_from_slice(&payload);
                    e.padding = new_padding;
                    let _ = old_offset;
                }
                _ => {
                    // `elem.packet = nil`: the payload does not fit any more.
                    e.packet = None;
                    continue;
                }
            }
        }
        if let Err(err) = encrypt_element(device, &mut e) {
            device.log_verbosef(&format!("{} - Encryption failed: {err}", e.peer.as_ref().map(|p| p.name()).unwrap_or_default()));
            e.packet = None;
        }
    }
    // `elemsContainer.Unlock()` — release the batch to the sequential sender.
    container.lock().unwrap().mark_ready();
}

/// `(device *Device) RoutineEncryption(id)` — one element.
pub fn encrypt_element(device: &Arc<Device>, elem: &mut QueueOutboundElement) -> Result<(), String> {
    let peer = match &elem.peer {
        Some(p) => p.clone(),
        None => return Err("no peer".into()),
    };
    let keypair = match &elem.keypair {
        Some(k) => k.clone(),
        None => return Err("no keypair".into()),
    };
    // `elem.packet == nil` is how a keepalive is represented: an empty
    // transport payload sealed under the session (`SendKeepalive` only sets
    // `isKeepalive`, it never fills `packet`).
    let mut packet = elem.packet.take().unwrap_or_default();

    // shift packet offset in case of S4 changes
    let new_padding = device.paddings_transport.load(Ordering::Relaxed);
    if new_padding != elem.padding {
        elem.padding = new_padding;
    }
    let padding = elem.padding as usize;

    let udp_window = elem.padding + crate::constants::MIN_MESSAGE_SIZE as u32 + packet.len() as u32;
    if peer.udp_window.load(Ordering::Relaxed) < udp_window {
        peer.udp_window.store(udp_window, Ordering::Relaxed);
    }

    let packet_size = packet.len() + crate::constants::MIN_MESSAGE_SIZE + padding;
    let mtu = device.mtu();
    let padding_size = match random_padding_addition(device, &peer, packet_size) {
        Some(p) => p,
        None => {
            let t = random_trailer(&peer, packet_size);
            if t != 0 || device.random_trailers.load(Ordering::Relaxed) {
                t
            } else {
                calculate_padding_size(packet.len(), mtu)
            }
        }
    };
    packet.resize(packet.len() + padding_size, 0);

    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&elem.nonce.to_le_bytes());

    // header (16 B) is AAD, so seal with it as associated data
    let mut header = [0u8; MESSAGE_TRANSPORT_HEADER_SIZE];
    header[0..4].copy_from_slice(&device.headers_transport.load().pick_one().to_le_bytes());
    header[4..8].copy_from_slice(&keypair.remote_index.to_le_bytes());
    header[8..16].copy_from_slice(&elem.nonce.to_le_bytes());

    // Go: `Seal(elem.buffer[:padding+HeaderSize], nonce, elem.packet, nil)` —
    // the header is *written into* the buffer, and the additional data is nil.
    let _ = &header;
    let ct = crate::chacha::aead_seal(&keypair.send, &nonce, &packet, &[]);

    let mut buffer = vec![0u8; padding];
    crate::rand::fill(&mut buffer);
    let header_offset = buffer.len();
    buffer.extend_from_slice(&header);
    buffer.extend_from_slice(&ct);
    if let Some(mut cip) = device.header_protection_cipher(&buffer[..HEADER_CIPHER_NONCE_SIZE]) {
        cip.apply(&mut buffer[header_offset..header_offset + MESSAGE_TRANSPORT_HEADER_SIZE]);
    }
    elem.packet = Some(buffer);
    elem.padding = padding as u32;
    Ok(())
}

/// `(peer *Peer) RoutineSequentialSender(maxBatchSize)` — loop over
/// `peer.queue.outbound.c`; a `None` container terminates the routine.
pub fn routine_sequential_sender(peer: Arc<Peer>) {
    let device = match peer.try_device() {
        Some(d) => d,
        None => return,
    };
    device.log_verbosef(&format!("{} - Routine: sequential sender - started", peer.name()));
    while let Some(container) = peer.outbound.recv() {
        let container = match container {
            Some(c) => c,
            None => break,
        };
        if !peer.is_running.load(Ordering::Relaxed) {
            device.put_outbound_elements_container(container);
            continue;
        }
        // `elemsContainer.Lock()`: block until the encryption worker finished.
        // `elemsContainer.Lock()`: wait for the encryption worker's unlock.
        // The guard must be dropped before blocking, otherwise the worker can
        // never take the container mutex to release the batch.
        let gate = container.lock().unwrap().gate.clone();
        gate.wait();
        let elems = container.lock().unwrap().elems.clone();
        device.log_verbosef(&format!("seq sender: {} elems", elems.len()));
        let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(elems.len());
        let mut data_sent = false;
        for elem in &elems {
            let e = elem.lock().unwrap();
            if let Some(p) = &e.packet {
                if !e.is_keepalive {
                    data_sent = true;
                }
                bufs.push(p.clone());
            }
        }

        peer.timers_any_authenticated_packet_traversal();
        peer.timers_any_authenticated_packet_sent();

        let refs: Vec<&[u8]> = bufs.iter().map(|b| b.as_slice()).collect();
        let res = peer.send_buffers(&refs);
        if data_sent {
            peer.timers_data_sent();
        }
        device.put_outbound_elements_container(container);
        if let Err(e) = res {
            device.log_errorf(&format!("{} - Failed to send data packets: {}", peer.name(), e));
            continue;
        }
        keep_key_fresh_sending(&peer);
    }
    peer.stopping.done();
    device.log_verbosef(&format!("{} - Routine: sequential sender - stopped", peer.name()));
}

/// `(device *Device) RoutineReadFromTUN()` — one read of the TUN queue.
///
/// Like Go, the element keeps the pool buffer and `elem.packet` is a *slice* of
/// it starting at the transport offset, so `RoutineEncryption` can write the
/// header in front of the payload without copying.
pub fn read_from_tun(device: &Arc<Device>, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let padding = device.paddings_transport.load(Ordering::Relaxed);
    let offset = MESSAGE_TRANSPORT_HEADER_SIZE + padding as usize;
    let peer = match packet_destination(data) {
        Some(dst) => match device.allowedips.read().unwrap().lookup(dst) {
            Some(id) => device.peer_by_id(id),
            None => None,
        },
        None => {
            device.log_verbosef("Received packet with unknown IP version");
            return;
        }
    };
    let peer = match peer {
        Some(p) => p,
        None => return,
    };
    let elem = device.new_outbound_element();
    {
        let mut e = elem.lock().unwrap();
        e.padding = padding;
        e.peer = None;
        // `elem.buffer[offset : offset+sizes[i]]`
        let mut buffer = e.buffer.take().unwrap_or_else(crate::queue::new_message_buffer);
        let end = offset + data.len();
        if end > buffer.len() {
            // Payload larger than a message buffer: keep it heap allocated.
            e.buffer = None;
            e.packet = Some(data.to_vec());
        } else {
            buffer[offset..end].copy_from_slice(data);
            e.packet = Some(buffer[offset..end].to_vec());
            e.buffer = Some(buffer);
        }
    }
    let container = device.get_outbound_elements_container();
    container.lock().unwrap().elems.push(elem);
    if peer.is_running.load(Ordering::Relaxed) {
        crate::send::stage_packets(&peer, container);
        crate::send::send_staged_packets(&peer);
    } else {
        device.put_outbound_elements_container(container);
    }
}

/// `(peer *Peer) StagePackets(elems)`
pub fn stage_packets(peer: &Arc<Peer>, container: QueueOutboundElementsContainer) {
    let device = peer.device();
    loop {
        // `select { case staged <- elems: return; default: }`
        {
            let mut staged = peer.staged.elems.lock().unwrap();
            if staged.len() < peer.staged.capacity {
                staged.push_back(container);
                return;
            }
        }
        // `select { case tooOld := <-staged: free it; default: }`
        let old = peer.staged.elems.lock().unwrap().pop_front();
        match old {
            Some(old) => device.put_outbound_elements_container(old),
            None => return,
        }
    }
}

/// `(peer *Peer) SendStagedPackets()` — nonce assignment plus hand-off to the
/// encryption and transmit queues.
///
/// `stage_packets` stages *prepared* containers: taking one out of `staged`
/// implies the nonces are already assigned and the batch only has to be routed
/// (same split as `SendStagedPackets` vs. the routing half of `send.go`).
pub fn send_staged_packets(peer: &Arc<Peer>) {
    let device = peer.device();
    'top: loop {
        if peer.staged.len() == 0 || !device.is_up() {
            return;
        }
        let keypair = match peer.keypairs.lock().unwrap().current() {
            Some(k) => k,
            None => {
                let _ = send_handshake_initiation(peer, false);
                return;
            }
        };
        if keypair.send_nonce.load(Ordering::Relaxed) >= crate::constants::REJECT_AFTER_MESSAGES
            || keypair.created.elapsed() >= device.keychain_expire_time()
        {
            let _ = send_handshake_initiation(peer, false);
            return;
        }

        let container = match peer.staged.elems.lock().unwrap().pop_front() {
            Some(c) => c,
            None => return,
        };
        if assign_nonces(peer, &container).is_none() {
            device.put_outbound_elements_container(container);
            return;
        }
        let empty = container.lock().unwrap().elems.is_empty();
        if empty {
            device.put_outbound_elements_container(container);
            continue 'top;
        }
        if peer.is_running.load(Ordering::Relaxed) {
            // send.go pushes to the encryption queue first: the container enters
            // both queues "locked" and `RoutineEncryption` unlocks it once the
            // batch is sealed.
            container.lock().unwrap().reset_ready();
            device.queue.encryption.send(Some(container.clone()));
            peer.outbound.send(Some(container));
        } else {
            device.put_outbound_elements_container(container);
        }
    }
}

/// Nonce assignment for one container in `SendStagedPackets`.
///
/// Returns `None` when the peer has no current keypair (the caller drops the
/// batch). Elements that run past `RejectAfterMessages` are recycled and left
/// out of the batch, exactly like the out-of-order container in send.go; the
/// clamped send-nonce then makes the next iteration start a handshake.
fn assign_nonces(
    peer: &Arc<Peer>,
    container: &QueueOutboundElementsContainer,
) -> Option<QueueOutboundElementsContainer> {
    let device = peer.device();
    let keypair = peer.keypairs.lock().unwrap().current()?;
    let elems = container.lock().unwrap().elems.clone();
    let mut keep = Vec::with_capacity(elems.len());
    for elem in elems {
        let mut e = elem.lock().unwrap();
        e.peer = Some(peer.clone());
        let nonce = keypair.send_nonce.fetch_add(1, Ordering::Relaxed);
        e.nonce = nonce;
        if nonce >= crate::constants::REJECT_AFTER_MESSAGES {
            // `keypair.sendNonce.Store(RejectAfterMessages)`: clamp so the value
            // can never wrap back into the valid range.
            keypair.send_nonce.store(crate::constants::REJECT_AFTER_MESSAGES, Ordering::Relaxed);
            drop(e);
            device.put_outbound_element(elem);
            continue;
        }
        e.keypair = Some(keypair.clone());
        drop(e);
        keep.push(elem);
    }
    container.lock().unwrap().elems = keep;
    Some(container.clone())
}

/// `(peer *Peer) FlushStagedPackets()`
pub fn flush_staged_packets(peer: &Arc<Peer>) {
    let device = peer.device();
    loop {
        let old = peer.staged.elems.lock().unwrap().pop_front();
        match old {
            Some(c) => device.put_outbound_elements_container(c),
            None => return,
        }
    }
}

/// `(device *Device) flushOutboundQueue(q)` — drains a stopped peer's queue.
pub fn flush_outbound_queue(device: &Arc<Device>, peer: &Arc<Peer>) {
    while let Some(c) = peer.outbound.recv_drain() {
        if let Some(c) = c {
            device.put_outbound_elements_container(c);
        }
    }
}

/// Routing target of an outbound IP packet (`device.allowedips.Lookup(dst)`).
pub fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= IPV4_HEADER_LEN => Some(IpAddr::V4([
            packet[IPV4_OFFSET_DST],
            packet[IPV4_OFFSET_DST + 1],
            packet[IPV4_OFFSET_DST + 2],
            packet[IPV4_OFFSET_DST + 3],
        ])),
        Some(6) if packet.len() >= IPV6_HEADER_LEN => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&packet[IPV6_OFFSET_DST..IPV6_OFFSET_DST + 16]);
            Some(IpAddr::V6(a))
        }
        _ => None,
    }
}

/// Helpers kept for parity with the Go `time.Since` calls.
pub fn since(t: Instant) -> Duration {
    t.elapsed()
}

/// `Keypair` re-export so `send.rs` reads like `send.go`.
pub type SendKeypair = Keypair;

/// `(device *Device) RoutineEncryption(id)` — loop over `device.queue.encryption.c`.
pub fn routine_encryption(device: Arc<Device>) {
    device.log_verbosef("Routine: encryption worker - started");
    while let Some(container) = device.queue.encryption.recv() {
        match container {
            Some(c) => encrypt_container(&device, &c),
            None => break,
        }
    }
    device.workers.done();
    device.log_verbosef("Routine: encryption worker - stopped");
}
