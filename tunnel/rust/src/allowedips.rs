//! AllowedIPs routing table.
//!
//! The table maps IP prefixes to peers and answers "which peer owns this route?".
//! We use a flat, prefix-length-sorted list: configuration sizes are small
//! (a handful of routes per peer) and longest-prefix match is a single scan.
//! Values are peer ids, which keeps the table trivially `Send + Sync`.

use crate::uapi::{IpAddr, IpPrefix};

#[derive(Default)]
pub struct AllowedIps {
    entries: Vec<(IpPrefix, u64)>, // sorted by descending prefix length
}

fn matches(prefix: &IpPrefix, ip: &IpAddr) -> bool {
    let pb = prefix.addr.octets();
    let ib = ip.octets();
    if pb.len() != ib.len() {
        return false;
    }
    let full = (prefix.bits / 8) as usize;
    for i in 0..full {
        if pb[i] != ib[i] {
            return false;
        }
    }
    let rem = prefix.bits % 8;
    if rem > 0 {
        let mask = 0xffu8 << (8 - rem);
        if (pb[full] & mask) != (ib[full] & mask) {
            return false;
        }
    }
    true
}

impl AllowedIps {
    pub fn insert(&mut self, prefix: IpPrefix, peer: u64) {
        if let Some(slot) = self.entries.iter_mut().find(|(p, _)| *p == prefix) {
            slot.1 = peer;
            return;
        }
        self.entries.push((prefix, peer));
        self.entries.sort_by(|a, b| b.0.bits.cmp(&a.0.bits));
    }

    pub fn remove(&mut self, prefix: IpPrefix, peer: u64) {
        self.entries.retain(|(p, id)| !(*p == prefix && *id == peer));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<u64> {
        for (prefix, peer) in &self.entries {
            if matches(prefix, &ip) {
                return Some(*peer);
            }
        }
        None
    }

    pub fn prefixes_for(&self, peer: u64) -> Vec<IpPrefix> {
        self.entries.iter().filter(|(_, id)| *id == peer).map(|(p, _)| *p).collect()
    }

    pub fn remove_peer(&mut self, peer: u64) {
        self.entries.retain(|(_, id)| *id != peer);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Look up the destination (outbound) or source (inbound) address of an IP packet.
    pub fn lookup_packet(&self, packet: &[u8]) -> Option<(u64, IpAddr)> {
        if packet.is_empty() {
            return None;
        }
        match packet[0] >> 4 {
            4 => {
                if packet.len() < 20 {
                    return None;
                }
                let ip = IpAddr::V4([packet[16], packet[17], packet[18], packet[19]]);
                self.lookup(ip).map(|p| (p, ip))
            }
            6 => {
                if packet.len() < 40 {
                    return None;
                }
                let mut a = [0u8; 16];
                a.copy_from_slice(&packet[24..40]);
                let ip = IpAddr::V6(a);
                self.lookup(ip).map(|p| (p, ip))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        crate::uapi::parse_ip(s).unwrap()
    }
    fn p(s: &str) -> IpPrefix {
        IpPrefix::parse(s).unwrap()
    }

    #[test]
    fn longest_prefix_wins() {
        let mut t = AllowedIps::default();
        t.insert(p("0.0.0.0/0"), 1);
        t.insert(p("10.0.0.0/8"), 2);
        t.insert(p("10.1.0.0/16"), 3);
        assert_eq!(t.lookup(ip("8.8.8.8")), Some(1));
        assert_eq!(t.lookup(ip("10.2.3.4")), Some(2));
        assert_eq!(t.lookup(ip("10.1.2.3")), Some(3));
        t.remove(p("10.1.0.0/16"), 3);
        assert_eq!(t.lookup(ip("10.1.2.3")), Some(2));
        assert_eq!(t.prefixes_for(2), vec![p("10.0.0.0/8")]);
    }

    #[test]
    fn v6_and_removal() {
        let mut t = AllowedIps::default();
        t.insert(p("2001:db8::/32"), 7);
        t.insert(p("::/0"), 8);
        assert_eq!(t.lookup(ip("2001:db8::1")), Some(7));
        assert_eq!(t.lookup(ip("2001:dead::1")), Some(8));
        assert_eq!(t.prefixes_for(7), vec![p("2001:db8::/32")]);
        t.remove_peer(7);
        assert_eq!(t.lookup(ip("2001:db8::1")), Some(8));
    }

    #[test]
    fn packet_lookup() {
        let mut t = AllowedIps::default();
        t.insert(p("192.0.2.0/24"), 42);
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[16..20].copy_from_slice(&[192, 0, 2, 7]);
        assert_eq!(t.lookup_packet(&pkt).map(|(p, _)| p), Some(42));
        t.remove_peer(42);
        assert_eq!(t.lookup_packet(&pkt), None);
    }
}
