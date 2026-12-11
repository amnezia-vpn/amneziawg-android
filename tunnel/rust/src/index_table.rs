//! Port of `device/indextable.go`.

use crate::noise_proto::Handshake;
use crate::peer::Peer;
use crate::rand;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Default)]
pub struct IndexTableEntry {
    pub peer: Option<Arc<Peer>>,
    pub handshake: Option<Arc<Mutex<Handshake>>>,
    pub keypair: Option<Arc<crate::keypair::Keypair>>,
}

#[derive(Default)]
pub struct IndexTable {
    table: RwLock<HashMap<u32, IndexTableEntry>>,
}

/// `randUint32()`
fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    rand::fill(&mut b);
    u32::from_le_bytes(b)
}

impl IndexTable {
    pub fn init(&self) {
        self.table.write().unwrap().clear();
    }

    pub fn delete(&self, index: u32) {
        self.table.write().unwrap().remove(&index);
    }

    pub fn swap_index_for_keypair(&self, index: u32, keypair: Arc<crate::keypair::Keypair>) {
        let mut t = self.table.write().unwrap();
        if let Some(entry) = t.get(&index) {
            let peer = entry.peer.clone();
            t.insert(
                index,
                IndexTableEntry { peer, handshake: None, keypair: Some(keypair) },
            );
        }
    }

    pub fn new_index_for_handshake(
        &self,
        peer: Arc<Peer>,
        handshake: Arc<Mutex<Handshake>>,
    ) -> Result<u32, String> {
        loop {
            let index = rand_u32();
            if self.table.read().unwrap().contains_key(&index) {
                continue;
            }
            let mut t = self.table.write().unwrap();
            if t.contains_key(&index) {
                continue;
            }
            t.insert(
                index,
                IndexTableEntry { peer: Some(peer.clone()), handshake: Some(handshake), keypair: None },
            );
            return Ok(index);
        }
    }

    pub fn lookup(&self, id: u32) -> IndexTableEntry {
        self.table.read().unwrap().get(&id).cloned().unwrap_or_default()
    }
}
