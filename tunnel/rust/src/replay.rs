//! Anti-replay filter (RFC 6479) for transport message counters.

const BLOCK_BITS: usize = 64;
const BLOCK_LOG: u64 = 6;
const RING_BLOCKS: usize = 128;
const WINDOW_SIZE: u64 = (RING_BLOCKS as u64 - 1) * BLOCK_BITS as u64;

#[derive(Clone)]
pub struct ReplayFilter {
    last: u64,
    ring: [u64; RING_BLOCKS],
}

impl Default for ReplayFilter {
    fn default() -> Self {
        ReplayFilter { last: 0, ring: [0; RING_BLOCKS] }
    }
}

impl ReplayFilter {
    pub fn reset(&mut self) {
        self.last = 0;
        self.ring = [0; RING_BLOCKS];
    }

    /// Returns true when `counter` is fresh (and records it).
    pub fn validate_counter(&mut self, counter: u64, limit: u64) -> bool {
        if counter >= limit {
            return false;
        }
        let block_mask = (RING_BLOCKS - 1) as u64;
        let bit_mask = (BLOCK_BITS - 1) as u64;
        let index_block = counter >> BLOCK_LOG;
        if counter > self.last {
            let current = self.last >> BLOCK_LOG;
            let mut diff = index_block - current;
            if diff > RING_BLOCKS as u64 {
                diff = RING_BLOCKS as u64;
            }
            let mut i = current + 1;
            while i <= current + diff {
                self.ring[(i & block_mask) as usize] = 0;
                i += 1;
            }
            self.last = counter;
        } else if self.last - counter > WINDOW_SIZE {
            return false;
        }
        let index_block = (index_block & block_mask) as usize;
        let index_bit = counter & bit_mask;
        let old = self.ring[index_block];
        let new = old | (1u64 << index_bit);
        self.ring[index_block] = new;
        old != new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_rejects() {
        let mut f = ReplayFilter::default();
        assert!(f.validate_counter(0, 1 << 60));
        assert!(!f.validate_counter(0, 1 << 60));
        assert!(f.validate_counter(1, 1 << 60));
        assert!(f.validate_counter(100, 1 << 60));
        // within window, previously unseen
        assert!(f.validate_counter(50, 1 << 60));
        // replayed
        assert!(!f.validate_counter(50, 1 << 60));
        // beyond the window
        assert!(!f.validate_counter(0, 1 << 60));
        // counter limit
        assert!(!f.validate_counter(1 << 60, 1 << 60));
    }

    #[test]
    fn large_jump_clears_ring() {
        let mut f = ReplayFilter::default();
        assert!(f.validate_counter(1, 1 << 60));
        assert!(f.validate_counter(100_000, 1 << 60));
        assert!(f.validate_counter(100_001, 1 << 60));
    }
}
