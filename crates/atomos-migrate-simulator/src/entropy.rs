// SPDX-License-Identifier: Apache-2.0

//! The simulation's one source of chance: a tape of bytes read first, then
//! the workspace's one seeded stream
//! ([`atomos_syscall_process::random::Seeded`], roadmap M16.12), the same
//! numbers for the same seed on every machine. A fuzz target hands its
//! input as the tape, so that a mutated byte changes one choice of the
//! adversary and the rest follow from the seed.

use atomos_syscall_process::random::Seeded;

/// The simulation's chance.
#[derive(Debug, Clone)]
pub struct Entropy {
    /// The tape, read a byte a choice until it ends.
    tape: Vec<u8>,
    /// Where on the tape the next choice is read.
    read: usize,
    /// The stream drawn from once the tape has ended.
    stream: Seeded,
}

impl Entropy {
    /// Chance from `seed` alone.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self::with_tape(seed, Vec::new())
    }

    /// Chance that reads `tape` first, a byte a choice, then `seed`'s.
    #[must_use]
    pub fn with_tape(seed: u64, tape: Vec<u8>) -> Self {
        Self {
            tape,
            read: 0,
            stream: Seeded::new(seed),
        }
    }

    /// A number below `bound`, uniform but for a bias below 2^-32 (the
    /// high half of a 64-by-64-bit product, Lemire's reduction); zero
    /// where `bound` is zero. A byte of the tape, while it lasts, is the
    /// number scaled onto the range; then the stream's draw below it.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        let Some(&byte) = self.tape.get(self.read) else {
            return self.stream.up_to(bound - 1);
        };
        self.read += 1;
        // The byte's 256 values spread over the whole 64 bits.
        let draw = u64::from(byte).wrapping_mul(0x0101_0101_0101_0101);
        let product = u128::from(draw) * u128::from(bound);
        u64::try_from(product >> 64).unwrap_or(bound - 1)
    }

    /// A number from `low` to `high`, both included.
    pub fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.below(high.saturating_sub(low).saturating_add(1))
    }

    /// Whether a chance of `per_mille` in a thousand comes up.
    pub fn chance(&mut self, per_mille: u16) -> bool {
        self.below(1000) < u64::from(per_mille)
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::random::Seeded;

    use super::Entropy;

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: the
    /// seeded stream of the same seed, drawn apart.
    #[test]
    fn past_the_tape_each_draw_is_the_seeded_stream_s() {
        let mut entropy = Entropy::with_tape(7, vec![3]);
        assert_eq!(entropy.below(256), 3);
        let mut stream = Seeded::new(7);
        for bound in [1, 2, 10, 1000, u64::MAX] {
            assert_eq!(entropy.below(bound), stream.up_to(bound - 1));
        }
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: boundary. Oracle: specification.
    #[test]
    fn a_draw_stays_in_its_range_and_reads_the_tape_first() {
        let mut entropy = Entropy::with_tape(7, vec![0, 255, 128]);
        // The tape: its least, its most and its middle, scaled.
        assert_eq!(entropy.below(10), 0);
        assert_eq!(entropy.below(10), 9);
        assert_eq!(entropy.below(10), 5);
        // Boundary: no range, and a range of one.
        assert_eq!(entropy.below(0), 0);
        assert_eq!(entropy.below(1), 0);
        for _ in 0..1000 {
            let drawn = entropy.between(3, 5);
            assert!((3..=5).contains(&drawn), "{drawn}");
        }
        assert!(!entropy.chance(0));
        assert!(entropy.chance(1000));
    }
}
