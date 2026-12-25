// SPDX-License-Identifier: Apache-2.0

//! The simulation's one source of chance: a tape of bytes read first, then
//! a seeded generator of atomos's own (no new dependency, roadmap M16.12).
//!
//! The generator is `SplitMix64` (Steele, Lea and Flood, "Fast splittable
//! pseudorandom number generators", OOPSLA 2014): one 64-bit state, the
//! same numbers for the same seed on every machine. A fuzz target hands
//! its input as the tape, so that a mutated byte changes one choice of the
//! adversary and the rest follow from the seed.

/// The simulation's chance.
#[derive(Debug, Clone)]
pub struct Entropy {
    /// The tape, read a byte a choice until it ends.
    tape: Vec<u8>,
    /// Where on the tape the next choice is read.
    read: usize,
    /// `SplitMix64`'s state.
    state: u64,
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
            state: seed,
        }
    }

    /// The next 64 bits of the generator.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number below `bound`, uniform but for a bias below 2^-32 (the
    /// high half of a 64-by-64-bit product, Lemire's reduction); zero
    /// where `bound` is zero. A byte of the tape, while it lasts, is the
    /// number scaled onto the range.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        let draw = match self.tape.get(self.read) {
            Some(&byte) => {
                self.read += 1;
                // The byte's 256 values spread over the whole 64 bits.
                u64::from(byte).wrapping_mul(0x0101_0101_0101_0101)
            }
            None => self.next_u64(),
        };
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
    use super::Entropy;

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn the_generator_gives_splitmix64_s_published_numbers() {
        // The reference sequence of SplitMix64 for the seed 0 (as in the
        // reference implementation by Vigna, splitmix64.c).
        let mut entropy = Entropy::new(0);
        assert_eq!(entropy.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(entropy.next_u64(), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(entropy.next_u64(), 0x06c4_5d18_8009_454f);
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
