// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/rand/getrandom.rs`; `fill`, every byte, is atomos's
//! own.
//!
//! The kernel's randomness, for what is not secret: an identifier, a
//! name, the keys of a table's hashes, as std's `RandomState` draws
//! them. What stays secret is drawn from `atomos-cryptography`'s generator
//! (decision 0074), as `ci/cryptography-crates.tsv` says of the kernel's
//! randomness through the `getrandom` crate. Moved here from
//! atomos-syscall, where the one replacement names its files (decision
//! 0200, its amendment of 2026-12-24).
//!
//! Beside it, and kept apart from it by its type, [`Seeded`]: the
//! workspace's one seeded generator (§5d rule 28), numbers that repeat
//! from their seed, for what must be the same on every run or need only be
//! spread -- a simulation's course, a test's world, a candidate address
//! seeded by a card, a speaker test's noise. It is no randomness at all,
//! and it fills no bytes, so it can stand in for neither the kernel's nor
//! a secret's. It stands here, beneath atomos-cryptography, so that the
//! CI's driver and every crate that links no cryptography draw from it too
//! (decision 0200; moved from `atomos_cryptography::random`, roadmap
//! M0.517).

use crate::{Errno, raw};

/// `buffer` filled to its last byte from the kernel's randomness
/// (`getrandom(2)` without flags): waits, at a machine's start, until the
/// kernel's pool is ready, and is made again where the kernel gave fewer
/// bytes or a signal interrupted it.
///
/// # Errors
///
/// What the kernel answered otherwise.
pub fn fill(buffer: &mut [u8]) -> Result<(), Errno> {
    let mut rest = buffer;
    while !rest.is_empty() {
        let written = retried(|| raw::random::getrandom(rest))?;
        // At most the length the kernel was told (SC-3), so what follows
        // the bytes written is there to be filled.
        rest = std::mem::take(&mut rest)
            .get_mut(written..)
            .unwrap_or_default();
    }
    Ok(())
}

/// A stream of numbers that repeats from its seed: `SplitMix64` (Steele,
/// Lea and Flood, 2014, in Vigna's reference form), 64 bits a draw, which
/// passes `BigCrush` from any seed, its period 2^64.
///
/// Never for a secret, nor for anything a party must not predict: one draw
/// gives away the state, and every draw after it. Such a value is drawn
/// from `atomos-cryptography`'s generator; a stream whose course nobody
/// must guess is seeded from it, or from [`fill`].
#[derive(Debug, Clone)]
pub struct Seeded {
    state: u64,
}

impl Seeded {
    /// `SplitMix64`'s increment: 2^64 divided by the golden ratio, odd.
    const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

    /// The stream that begins at `seed`. Its first draw is `seed` mixed so
    /// that every bit of it moves about half of the draw's: the first draw
    /// of each of several seeds is a key to order by. Every seed, nought
    /// among them, begins a stream of the whole period.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next draw, of all 64 bits.
    pub fn draw(&mut self) -> u64 {
        self.state = self.state.wrapping_add(Self::GAMMA);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    /// A draw of `0..=most`, by the multiply-shift reduction (Lemire, 2019):
    /// the high word of the draw times the range's count, with no division.
    /// Each value's chance lies within 2^-64 of an equal share.
    pub fn up_to(&mut self, most: u64) -> u64 {
        // At most 2^64, and the product below 2^128: neither saturates.
        let count = u128::from(most).saturating_add(1);
        // The high word: below the count, so at most `most`.
        (u128::from(self.draw()).saturating_mul(count) >> 64) as u64
    }

    /// A draw of the unit interval `[0, 1)`: the draw's 53 high bits, a
    /// double's whole precision, each value as likely as any other.
    pub fn unit(&mut self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "53 bits fit a double's mantissa exactly"
        )]
        let mantissa = (self.draw() >> 11) as f64;
        mantissa / 9_007_199_254_740_992.0
    }

    /// `items` put in an order drawn from the stream, each of their orders
    /// as likely as any other within [`Seeded::up_to`]'s bias, at most a
    /// place's count in 2^64 a draw: Durstenfeld's form of the Fisher-Yates
    /// shuffle, the last place first, each place given one of the items
    /// at or before it by [`Seeded::up_to`].
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a draw of at most `last`, which is a usize"
            )]
            let chosen = self.up_to(last as u64) as usize;
            items.swap(last, chosen);
        }
    }
}

/// The kernel's randomness as a reader of bytes, for what takes its
/// randomness as [`std::io::Read`]: every read is a [`fill`] of the whole
/// buffer, and none ends the stream.
#[derive(Debug, Clone, Copy, Default)]
pub struct Source;

impl std::io::Read for Source {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        fill(buffer)?;
        Ok(buffer.len())
    }
}

/// `call` made again for as long as a signal interrupts it.
fn retried<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::Seeded;
    use crate::Errno;

    /// A call a signal interrupted is made again; any other answer is the
    /// caller's.
    #[test]
    fn a_call_a_signal_interrupted_is_made_again() {
        let mut answers = vec![Ok(3), Err(Errno::INTR), Err(Errno::INTR)];
        assert_eq!(super::retried(|| answers.pop().expect("an answer")), Ok(3));
        assert_eq!(super::retried(|| Err::<(), _>(Errno::IO)), Err(Errno::IO));
    }

    /// A buffer is filled to its last byte and never past it: the kernel
    /// is told the length of what is left of it, and what it answers is
    /// counted within that length, so that the bytes after a slice stay as
    /// they were.
    ///
    /// Verifies: SC-3
    #[test]
    fn a_buffer_is_filled_to_its_last_byte_and_never_twice_the_same() {
        // More than the kernel gives in one call (`getrandom(2)`: 32 MiB
        // less one byte at most), so that the call is made again.
        let mut large = vec![0_u8; 33 * 1024 * 1024];
        super::fill(&mut large).expect("filled");
        assert!(large[large.len() - 64..].iter().any(|byte| *byte != 0));
        let (mut one, mut two) = ([0_u8; 16], [0_u8; 16]);
        super::fill(&mut one).expect("filled");
        super::fill(&mut two).expect("filled");
        assert_ne!(one, two);
        super::fill(&mut []).expect("nothing to fill");
        let mut guarded = [0_u8; 48];
        super::fill(&mut guarded[..16]).expect("filled");
        assert!(guarded[16..].iter().all(|byte| *byte == 0));
    }

    /// Verifies: REQ-CRYPTO-222 (the one seeded generator is `SplitMix64`).
    /// Technique: known-answer test. Oracle: the output of Vigna's
    /// reference implementation, splitmix64.c, for seed 0.
    #[test]
    fn a_seeded_stream_draws_splitmix64_s_published_sequence() {
        let mut stream = Seeded::new(0);
        assert_eq!(
            [stream.draw(), stream.draw(), stream.draw(), stream.draw()],
            [
                0xe220_a839_7b1d_cdaf,
                0x6e78_9e6a_a1b9_65f4,
                0x06c4_5d18_8009_454f,
                0xf88b_b8a8_724c_81ec
            ]
        );
        // A copy goes on where the original is: the same draws again.
        let mut copy = stream.clone();
        assert_eq!(copy.draw(), stream.draw());
    }

    /// Verifies: REQ-CRYPTO-222 (the multiply-shift reduction). Technique:
    /// known-answer test. Oracle: floor(draw * count / 2^64) of the
    /// reference sequence, computed apart.
    #[test]
    fn a_draw_up_to_a_bound_is_the_high_word_of_the_draw_times_the_count() {
        let mut stream = Seeded::new(0);
        assert_eq!(
            [
                stream.up_to(9),
                stream.up_to(9),
                stream.up_to(9),
                stream.up_to(9)
            ],
            [8, 4, 0, 9]
        );
        // The widest range is the draw itself; the narrowest, nought.
        assert_eq!(Seeded::new(0).up_to(u64::MAX), 0xe220_a839_7b1d_cdaf);
        assert_eq!(Seeded::new(0).up_to(0), 0);
    }

    /// Verifies: REQ-CRYPTO-222 (a double of the unit interval).
    /// Technique: known-answer test. Oracle: (draw >> 11) / 2^53 of the
    /// reference sequence, computed apart.
    #[test]
    fn a_draw_of_the_unit_interval_is_the_draw_s_53_high_bits() {
        let mut stream = Seeded::new(0);
        assert_eq!(
            [stream.unit(), stream.unit(), stream.unit(), stream.unit()],
            [
                0.883_310_808_213_642_6,
                0.431_527_997_048_509_97,
                0.026_433_771_592_597_743,
                0.970_881_978_153_828_5
            ]
        );
    }

    /// Verifies: REQ-CRYPTO-222 (Durstenfeld's shuffle beside the
    /// generator). Technique: known-answer test. Oracle: Durstenfeld's
    /// steps worked by hand from the reference sequence's draws up to 3, 2
    /// and 1 for seed 0 (3, 1 and 0): [a, b, c, d] -> swap 3 and 3, swap 2
    /// and 1, swap 1 and 0.
    #[test]
    fn a_shuffle_swaps_each_place_from_the_last_with_one_drawn_at_or_before_it() {
        let mut draws = Seeded::new(0);
        assert_eq!([draws.up_to(3), draws.up_to(2), draws.up_to(1)], [3, 1, 0]);
        let mut items = ['a', 'b', 'c', 'd'];
        Seeded::new(0).shuffle(&mut items);
        assert_eq!(items, ['c', 'a', 'b', 'd']);
        // Nothing and one item have one order each, and take no draw.
        let mut stream = Seeded::new(0);
        stream.shuffle::<u8>(&mut []);
        stream.shuffle(&mut [1]);
        assert_eq!(stream.draw(), Seeded::new(0).draw());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-222 (a range never passed). Technique:
        /// property test over every seed and bound. Oracle: the bounds.
        #[test]
        fn every_draw_up_to_a_bound_keeps_to_it_and_every_unit_draw_below_one(
            seed in proptest::num::u64::ANY,
            most in proptest::num::u64::ANY,
        ) {
            let mut stream = Seeded::new(seed);
            prop_assert!(stream.up_to(most) <= most);
            let unit = stream.unit();
            prop_assert!((0.0..1.0).contains(&unit), "{}", unit);
        }

        /// Verifies: REQ-CRYPTO-222 (an order drawn, nothing lost).
        /// Technique: property test over every seed and length. Oracle: the
        /// sorted items, and a second stream of the same seed.
        #[test]
        fn a_shuffle_keeps_every_item_and_repeats_from_its_seed(
            seed in proptest::num::u64::ANY,
            length in 0_usize..64,
        ) {
            let mut items: Vec<usize> = (0..length).collect();
            Seeded::new(seed).shuffle(&mut items);
            let mut again: Vec<usize> = (0..length).collect();
            Seeded::new(seed).shuffle(&mut again);
            prop_assert_eq!(&items, &again);
            items.sort_unstable();
            prop_assert_eq!(items, (0..length).collect::<Vec<_>>());
        }
    }

    /// Verifies: REQ-CRYPTO-222 (each value an equal share). Technique:
    /// statistical test of a fixed seed. Oracle: the binomial bound,
    /// 60,000 draws of six values, each share 10,000 within five standard
    /// deviations (sqrt(60,000 * 1/6 * 5/6) = 91).
    #[test]
    fn small_ranges_are_reached_at_both_ends_in_equal_shares() {
        let mut stream = Seeded::new(7);
        let mut counts = [0u32; 6];
        for _ in 0..60_000 {
            let drawn = usize::try_from(stream.up_to(5)).expect("below six");
            counts[drawn] += 1;
        }
        assert!(
            counts.iter().all(|count| count.abs_diff(10_000) < 5 * 91),
            "{counts:?}"
        );
    }

    /// Verifies: REQ-CRYPTO-222 (each order as likely as any other).
    /// Technique: statistical test of a fixed seed. Oracle: the binomial
    /// bound, 60,000 shuffles of six orders, each share 10,000 within five
    /// standard deviations (91, as above).
    #[test]
    fn each_order_of_three_items_is_shuffled_in_an_equal_share() {
        let mut stream = Seeded::new(11);
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let mut counts = [0u32; 6];
        for _ in 0..60_000 {
            let mut items = [0, 1, 2];
            stream.shuffle(&mut items);
            let order = orders
                .iter()
                .position(|order| *order == items)
                .expect("an order of three");
            counts[order] += 1;
        }
        assert!(
            counts.iter().all(|count| count.abs_diff(10_000) < 5 * 91),
            "{counts:?}"
        );
    }

    /// The reader gives a buffer whole at every read, and the same bytes
    /// never twice: it is the kernel's randomness, whose stream has no end.
    #[test]
    fn the_source_reads_every_buffer_whole_and_never_ends() {
        use std::io::Read as _;
        let mut source = super::Source;
        let (mut one, mut two) = ([0_u8; 16], [0_u8; 16]);
        assert_eq!(source.read(&mut one).expect("read"), 16);
        source.read_exact(&mut two).expect("read");
        assert_ne!(one, two);
        assert_eq!(source.read(&mut []).expect("nothing to read"), 0);
    }
}
