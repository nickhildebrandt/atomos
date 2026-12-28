// SPDX-License-Identifier: Apache-2.0

//! The filter in front of the automaton: where the automaton stands at its
//! root, no literal is under way, so a position where no literal can begin
//! is passed over without it. Each literal's first bytes, ASCII's case
//! folded, are marked in tables by their length -- one byte exactly, two
//! bytes exactly, three bytes hashed, the first four of a longer literal
//! hashed -- and four bytes of the text, folded together by word
//! arithmetic, are tested against them at once. A literal sensitive to
//! case is marked folded too: the filter may pass a position the automaton
//! then finds nothing at, never pass over one where a literal begins. The
//! idea is the prefilter of the `aho-corasick` and `memchr` crates and of
//! Hyperscan's FDR (Wang et al., NSDI 2019): look at the text where it is
//! cheap, and start the automaton only where it may find something.

/// The bits of a table of four bytes' hashes, at the least.
const FEWEST_BITS: u32 = 12;

/// The bits of a table of four bytes' hashes, at the most: 256 KiB.
const MOST_BITS: u32 = 21;

/// The bits of a table of three bytes' hashes.
const TRIPLE_BITS: u32 = 16;

/// The multiplier of the hashes, Knuth's for 32 bits.
const MULTIPLIER: u32 = 0x9E37_79B1;

/// The filter of a literal set.
#[derive(Debug, Clone)]
pub(crate) struct Filter {
    /// Whether a literal begins with each byte, folded.
    starts: [bool; 256],
    /// Whether a literal of one byte is each byte, folded.
    singles: [bool; 256],
    /// Whether a literal of two bytes is each pair, folded: 65,536 bits.
    pairs: Vec<u64>,
    /// The hashes of the literals of three bytes, folded.
    triples: Vec<u64>,
    /// The hashes of the first four bytes of the longer literals, folded.
    quads: Vec<u64>,
    /// The bits of a hash into `quads`.
    quad_bits: u32,
    /// Which tables hold anything.
    tiers: Tiers,
}

/// Which of a filter's tables hold anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag a table, read apart in the filter's test"
)]
struct Tiers {
    /// Literals of one byte.
    singles: bool,
    /// Literals of two bytes.
    pairs: bool,
    /// Literals of three bytes.
    triples: bool,
    /// Literals of four bytes or more.
    quads: bool,
}

impl Filter {
    /// The filter of `keys`, each a literal's bytes folded and none empty.
    pub(crate) fn new(keys: &[Vec<u8>]) -> Self {
        let longer = keys.iter().filter(|key| key.len() >= 4).count();
        let quad_bits = (longer.saturating_mul(32).max(1) - 1).bit_width();
        let quad_bits = quad_bits.clamp(FEWEST_BITS, MOST_BITS);
        let mut filter = Self {
            starts: [false; 256],
            singles: [false; 256],
            pairs: vec![0; 1 << 10],
            triples: vec![0; 1 << (TRIPLE_BITS - 6)],
            quads: vec![0; 1 << (quad_bits - 6)],
            quad_bits,
            tiers: Tiers::default(),
        };
        // A key is never empty (the set refuses an empty literal).
        for (first, key) in keys
            .iter()
            .filter_map(|key| key.first().map(|&first| (first, key)))
        {
            filter.starts[usize::from(first)] = true;
            let word = key
                .iter()
                .take(4)
                .enumerate()
                .fold(0_u32, |word, (at, &byte)| {
                    word | (u32::from(byte) << (8 * at))
                });
            match key.len() {
                1 => {
                    filter.singles[usize::from(first)] = true;
                    filter.tiers.singles = true;
                }
                2 => {
                    mark(&mut filter.pairs, word as usize);
                    filter.tiers.pairs = true;
                }
                3 => {
                    mark(&mut filter.triples, hashed(word, TRIPLE_BITS));
                    filter.tiers.triples = true;
                }
                _ => {
                    mark(&mut filter.quads, hashed(word, quad_bits));
                    filter.tiers.quads = true;
                }
            }
        }
        filter
    }

    /// Whether a literal may begin where the four bytes of `word` begin,
    /// `word` folded and its first byte lowest.
    #[inline]
    fn may_begin(&self, word: u32) -> bool {
        (self.tiers.quads && marked(&self.quads, hashed(word, self.quad_bits)))
            || (self.tiers.singles && self.singles[(word & 0xFF) as usize])
            || (self.tiers.pairs && marked(&self.pairs, (word & 0xFFFF) as usize))
            || (self.tiers.triples
                && marked(&self.triples, hashed(word & 0x00FF_FFFF, TRIPLE_BITS)))
    }

    /// The first position from `at` on where a literal may begin in
    /// `haystack`, or its length. Within the last three bytes, where a
    /// literal may go on past the end, a position passes where any literal
    /// begins with its byte.
    #[inline]
    pub(crate) fn skip(&self, haystack: &[u8], mut at: usize) -> usize {
        for window in haystack.get(at..).unwrap_or(&[]).windows(4) {
            // A window of four is four bytes.
            let word = folded(u32::from_le_bytes([
                window[0], window[1], window[2], window[3],
            ]));
            if self.may_begin(word) {
                return at;
            }
            at += 1;
        }
        while let Some(&byte) = haystack.get(at) {
            if self.starts[usize::from(byte.to_ascii_lowercase())] {
                return at;
            }
            at += 1;
        }
        at
    }

    /// The bytes the filter's tables take.
    pub(crate) fn memory(&self) -> usize {
        (self.pairs.len() + self.triples.len() + self.quads.len()) * 8 + 512
    }
}

/// `word`'s four bytes with ASCII's capital letters made small, by word
/// arithmetic: a byte's top bit after adding is set where it is at or above
/// `A`, and where it is above `Z`.
#[inline]
pub(crate) fn folded(word: u32) -> u32 {
    let ascii = !word & 0x8080_8080;
    let heptets = word & 0x7F7F_7F7F;
    let at_least_a = heptets + 0x3F3F_3F3F;
    let above_z = heptets + 0x2525_2525;
    let capital = at_least_a & !above_z & ascii;
    word | (capital >> 2)
}

/// The hash of `word` in `bits` bits.
#[inline]
fn hashed(word: u32, bits: u32) -> usize {
    (word.wrapping_mul(MULTIPLIER) >> (32 - bits)) as usize
}

/// Sets bit `bit` of `table`.
fn mark(table: &mut [u64], bit: usize) {
    // A bit is a hash of the table's own width (`hashed`).
    table[bit / 64] |= 1 << (bit % 64);
}

/// Whether bit `bit` of `table` is set.
#[inline]
fn marked(table: &[u64], bit: usize) -> bool {
    table
        .get(bit / 64)
        .is_some_and(|word| word & (1 << (bit % 64)) != 0)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Filter, folded};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PATTERN-1. Technique: property. Oracle: reference.
        #[test]
        fn word_arithmetic_folds_each_byte_as_ascii_does(word in any::<u32>()) {
            let expected = u32::from_le_bytes(word.to_le_bytes().map(|byte| byte.to_ascii_lowercase()));
            assert_eq!(folded(word), expected);
        }

        /// Verifies: REQ-PATTERN-1. Technique: property. Oracle: invariant.
        #[test]
        fn the_filter_never_passes_over_a_literal_s_beginning(
            keys in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..7), 1..20),
            text in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let keys: Vec<Vec<u8>> = keys.into_iter().map(|key| key.to_ascii_lowercase()).collect();
            let filter = Filter::new(&keys);
            let lowered = text.to_ascii_lowercase();
            let mut at = 0;
            while at < text.len() {
                let next = filter.skip(&text, at);
                for skipped in at..next {
                    for key in &keys {
                        assert!(!lowered[skipped..].starts_with(key), "{key:?} at {skipped}");
                    }
                }
                at = next + 1;
            }
        }
    }

    /// Verifies: REQ-PATTERN-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_of_no_literal_s_bytes_is_passed_over_whole() {
        let filter = Filter::new(&[
            b"needle".to_vec(),
            b"ab".to_vec(),
            b"x".to_vec(),
            b"q7z".to_vec(),
        ]);
        assert_eq!(filter.skip(b"-------------", 0), 13);
        assert_eq!(filter.skip(b"----NEEDLE---", 0), 4);
        assert_eq!(filter.skip(b"------AB", 0), 6);
        assert_eq!(filter.skip(b"---x---", 0), 3);
        assert_eq!(filter.skip(b"-q7z----", 0), 1);
        assert_eq!(filter.skip(b"---n", 0), 3);
        assert!(filter.memory() > 0);
    }
}
