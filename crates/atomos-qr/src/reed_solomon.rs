// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `correct_block` and the polynomial arithmetic under
// it by WanzenBug, under the MIT licence, and quirc's `decode.c` by Daniel
// Beer, under the ISC licence, whose notices are in this crate's
// ATTRIBUTION.md: the algorithm is theirs, over atomos's own field.

//! Reed-Solomon error correction of one block of codewords (ISO/IEC
//! 18004:2015 section 7.5.2): its syndromes -- the block read as a
//! polynomial, evaluated at alpha^0 to alpha^(n - 1) for its n error
//! correction codewords --, the error locator found from them by
//! Berlekamp-Massey, its roots by a Chien search, and each error's value
//! by Forney's formula.
//!
//! A block of n error correction codewords is at distance n + 1 from every
//! other codeword, and a decoder could mend up to n / 2 errors -- but the
//! standard keeps p of them as misdecode protection where n is small
//! (section 7.5.1, table 9: p = 3, 2, 1, 1 for 1-L, 1-M, 1-Q and 1-H, 2 for
//! 2-L, 1 for 3-L, nought elsewhere), and a block corrects at most
//! t = (n - p) / 2. A received word is corrected only where its error
//! locator has a degree within t and exactly as many roots among the
//! block's places as its degree: bounded-distance decoding, which refuses
//! a word farther than t from every codeword instead of taking it to
//! whichever codeword the locator happens to fit.

use crate::Error;
use crate::gf256::Element;

/// The length of every polynomial here: more than the 30 error correction
/// codewords a block has at most, and their syndromes.
const LENGTH: usize = 64;

/// A polynomial over GF(2^8), its coefficients from the constant term up.
type Polynomial = [Element; LENGTH];

/// Corrects `block` -- data codewords, then `parity` error correction
/// codewords, at most 30 -- in place, where it lies within `capacity`
/// codewords of a codeword; the number of codewords corrected.
///
/// # Errors
///
/// [`Error::Uncorrectable`] where its error locator's degree is above
/// `capacity`, or where the locator has not as many roots among the
/// block's places as its degree: the word is farther than `capacity` from
/// every codeword.
pub(crate) fn corrected(block: &mut [u8], parity: usize, capacity: usize) -> Result<usize, Error> {
    let Some(found) = syndromes(block, parity) else {
        return Ok(0);
    };
    let (locator, degree) = berlekamp_massey(&found, parity);
    if degree > capacity {
        return Err(Error::Uncorrectable);
    }
    // The formal derivative: the odd terms, each a degree lower.
    let mut derivative = [Element::ZERO; LENGTH];
    for (degree, coefficient) in locator.iter().enumerate().skip(1).step_by(2) {
        derivative[degree - 1] = *coefficient;
    }
    let evaluator = evaluator(&found, &locator, parity.saturating_sub(1));
    let length = block.len();
    // The roots first, every one: a locator whose roots are not all among
    // the block's places names no error pattern, and nothing is changed.
    let roots: Vec<usize> = (0..length)
        .filter(|place| {
            evaluated(&locator, Element::alpha_power(255 - place % 255)) == Element::ZERO
        })
        .collect();
    if roots.len() != degree {
        return Err(Error::Uncorrectable);
    }
    // Forney's values, every one before any is written, so that a refusal
    // changes nothing.
    let values: Vec<(usize, Element)> = roots
        .iter()
        .map(|place| {
            let inverse = Element::alpha_power(255 - place % 255);
            let value = evaluated(&evaluator, inverse).quotient(evaluated(&derivative, inverse));
            value.map(|value| (*place, value))
        })
        .collect::<Option<_>>()
        .ok_or(Error::Uncorrectable)?;
    // The word so corrected is a codeword, and no syndrome is checked
    // again: a locator of the least degree L that generates the 2t
    // syndromes (Berlekamp-Massey's), with L distinct roots among the
    // places, makes them sums of L powers of those places, which Forney's
    // values are the coefficients of. The property tests hold it
    // (`every_correction_accepted_lies_within_the_capacity_of_the_word_received`).
    for (place, value) in values {
        // The place is below the block's length.
        let codeword = &mut block[length - 1 - place];
        *codeword = (Element(*codeword) + value).0;
    }
    Ok(degree)
}

/// The syndromes of `block` for `parity` error correction codewords, or
/// `None` where all are nought: the block is a codeword.
fn syndromes(block: &[u8], parity: usize) -> Option<Polynomial> {
    let mut syndromes = [Element::ZERO; LENGTH];
    for (index, syndrome) in syndromes.iter_mut().enumerate().take(parity) {
        for (power, codeword) in block.iter().rev().enumerate() {
            *syndrome += Element(*codeword) * Element::alpha_power(index * power);
        }
    }
    syndromes
        .iter()
        .any(|syndrome| *syndrome != Element::ZERO)
        .then_some(syndromes)
}

/// The value of `polynomial` at `x`.
fn evaluated(polynomial: &Polynomial, x: Element) -> Element {
    let mut sum = Element::ZERO;
    let mut power = Element::ONE;
    for coefficient in polynomial {
        sum += *coefficient * power;
        power = power * x;
    }
    sum
}

/// The error evaluator: the product of the syndromes, from the second on,
/// and the locator, up to `degree` terms.
fn evaluator(syndromes: &Polynomial, locator: &Polynomial, degree: usize) -> Polynomial {
    let mut product = [Element::ZERO; LENGTH];
    for (left, coefficient) in locator.iter().enumerate().take(degree) {
        for (right, syndrome) in syndromes.iter().skip(1).enumerate().take(degree - left) {
            // Both are below the degree, at most 29: within the length.
            product[left + right] += *coefficient * *syndrome;
        }
    }
    product
}

/// The error locator of the first `count` syndromes, and its length: the
/// shortest linear feedback shift register that generates them
/// (Berlekamp-Massey), whose length is the number of errors it locates.
fn berlekamp_massey(syndromes: &Polynomial, count: usize) -> (Polynomial, usize) {
    let mut connection = [Element::ZERO; LENGTH];
    let mut previous = [Element::ZERO; LENGTH];
    connection[0] = Element::ONE;
    previous[0] = Element::ONE;
    let mut length = 0;
    let mut shift = 1;
    let mut last_discrepancy = Element::ONE;
    for step in 0..count.min(LENGTH) {
        // The discrepancy: the next syndrome against what the register
        // predicts from those before it.
        let mut discrepancy = syndromes[step];
        for (offset, coefficient) in connection.iter().enumerate().take(length + 1).skip(1) {
            discrepancy += *coefficient * syndromes[step - offset];
        }
        let factor = discrepancy
            .quotient(last_discrepancy)
            .unwrap_or(Element::ZERO);
        if discrepancy == Element::ZERO {
            shift += 1;
        } else if length * 2 <= step {
            let kept = connection;
            added(&mut connection, &previous, factor, shift);
            previous = kept;
            length = step + 1 - length;
            last_discrepancy = discrepancy;
            shift = 1;
        } else {
            added(&mut connection, &previous, factor, shift);
            shift += 1;
        }
    }
    (connection, length)
}

/// Adds `source` times `factor`, its terms `shift` degrees higher, to
/// `target`.
fn added(target: &mut Polynomial, source: &Polynomial, factor: Element, shift: usize) {
    for (term, coefficient) in target.iter_mut().skip(shift).zip(source) {
        *term += *coefficient * factor;
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::random::Seeded;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
    use proptest::{collection, sample};

    use super::{berlekamp_massey, corrected, syndromes};
    use crate::encode::parity;
    use crate::gf256::Element;
    use crate::versions;
    use crate::{Error, ErrorCorrectionLevel};

    /// The codeword of `data` with `parity` error correction codewords,
    /// written by the crate's one encoder.
    fn encoded(data: &[u8], parity_count: usize) -> Vec<u8> {
        let mut block = data.to_vec();
        block.extend(parity(data, parity_count));
        block
    }

    /// Every block shape the standard has: each version's and level's
    /// data codewords, error correction codewords and correction capacity,
    /// with the version and level.
    fn shapes() -> Vec<(u8, ErrorCorrectionLevel, usize, usize, usize)> {
        let mut shapes = Vec::new();
        for version in 1..=versions::HIGHEST {
            for level in [
                ErrorCorrectionLevel::Low,
                ErrorCorrectionLevel::Medium,
                ErrorCorrectionLevel::Quartile,
                ErrorCorrectionLevel::High,
            ] {
                let held = versions::version(version).expect("a version");
                let blocks = held.blocks(level);
                let capacity = versions::correction_capacity(version, level).expect("a capacity");
                shapes.push((version, level, blocks.data, blocks.parity(), capacity));
            }
        }
        shapes
    }

    /// The shapes with words between t + 1 and d - t - 1 from a codeword:
    /// an odd number of error correction codewords, or a misdecode
    /// protection; an even number without one has t + 1 = d - t.
    fn refusing_shapes() -> Vec<(u8, ErrorCorrectionLevel, usize, usize, usize)> {
        shapes()
            .into_iter()
            .filter(|(.., parity, capacity)| *parity > 2 * *capacity)
            .collect()
    }

    /// `block` with the codewords at `places` -- each below its length --
    /// added to the values, none nought.
    fn damaged(block: &[u8], places: &[usize], values: &[u8]) -> Vec<u8> {
        let mut damaged = block.to_vec();
        for (place, value) in places.iter().zip(values) {
            damaged[*place] ^= value.max(&1);
        }
        damaged
    }

    /// The places of `count` distinct codewords of a block of `length`,
    /// drawn from `draws`.
    fn distinct(draws: &[usize], length: usize, count: usize) -> Vec<usize> {
        let mut places: Vec<usize> = Vec::new();
        for draw in draws {
            let place = draw % length;
            if !places.contains(&place) {
                places.push(place);
            }
        }
        // Fill from the start where the draws repeat.
        let mut next = 0;
        while places.len() < count {
            if !places.contains(&next) {
                places.push(next);
            }
            next += 1;
        }
        places.truncate(count);
        places
    }

    /// How many codewords two blocks differ in.
    fn distance(left: &[u8], right: &[u8]) -> usize {
        left.iter()
            .zip(right)
            .filter(|(left, right)| left != right)
            .count()
    }

    /// Verifies: REQ-QR-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_codeword_has_no_syndromes_and_is_left_alone() {
        let mut block = encoded(b"atomos", 10);
        let before = block.clone();
        assert_eq!(syndromes(&block, 10), None);
        assert_eq!(corrected(&mut block, 10, 5), Ok(0));
        assert_eq!(block, before);
    }

    /// Verifies: REQ-QR-1. Technique: boundary. Oracle: specification.
    #[test]
    fn the_capacity_of_table_nine_is_corrected_and_one_more_is_refused() {
        // Version 1 at L: 7 error correction codewords, of which p = 3 are
        // misdecode protection, so t = 2 (table 9), where half the parity
        // would be 3.
        assert_eq!(
            versions::correction_capacity(1, ErrorCorrectionLevel::Low),
            Some(2)
        );
        let written = encoded(b"QR codes read here", 7);
        let mut two = damaged(&written, &[0, 9], &[0x5A, 0xA5]);
        assert_eq!(corrected(&mut two, 7, 2), Ok(2));
        assert_eq!(two, written);
        let mut three = damaged(&written, &[0, 9, 20], &[0x5A, 0xA5, 0x33]);
        let before = three.clone();
        assert_eq!(corrected(&mut three, 7, 2), Err(Error::Uncorrectable));
        assert_eq!(three, before, "a refused word is left as it was read");
    }

    /// Verifies: REQ-QR-1. Technique: boundary. Oracle: specification.
    #[test]
    fn the_misdecode_protection_is_that_of_table_nine() {
        // Table 9's p for the six blocks that have one, and the capacity t
        // the table lists beside each; every other block's t is half its
        // error correction codewords.
        let protected = [
            (1, ErrorCorrectionLevel::Low, 2),
            (1, ErrorCorrectionLevel::Medium, 4),
            (1, ErrorCorrectionLevel::Quartile, 6),
            (1, ErrorCorrectionLevel::High, 8),
            (2, ErrorCorrectionLevel::Low, 4),
            (3, ErrorCorrectionLevel::Low, 7),
        ];
        for (version, level, capacity, ..) in shapes()
            .into_iter()
            .map(|(version, level, _, parity, capacity)| (version, level, capacity, parity))
            .filter(|(version, level, ..)| {
                protected
                    .iter()
                    .any(|(other, its, _)| other == version && its == level)
            })
        {
            let expected = protected
                .iter()
                .find(|(other, its, _)| *other == version && *its == level)
                .map(|(.., capacity)| *capacity);
            assert_eq!(Some(capacity), expected, "{version}-{level}");
        }
        for (version, level, _, parity, capacity) in shapes() {
            if !protected
                .iter()
                .any(|(other, its, _)| *other == version && *its == level)
            {
                assert_eq!(capacity, parity / 2, "{version}-{level}");
            }
        }
    }

    /// Verifies: REQ-QR-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_locator_of_one_error_has_degree_one() {
        let written = encoded(b"locator", 6);
        let mut block = written;
        block[2] ^= 0x01;
        let found = syndromes(&block, 6).expect("an error");
        let (locator, degree) = berlekamp_massey(&found, 6);
        assert_eq!(degree, 1);
        assert_eq!(locator[0], Element::ONE);
        assert_ne!(locator[1], Element::ZERO);
        assert!(locator[2..].iter().all(|term| *term == Element::ZERO));
    }

    /// Verifies: REQ-QR-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_block_of_one_l_at_each_distance_is_corrected_or_refused_as_bounded_decoding_says() {
        // The regression table of archreview-r24's probe (rsprobe.tsv,
        // 200 000 trials a row): a 1-L block with 3 errors was "corrected"
        // in every trial, with 4 in 826 and with 5 in one, where the
        // standard's t is 2. Distance d = 8: up to t corrected to the
        // codeword written; from t + 1 to d - t - 1 = 5 always refused;
        // from d - t on a word may lie within t of another codeword, and
        // is then taken to it, never farther.
        let written = encoded(
            &[
                0x40, 0xC6, 0x17, 0x46, 0xF6, 0xD6, 0xF7, 0x30, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
                0xEC, 0x11, 0xEC, 0x11, 0xEC,
            ],
            7,
        );
        let mut stream = Seeded::new(0x1234_5678);
        let mut next = |bound: usize| {
            let most = u64::try_from(bound - 1).unwrap_or(0);
            usize::try_from(stream.up_to(most)).unwrap_or(0)
        };
        for errors in 1..=7 {
            let mut accepted = 0;
            for _ in 0..2000 {
                let draws: Vec<usize> = (0..16).map(|_| next(written.len())).collect();
                let values: Vec<u8> = (0..errors)
                    .map(|_| u8::try_from(next(255) + 1).unwrap_or(1))
                    .collect();
                let places = distinct(&draws, written.len(), errors);
                let received = damaged(&written, &places, &values);
                let mut block = received.clone();
                if let Ok(count) = corrected(&mut block, 7, 2) {
                    accepted += 1;
                    assert!(count <= 2 && distance(&received, &block) == count);
                    assert_eq!(syndromes(&block, 7), None, "a codeword");
                    if errors <= 2 {
                        assert_eq!(block, written);
                    }
                }
            }
            match errors {
                1 | 2 => assert_eq!(accepted, 2000, "{errors} errors"),
                3..=5 => assert_eq!(accepted, 0, "{errors} errors"),
                _ => assert!(accepted < 20, "{errors} errors: {accepted}"),
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-QR-1. Technique: property. Oracle: specification.
        #[test]
        fn every_word_within_the_capacity_is_corrected_to_its_codeword(
            shape in sample::select(shapes()),
            data in collection::vec(any::<u8>(), 154),
            draws in collection::vec(any::<usize>(), 15),
            values in collection::vec(any::<u8>(), 15),
            fraction in atomos_testkit::floats::within(0.0..=1.0_f64),
        ) {
            let (_, _, length, parity_count, capacity) = shape;
            let written = encoded(&data[..length], parity_count);
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss, reason = "a share of a capacity of at most fifteen")]
            let errors = ((capacity as f64) * fraction).round() as usize;
            let places = distinct(&draws, written.len(), errors);
            let mut block = damaged(&written, &places, &values);
            prop_assert_eq!(corrected(&mut block, parity_count, capacity), Ok(errors));
            prop_assert_eq!(block, written);
        }

        /// Verifies: REQ-QR-1. Technique: property. Oracle: specification.
        #[test]
        fn every_word_from_one_past_the_capacity_to_the_distance_less_it_is_refused(
            shape in sample::select(refusing_shapes()),
            data in collection::vec(any::<u8>(), 154),
            draws in collection::vec(any::<usize>(), 31),
            values in collection::vec(any::<u8>(), 31),
            extra in any::<usize>(),
        ) {
            // d = parity + 1: a word t + 1 to d - t - 1 from the codeword
            // written lies more than t from every codeword.
            let (_, _, length, parity_count, capacity) = shape;
            let written = encoded(&data[..length], parity_count);
            let most = parity_count - capacity;
            let errors = capacity + 1 + extra % (most - capacity);
            let places = distinct(&draws, written.len(), errors);
            let received = damaged(&written, &places, &values);
            let mut block = received.clone();
            prop_assert_eq!(corrected(&mut block, parity_count, capacity), Err(Error::Uncorrectable));
            prop_assert_eq!(block, received);
        }

        /// Verifies: REQ-QR-1. Technique: property. Oracle: invariant.
        #[test]
        fn every_correction_accepted_lies_within_the_capacity_of_the_word_received(
            shape in sample::select(shapes()),
            received in collection::vec(any::<u8>(), 196),
        ) {
            // Any word at all, most far from every codeword: what is
            // accepted is a codeword within t of it, and at most t changed.
            let (_, _, length, parity_count, capacity) = shape;
            let received = &received[..length + parity_count];
            let mut block = received.to_vec();
            if let Ok(count) = corrected(&mut block, parity_count, capacity) {
                prop_assert!(count <= capacity);
                prop_assert_eq!(distance(received, &block), count);
                prop_assert_eq!(syndromes(&block, parity_count), None);
            }
        }

        /// Verifies: REQ-QR-1. Technique: property, boundary. Oracle:
        /// specification (table 9: version 2-L, p = 2).
        #[test]
        fn a_two_l_block_five_or_six_from_its_codeword_is_refused(
            data in collection::vec(any::<u8>(), 34),
            draws in collection::vec(any::<usize>(), 12),
            values in collection::vec(any::<u8>(), 12),
            six in any::<bool>(),
        ) {
            // Version 2 at L: one block of 44 codewords, 10 of them parity,
            // t = (10 - 2) / 2 = 4; half the parity would take words five
            // away (archreview-r31: 13 random words in 20 million). Five or
            // six from the codeword written, a word is more than four from
            // every codeword (d = 11).
            let capacity = versions::correction_capacity(2, ErrorCorrectionLevel::Low)
                .expect("version 2 holds level L");
            prop_assert_eq!(capacity, 4);
            let written = encoded(&data, 10);
            let errors = if six { 6 } else { 5 };
            let places = distinct(&draws, written.len(), errors);
            let received = damaged(&written, &places, &values);
            let mut block = received.clone();
            prop_assert_eq!(corrected(&mut block, 10, capacity), Err(Error::Uncorrectable));
            prop_assert_eq!(block, received);
        }
    }
}
