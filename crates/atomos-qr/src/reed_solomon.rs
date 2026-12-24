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
//! by Forney's formula. A block corrects up to n / 2 codewords in error.

use crate::Error;
use crate::gf256::Element;

/// The length of every polynomial here: more than the 30 error correction
/// codewords a block has at most, and their syndromes.
const LENGTH: usize = 64;

/// A polynomial over GF(2^8), its coefficients from the constant term up.
type Polynomial = [Element; LENGTH];

/// Corrects `block` -- data codewords, then `parity` error correction
/// codewords, at most 30 -- in place.
///
/// # Errors
///
/// [`Error::Uncorrectable`] where its errors are more than it corrects.
pub(crate) fn corrected(block: &mut [u8], parity: usize) -> Result<(), Error> {
    let Some(found) = syndromes(block, parity) else {
        return Ok(());
    };
    let locator = berlekamp_massey(&found, parity);
    // The formal derivative: the odd terms, each a degree lower.
    let mut derivative = [Element::ZERO; LENGTH];
    for (degree, coefficient) in locator.iter().enumerate().skip(1).step_by(2) {
        derivative[degree - 1] = *coefficient;
    }
    let evaluator = evaluator(&found, &locator, parity.saturating_sub(1));
    let length = block.len();
    for place in 0..length {
        let inverse = Element::alpha_power(255 - place % 255);
        if evaluated(&locator, inverse) != Element::ZERO {
            continue;
        }
        let value = evaluated(&evaluator, inverse)
            .quotient(evaluated(&derivative, inverse))
            .ok_or(Error::Uncorrectable)?;
        // The place is below the block's length.
        let codeword = &mut block[length - 1 - place];
        *codeword = (Element(*codeword) + value).0;
    }
    match syndromes(block, parity) {
        None => Ok(()),
        Some(_) => Err(Error::Uncorrectable),
    }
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

/// The error locator of the first `count` syndromes: the shortest linear
/// feedback shift register that generates them (Berlekamp-Massey).
fn berlekamp_massey(syndromes: &Polynomial, count: usize) -> Polynomial {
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
    connection
}

/// Adds `source` times `factor`, its terms `shift` degrees higher, to
/// `target`.
fn added(target: &mut Polynomial, source: &Polynomial, factor: Element, shift: usize) {
    for (term, coefficient) in target.iter_mut().skip(shift).zip(source) {
        *term += *coefficient * factor;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};
    use proptest::{collection, sample};

    use super::{berlekamp_massey, corrected, syndromes};
    use crate::Error;
    use crate::gf256::Element;

    /// The `parity` error correction codewords a systematic encoder writes
    /// after `data`: the remainder of the data, shifted, divided by the
    /// generator polynomial whose roots are alpha^0 to alpha^(parity - 1)
    /// (section 7.5.2) -- an encoder written for the tests alone.
    pub(crate) fn parity_of(data: &[u8], parity: usize) -> Vec<u8> {
        let mut generator = vec![Element::ONE];
        for root in 0..parity {
            let root = Element::alpha_power(root);
            generator.push(Element::ZERO);
            for index in (1..generator.len()).rev() {
                let carried = generator[index - 1] * root;
                generator[index] += carried;
            }
        }
        let mut remainder: Vec<Element> = data.iter().map(|byte| Element(*byte)).collect();
        remainder.resize(data.len() + parity, Element::ZERO);
        for index in 0..data.len() {
            let leading = remainder[index];
            for (offset, coefficient) in generator.iter().enumerate() {
                remainder[index + offset] += *coefficient * leading;
            }
        }
        remainder[data.len()..]
            .iter()
            .map(|element| element.0)
            .collect()
    }

    /// The codeword of `data` with `parity` error correction codewords.
    fn encoded(data: &[u8], parity: usize) -> Vec<u8> {
        let mut block = data.to_vec();
        block.extend(parity_of(data, parity));
        block
    }

    #[test]
    fn the_encoder_writes_the_standard_s_example() {
        // ISO/IEC 18004:2015 annex I.3: "01234567" at version 1-M, its 16
        // data codewords and their 10 error correction codewords.
        let data = [
            0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
            0xEC, 0x11,
        ];
        assert_eq!(
            parity_of(&data, 10),
            [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]
        );
    }

    #[test]
    fn a_codeword_has_no_syndromes_and_is_left_alone() {
        let mut block = encoded(b"atomos", 10);
        let before = block.clone();
        assert_eq!(syndromes(&block, 10), None);
        assert_eq!(corrected(&mut block, 10), Ok(()));
        assert_eq!(block, before);
    }

    #[test]
    fn half_the_parity_in_errors_is_corrected() {
        let written = encoded(b"QR codes read by atomos", 10);
        let mut block = written.clone();
        for place in [0, 7, 13, 20, 30] {
            block[place] ^= 0x5A;
        }
        assert_eq!(corrected(&mut block, 10), Ok(()));
        assert_eq!(block, written);
    }

    #[test]
    fn more_errors_than_half_the_parity_are_uncorrectable() {
        let mut block = encoded(b"QR codes read by atomos", 10);
        for place in [0, 3, 7, 13, 20, 30] {
            block[place] ^= 0xFF;
        }
        assert_eq!(corrected(&mut block, 10), Err(Error::Uncorrectable));
    }

    #[test]
    fn the_locator_of_one_error_has_degree_one() {
        let written = encoded(b"locator", 6);
        let mut block = written;
        block[2] ^= 0x01;
        let found = syndromes(&block, 6).expect("an error");
        let locator = berlekamp_massey(&found, 6);
        assert_eq!(locator[0], Element::ONE);
        assert_ne!(locator[1], Element::ZERO);
        assert!(locator[2..].iter().all(|term| *term == Element::ZERO));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_errors_up_to_half_the_parity_are_corrected(
            data in collection::vec(any::<u8>(), 1..120),
            parity in sample::select(vec![2_usize, 7, 10, 16, 22, 26, 30]),
            errors in collection::vec((any::<usize>(), 1..=255_u8), 0..15),
        ) {
            let written = encoded(&data, parity);
            let mut block = written.clone();
            let mut places: Vec<usize> = errors.iter().map(|(place, _)| place % block.len()).collect();
            places.sort_unstable();
            places.dedup();
            places.truncate(parity / 2);
            for (place, (_, value)) in places.iter().zip(&errors) {
                block[*place] ^= value;
            }
            prop_assert_eq!(corrected(&mut block, parity), Ok(()));
            prop_assert_eq!(block, written);
        }
    }
}
