// SPDX-License-Identifier: Apache-2.0

//! The three check words: a Reed-Solomon code over GF(2048) with the
//! roots `alpha`, `alpha^2` and `alpha^3`, bound to the code's header.
//!
//! A code's 24 words and its three check words are the last 27 symbols of
//! a codeword whose first symbols are the header's bytes -- `atomos`, the
//! kind, the version and the language -- which are never written down but
//! known to whoever reads: a shortened code, as SLIP-39 binds its
//! customisation string and Bech32 its human-readable part. Two codewords
//! differ in four symbols at least (the code's distance, its three check
//! symbols plus one), so the reader either detects any three wrong words
//! for certain, or corrects one and detects two -- never both at once. The
//! reader ([`crate::read`]) takes the second: it corrects one and names
//! it, and two wrong words are always refused. Three may be corrected
//! into another code; that code is then held to the byte of kind and
//! version the words carry, where the correction changed the first word,
//! and always to the public half its record holds ([`crate::Code::verify`]),
//! which another code's key never matches.
//!
//! The header binds the check, so the same 24 words written as another
//! kind's or in another language have other check words: a paper is read
//! only as what it says it is.

use crate::field::{logarithm, power, product, quotient};

/// How many check words a code has.
pub(crate) const CHECK: usize = 3;

/// How many words a code has: its 24 and its three check words.
pub(crate) const WORDS: usize = 27;

/// How many of them carry the code: 264 bits, its kind and version and
/// its 256.
pub(crate) const DATA: usize = WORDS - CHECK;

/// What the check made of the words typed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// Every word as written.
    Whole,
    /// One word wrong: the `at`-th, counted from naught, which is `value`.
    Corrected { at: usize, value: u16 },
    /// More than one word wrong -- or one, and the paper is another's.
    Broken,
}

/// The generator's coefficients, highest first, but its leading one:
/// (x - alpha)(x - alpha^2)(x - alpha^3).
fn generator() -> [u16; CHECK] {
    let mut coefficients = [1u16, 0, 0, 0];
    for root in 1..=CHECK {
        let alpha = power(root);
        let mut next = [0u16; CHECK + 1];
        for (degree, coefficient) in coefficients.iter().enumerate() {
            next[degree] ^= *coefficient;
            if degree < CHECK {
                next[degree + 1] ^= product(*coefficient, alpha);
            }
        }
        coefficients = next;
    }
    [coefficients[1], coefficients[2], coefficients[3]]
}

/// The check words of `data` under `header`: the remainder of the symbols,
/// raised by three degrees, divided by the generator.
pub(crate) fn checked(header: &[u16], data: &[u16; DATA]) -> [u16; CHECK] {
    let generator = generator();
    let mut remainder = [0u16; CHECK];
    for symbol in header.iter().chain(data) {
        let feedback = symbol ^ remainder[0];
        remainder = [remainder[1], remainder[2], 0];
        for (place, coefficient) in remainder.iter_mut().zip(generator) {
            *place ^= product(feedback, coefficient);
        }
    }
    remainder
}

/// The syndromes of the codeword `header` and `words` make: its value at
/// each root, all naught where no word is wrong.
fn syndromes(header: &[u16], words: &[u16; WORDS]) -> [u16; CHECK] {
    let mut out = [0u16; CHECK];
    for (index, syndrome) in out.iter_mut().enumerate() {
        let root = power(index + 1);
        *syndrome = header
            .iter()
            .chain(words)
            .fold(0, |value, symbol| product(value, root) ^ symbol);
    }
    out
}

/// What the check makes of `words` read under `header`: whole, one word
/// corrected, or broken.
pub(crate) fn held(header: &[u16], words: &[u16; WORDS]) -> Held {
    let [first, second, third] = syndromes(header, words);
    if first == 0 && second == 0 && third == 0 {
        return Held::Whole;
    }
    // One wrong symbol, of the value `e` at the place `X` -- alpha to the
    // power of how many symbols follow it -- makes the syndromes e X,
    // e X^2 and e X^3: X is the second over the first, and the third
    // agrees.
    if first == 0 || second == 0 || product(first, third) != product(second, second) {
        return Held::Broken;
    }
    let place = quotient(second, first);
    let following = logarithm(place);
    // A place before the words -- in the header, which nobody typed -- is
    // no correction of this code. (A header is a few dozen bytes, so the
    // codeword is far shorter than alpha's order and a place is one.)
    if following >= WORDS {
        return Held::Broken;
    }
    let at = WORDS - 1 - following;
    let error = quotient(first, place);
    Held::Corrected {
        at,
        value: words[at] ^ error,
    }
}

#[cfg(test)]
mod tests {
    use super::{CHECK, DATA, Held, WORDS, checked, held, syndromes};

    /// A codeword of `data` under `header`: the data and their check words.
    fn codeword(header: &[u16], data: &[u16; DATA]) -> [u16; WORDS] {
        let mut out = [0u16; WORDS];
        out[..DATA].copy_from_slice(data);
        out[DATA..].copy_from_slice(&checked(header, data));
        out
    }

    fn data(seed: u16) -> [u16; DATA] {
        let mut out = [0u16; DATA];
        for (index, symbol) in out.iter_mut().enumerate() {
            let index = u16::try_from(index).expect("small");
            *symbol = (seed.wrapping_mul(97) ^ index.wrapping_mul(1_237)) & 0x7ff;
        }
        out
    }

    #[test]
    fn a_codeword_s_syndromes_are_naught_and_it_holds_whole() {
        let header: Vec<u16> = b"atomos/test".iter().map(|byte| u16::from(*byte)).collect();
        for seed in 0..50 {
            let words = codeword(&header, &data(seed));
            assert_eq!(syndromes(&header, &words), [0; CHECK]);
            assert_eq!(held(&header, &words), Held::Whole);
        }
        // Without a header too: the code is the code shortened by nothing.
        assert_eq!(held(&[], &codeword(&[], &data(3))), Held::Whole);
    }

    #[test]
    fn every_single_wrong_word_is_corrected_to_the_word_written() {
        // Exhaustive for one codeword: every place, every other value.
        let header: Vec<u16> = b"atomos/test".iter().map(|byte| u16::from(*byte)).collect();
        let words = codeword(&header, &data(7));
        for at in 0..WORDS {
            for value in 0..2048u16 {
                if value == words[at] {
                    continue;
                }
                let mut typed = words;
                typed[at] = value;
                assert_eq!(
                    held(&header, &typed),
                    Held::Corrected {
                        at,
                        value: words[at]
                    },
                    "{at}: {value}"
                );
            }
        }
    }

    #[test]
    fn a_codeword_under_another_header_is_no_correction_of_this_one() {
        // The same words read under a header that differs in one byte: the
        // place of the difference is before the words, so nothing is
        // corrected.
        let header: Vec<u16> = b"atomos/one".iter().map(|byte| u16::from(*byte)).collect();
        let other: Vec<u16> = b"atomos/onf".iter().map(|byte| u16::from(*byte)).collect();
        let words = codeword(&header, &data(11));
        assert_eq!(held(&other, &words), Held::Broken);
    }

    #[test]
    fn two_wrong_words_are_detected_and_never_corrected() {
        let header: Vec<u16> = b"atomos/test".iter().map(|byte| u16::from(*byte)).collect();
        let words = codeword(&header, &data(5));
        for first in 0..WORDS {
            for second in first + 1..WORDS {
                for by in [1u16, 0x2a5, 0x7ff] {
                    let mut typed = words;
                    typed[first] ^= by;
                    typed[second] ^= by.rotate_left(3) & 0x7ff | 1;
                    assert_eq!(held(&header, &typed), Held::Broken, "{first}, {second}");
                }
            }
        }
    }
}
