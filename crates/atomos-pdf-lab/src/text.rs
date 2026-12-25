// SPDX-License-Identifier: Apache-2.0

//! How far two texts of a page agree (decision 0254 section 8; the
//! research's strand C, section 6): whether the right characters came
//! out, and in the right order -- not how they were laid out.
//!
//! Both texts are first brought to one form: Unicode's compatibility
//! normalisation (NFKC), which makes a ligature its letters and a
//! full-width digit a digit, and every white-space character removed, so
//! that a layout's spaces and line breaks weigh nothing. Then:
//!
//! - the **F1 score of their characters as multisets**: the harmonic mean
//!   of the share of the candidate's characters the reference has and the
//!   share of the reference's the candidate has, each character counted
//!   as often as it occurs;
//! - the **order**: twice the length of the two texts' longest common
//!   subsequence over the sum of their lengths, on the first
//!   [`ORDER_PREFIX`] characters of each. Strand C measured order by
//!   Python's `difflib` ratio, whose Ratcliff-Obershelp matching depends on
//!   which text is first; the longest common subsequence's length is
//!   symmetric and the same in every implementation.
//!
//! Both are one for two empty texts and nought where one alone is empty.

use std::collections::BTreeMap;

use unicode_normalization::UnicodeNormalization as _;

/// How many characters of each normalised text the order is measured on.
pub const ORDER_PREFIX: usize = 3000;

/// Two texts compared.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextAgreement {
    /// The F1 score of their characters as multisets, from nought to one.
    pub f1: f64,
    /// Their order: twice the longest common subsequence's length over the
    /// sum of the lengths, from nought to one.
    pub order: f64,
}

/// `text` in the one form both are compared in: NFKC, without white space.
#[must_use]
pub fn normalised(text: &str) -> Vec<char> {
    text.nfkc()
        .filter(|character| !character.is_whitespace())
        .collect()
}

/// `candidate` compared with `reference`; symmetric, so either may be
/// either.
#[must_use]
pub fn compare(candidate: &str, reference: &str) -> TextAgreement {
    let candidate = normalised(candidate);
    let reference = normalised(reference);
    TextAgreement {
        f1: f1(&candidate, &reference),
        order: order(
            &candidate[..candidate.len().min(ORDER_PREFIX)],
            &reference[..reference.len().min(ORDER_PREFIX)],
        ),
    }
}

/// How often each character occurs.
fn counted(text: &[char]) -> BTreeMap<char, u32> {
    let mut counts = BTreeMap::new();
    for character in text {
        *counts.entry(*character).or_insert(0) += 1;
    }
    counts
}

/// A count as a float: exact below 2^32, which a text's length is.
fn float(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

/// The F1 score of two texts' characters as multisets.
fn f1(first: &[char], second: &[char]) -> f64 {
    if first.is_empty() && second.is_empty() {
        return 1.0;
    }
    if first.is_empty() || second.is_empty() {
        return 0.0;
    }
    let second_counts = counted(second);
    let common: u32 = counted(first)
        .iter()
        .map(|(character, count)| (*count).min(second_counts.get(character).copied().unwrap_or(0)))
        .sum();
    // 2PR / (P + R) with P = c / |a| and R = c / |b| is 2c / (|a| + |b|).
    2.0 * f64::from(common) / (float(first.len()) + float(second.len()))
}

/// Twice the longest common subsequence's length over the sum of the
/// lengths.
fn order(first: &[char], second: &[char]) -> f64 {
    if first.is_empty() && second.is_empty() {
        return 1.0;
    }
    let mut previous = vec![0_usize; second.len() + 1];
    let mut current = vec![0_usize; second.len() + 1];
    for a in first {
        for (index, b) in second.iter().enumerate() {
            current[index + 1] = if a == b {
                previous[index] + 1
            } else {
                previous[index + 1].max(current[index])
            };
        }
        std::mem::swap(&mut previous, &mut current);
    }
    2.0 * float(previous[second.len()]) / (float(first.len()) + float(second.len()))
}

#[cfg(test)]
mod tests {
    use super::{normalised, order};

    /// Verifies: REQ-PDF-32. Technique: equivalence partitioning.
    /// Oracle: Unicode's NFKC table (U+FB01 is "fi", U+FF11 is "1") and
    /// its `White_Space` property (U+3000, U+00A0).
    #[test]
    fn a_ligature_is_its_letters_and_white_space_weighs_nothing() {
        assert_eq!(
            normalised("\u{fb01}ne\u{3000}\u{ff11} \t\n\u{a0}x"),
            "fine1x".chars().collect::<Vec<_>>()
        );
    }

    /// Verifies: REQ-PDF-32. Technique: worked example.
    /// Oracle: the longest common subsequence of "ABCBDAB" and "BDCABA"
    /// is four long (Cormen et al., Introduction to Algorithms, 15.4).
    #[test]
    fn the_order_of_the_textbook_pair_is_its_common_subsequence() {
        let first: Vec<char> = "ABCBDAB".chars().collect();
        let second: Vec<char> = "BDCABA".chars().collect();
        assert!((order(&first, &second) - 8.0 / 13.0).abs() < 1e-15);
    }
}
