// SPDX-License-Identifier: Apache-2.0

//! The agreement of two texts: its properties over any text, and worked
//! examples of the F1 score and the order.

use atomos_pdf_lab::text::{ORDER_PREFIX, compare};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-32. Technique: property-based testing.
    /// Oracle: the metric's definition -- a text agrees perfectly with
    /// itself, and with itself laid out otherwise.
    #[test]
    fn a_text_agrees_perfectly_with_itself(text in "\\PC{0,200}") {
        let same = compare(&text, &text);
        prop_assert_eq!(same.f1.to_bits(), 1.0_f64.to_bits());
        prop_assert_eq!(same.order.to_bits(), 1.0_f64.to_bits());
    }

    /// Verifies: REQ-PDF-32. Technique: property-based testing.
    /// Oracle: the metric's definition -- white space weighs nothing, so a
    /// text broken into lines and spaced agrees perfectly with itself. Its
    /// characters are ones no neighbour composes with under NFKC, which a
    /// space put between would otherwise keep apart.
    #[test]
    fn a_text_laid_out_otherwise_agrees_perfectly(
        text in "[a-zA-Z0-9.,;!?\u{e4}\u{f6}\u{fc}\u{df}\u{e9}\u{f1}\u{4e00}-\u{4e20}]{0,200}",
    ) {
        let spaced: String = text.chars().flat_map(|c| [c, ' ']).collect();
        let relaid = compare(&spaced.replace(' ', "\n  "), &text);
        prop_assert_eq!(relaid.f1.to_bits(), 1.0_f64.to_bits());
        prop_assert_eq!(relaid.order.to_bits(), 1.0_f64.to_bits());
    }

    /// Verifies: REQ-PDF-32. Technique: property-based testing.
    /// Oracle: the metric's definition -- symmetric to the bit, between
    /// nought and one, and the order never above the F1 score, since a
    /// common subsequence is a common multiset.
    #[test]
    fn the_measures_are_symmetric_and_bounded(first in "\\PC{0,120}", second in "\\PC{0,120}") {
        let there = compare(&first, &second);
        let back = compare(&second, &first);
        prop_assert_eq!(there, back);
        prop_assert!((0.0..=1.0).contains(&there.f1));
        prop_assert!((0.0..=1.0).contains(&there.order));
        prop_assert!(there.order <= there.f1 + 1e-12);
    }
}

/// Verifies: REQ-PDF-32. Technique: worked example.
/// Oracle: F1 and the order counted by hand -- "abc" against "cab": every
/// character found (F1 one), "ab" the longest common subsequence (order
/// 2 * 2 / 6).
#[test]
fn the_same_characters_in_another_order_are_found_but_out_of_order() {
    let compared = compare("abc", "cab");
    assert_eq!(compared.f1.to_bits(), 1.0_f64.to_bits());
    assert!((compared.order - 4.0 / 6.0).abs() < 1e-15);
}

/// Verifies: REQ-PDF-32. Technique: worked example.
/// Oracle: F1 counted by hand on multisets -- "aab" against "abb": two
/// characters common of three each, F1 = 2 * 2 / 6.
#[test]
fn characters_count_as_often_as_they_occur() {
    let compared = compare("aab", "abb");
    assert!((compared.f1 - 4.0 / 6.0).abs() < 1e-15);
}

/// Verifies: REQ-PDF-32. Technique: boundary value analysis.
/// Oracle: the definition's edges -- two empty texts agree, one empty
/// text agrees with no other.
#[test]
fn empty_texts_agree_and_one_empty_text_does_not() {
    let both = compare(" \n", "");
    assert_eq!(
        (both.f1.to_bits(), both.order.to_bits()),
        (1.0_f64.to_bits(), 1.0_f64.to_bits())
    );
    let one = compare("", "text");
    assert_eq!(
        (one.f1.to_bits(), one.order.to_bits()),
        (0.0_f64.to_bits(), 0.0_f64.to_bits())
    );
}

/// Verifies: REQ-PDF-32. Technique: boundary value analysis.
/// Oracle: the order's prefix -- what follows the first 3,000 characters
/// weighs nothing on the order, and everything on the F1 score.
#[test]
fn the_order_reads_the_first_three_thousand_characters() {
    let head = "x".repeat(ORDER_PREFIX);
    let compared = compare(&format!("{head}abc"), &format!("{head}zzz"));
    assert_eq!(compared.order.to_bits(), 1.0_f64.to_bits());
    assert!(compared.f1 < 1.0);
}
