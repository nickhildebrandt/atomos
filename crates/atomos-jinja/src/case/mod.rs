// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Titlecase, which Python's `str.capitalize` gives a text's first character
//! and Rust has no mapping for: for all but a few characters it is the
//! uppercase, and for those few -- the digraphs such as D with small Z
//! caron, the Greek letters with iota subscript, the ligatures, the sharp S
//! and the Georgian letters -- it is [`table`]'s, Unicode's full titlecase
//! mapping of the tree's one version, made from the Unicode Character
//! Database by the lint stage's generator
//! (`atomos_conformance::character_database`).

mod table;

use table::TITLECASE;

/// `c` in titlecase, as Python writes it.
pub(crate) fn titlecase(c: char) -> String {
    match TITLECASE.binary_search_by_key(&c, |&(from, _)| from) {
        Ok(at) => TITLECASE[at].1.to_owned(),
        Err(_) => c.to_uppercase().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::{TITLECASE, titlecase};

    #[test]
    fn the_table_is_sorted_for_its_search() {
        assert!(TITLECASE.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn a_character_without_its_own_titlecase_is_uppercased() {
        assert_eq!(titlecase('a'), "A");
        // The sharp S, the digraph dz with caron, the ligature fi and the
        // Georgian letter an.
        assert_eq!(titlecase('\u{df}'), "Ss");
        assert_eq!(titlecase('\u{1c6}'), "\u{1c5}");
        assert_eq!(titlecase('\u{fb01}'), "Fi");
        assert_eq!(titlecase('\u{10d0}'), "\u{10d0}");
        assert_eq!(titlecase('1'), "1");
    }

    /// Verifies: REQ-TEMPLATE-8. Technique: partition (a letter whose
    /// titlecase Unicode gave after Python 3.13's 15.1). Oracle:
    /// specification (decision 0205: the tree's one version answers;
    /// `unicode-version` in decision 0030).
    #[test]
    fn a_titlecase_newer_than_python_s_unicode_is_the_tree_s_version() {
        // LATIN SMALL LIGATURE LONG S WITH DESCENDER S, whose uppercase is
        // SS and whose titlecase Ss, as the sharp S's.
        assert_eq!(titlecase('\u{1df95}'), "Ss");
    }
}
