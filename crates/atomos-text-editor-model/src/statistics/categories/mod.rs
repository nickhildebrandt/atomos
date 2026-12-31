// SPDX-License-Identifier: GPL-3.0-or-later

//! Which characters make words, by their Unicode General Category: the
//! classes Pango's word starts are decided by (`default_break` in
//! pango/break.c, which asks GLib's `g_unichar_type`); and which are the
//! separators its white space counts (`Zs`, `Zl` and `Zp`). The table,
//! [`table`], is made from the tree's one Unicode Character Database
//! (decision 0205) by the lint stage's generator
//! (`atomos_conformance::character_database`), never by hand: GLib's
//! classes of the tree's version, where GLib 2.84's own are of Unicode
//! 16.0.

mod table;

use table::{CLASSES, SEPARATORS};

/// What a character is to a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    /// A letter, of the general categories `Lu`, `Ll`, `Lt`, `Lm` and `Lo`:
    /// it starts a word, or continues one.
    Letter,
    /// A number, of `Nd`, `Nl` and `No`: it starts a word, or continues
    /// one.
    Number,
    /// A mark (`Mn`, `Mc`, `Me`) or a format character (`Cf`): it continues
    /// a word, and starts none.
    Joining,
}

/// The class of a character, where it has one.
pub(super) fn class(character: char) -> Option<Class> {
    let code = u32::from(character);
    let position = CLASSES.partition_point(|&(_, last, _)| last < code);
    CLASSES
        .get(position)
        .filter(|&&(first, _, _)| first <= code)
        .map(|&(_, _, class)| class)
}

/// Whether a character is a separator, of the general categories `Zs`,
/// `Zl` and `Zp`.
pub(super) fn is_separator(character: char) -> bool {
    let code = u32::from(character);
    let position = SEPARATORS.partition_point(|&(_, last)| last < code);
    SEPARATORS
        .get(position)
        .is_some_and(|&(first, _)| first <= code)
}

#[cfg(test)]
mod tests {
    use super::{CLASSES, Class, SEPARATORS, class, is_separator};

    #[test]
    fn the_table_runs_in_order_without_overlap() {
        for pair in CLASSES.windows(2) {
            assert!(
                pair[0].0 <= pair[0].1,
                "{:X} ends before it starts",
                pair[0].0
            );
            assert!(
                pair[0].1 < pair[1].0,
                "{:X} overlaps what follows",
                pair[0].0
            );
        }
    }

    /// Verifies: REQ-TEXT-1. Technique: partition (each run of the table,
    /// a separator of each category, the ends of a run, a neighbour of
    /// one, and white space that is no separator). Oracle: specification
    /// (`Zs`, `Zl` and `Zp`, as GLib's `g_unichar_isspace` reads them).
    #[test]
    fn a_separator_is_of_zs_zl_or_zp_and_nothing_else_is() {
        for pair in SEPARATORS.windows(2) {
            assert!(pair[0].0 <= pair[0].1 && pair[0].1 + 1 < pair[1].0);
        }
        for separator in [
            ' ', '\u{A0}', '\u{2000}', '\u{200A}', '\u{2028}', '\u{2029}', '\u{3000}',
        ] {
            assert!(is_separator(separator), "{separator:?}");
        }
        for other in [
            '\t',
            '\n',
            '\u{1F}',
            '!',
            '\u{9F}',
            '\u{200B}',
            '\u{3001}',
            '\u{10FFFF}',
        ] {
            assert!(!is_separator(other), "{other:?}");
        }
    }

    #[test]
    fn characters_are_classed_by_their_category() {
        assert_eq!(class('a'), Some(Class::Letter));
        assert_eq!(class('\u{4E2D}'), Some(Class::Letter));
        assert_eq!(class('7'), Some(Class::Number));
        assert_eq!(class('\u{2161}'), Some(Class::Number));
        assert_eq!(class('\u{0301}'), Some(Class::Joining));
        assert_eq!(class('\u{00AD}'), Some(Class::Joining));
        assert_eq!(class(' '), None);
        assert_eq!(class('.'), None);
        assert_eq!(class('\u{10FFFF}'), None);
        assert_eq!(class('\u{E0100}'), Some(Class::Joining));
    }

    /// Verifies: REQ-TEXT-1. Technique: partition (a letter, a digit and a
    /// mark Unicode assigned after GLib 2.84's 16.0). Oracle: specification
    /// (decision 0205: the tree's one version classes them, where GLib's
    /// table ended their words).
    #[test]
    fn characters_newer_than_glib_s_unicode_are_classed_by_the_tree_s_version() {
        assert_eq!(class('\u{088F}'), Some(Class::Letter));
        assert_eq!(class('\u{11DE0}'), Some(Class::Number));
        assert_eq!(class('\u{05C8}'), Some(Class::Joining));
    }
}
