// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What Python's Unicode tables say about a character, where the engine
//! answers as Python does: which characters `repr()` writes as they are,
//! which `\w` and `\d` match in a regular expression, and which are space.
//!
//! The tables, [`table`], are made from the tree's one Unicode Character
//! Database (decision 0205) by Python's own definitions of these properties
//! -- `str.isprintable()`, `isalnum()`, `isdecimal()` and `isspace()` over
//! the General Category and the bidirectional class -- by the lint stage's generator
//! (`atomos_conformance::character_database`), and each is held to Python
//! character by character by an oracle test in `tests/jinja2.rs`, through
//! the filter that asks it: every character printed inside a list (`repr`),
//! counted by `wordcount` (`\w`), wrapped by `wordwrap` beside a hyphen
//! (`\d`), stripped by `trim` and split by `striptags` (space). Where the
//! Python Jinja2 runs on is of another version of Unicode, the characters
//! one of the two assigns and the other not answer otherwise; those tests
//! name them apart (`unicode-version`), and only them.

mod table;

use table::{DECIMAL, NOT_PRINTABLE, SPACE, WORD};

/// Whether `c` lies in one of the stretches `table` lists: from each even
/// entry up to the next.
fn within(table: &[u32], c: char) -> bool {
    table.partition_point(|&boundary| boundary <= u32::from(c)) % 2 == 1
}

/// A table's answer for every character of the Basic Multilingual Plane, a
/// bit each: where nearly every character of nearly every text is, looked up
/// at once rather than searched for in the table.
type Plane = [u64; 1024];

/// The plane of `table`, worked out from it as the engine is compiled.
const fn plane(table: &[u32]) -> Plane {
    let mut bits = [0_u64; 1024];
    let mut at = 0;
    while at < table.len() {
        let end = if at + 1 < table.len() {
            table[at + 1]
        } else {
            0x11_0000
        };
        let mut code = table[at];
        while code < end && code < 0x1_0000 {
            bits[(code / 64) as usize] |= 1 << (code % 64);
            code += 1;
        }
        at += 2;
    }
    bits
}

/// Whether `c` lies in one of the stretches `table` lists, read from its
/// `plane` where the character is in it.
fn holds(plane: &Plane, table: &[u32], c: char) -> bool {
    let code = u32::from(c);
    match usize::try_from(code / 64)
        .ok()
        .and_then(|word| plane.get(word))
    {
        Some(bits) => (bits >> (code % 64)) & 1 == 1,
        None => within(table, c),
    }
}

/// Whether Python's `str.isprintable()` is true of `c`: whether `repr()`
/// writes it as it is rather than as an escape.
pub(crate) fn is_printable(c: char) -> bool {
    static PLANE: Plane = plane(NOT_PRINTABLE);
    !holds(&PLANE, NOT_PRINTABLE, c)
}

/// Whether `\w` matches `c` in Python.
pub(crate) fn is_word(c: char) -> bool {
    static PLANE: Plane = plane(WORD);
    holds(&PLANE, WORD, c)
}

/// Whether `\d` matches `c` in Python.
pub(crate) fn is_decimal(c: char) -> bool {
    within(DECIMAL, c)
}

/// The value of a decimal digit of any script, as Python reads it into a
/// number: a script's digits are ten in a row, nought first -- which
/// Unicode promises -- so a digit's value is its place in its row.
pub(crate) fn decimal_value(c: char) -> Option<u32> {
    let at = DECIMAL.partition_point(|&boundary| boundary <= u32::from(c));
    (at % 2 == 1).then(|| (u32::from(c) - DECIMAL[at - 1]) % 10)
}

/// Whether Python's `str.isspace()` is true of `c`: what `str.split()` splits
/// at and `str.strip()` takes away. Unicode's white space and four of
/// ASCII's separators, which Rust's `char::is_whitespace` does not count.
pub(crate) fn is_space(c: char) -> bool {
    within(SPACE, c)
}

#[cfg(test)]
mod tests {
    use super::{
        NOT_PRINTABLE, WORD, decimal_value, holds, is_decimal, is_printable, is_space, is_word,
        plane, within,
    };

    #[test]
    fn a_plane_answers_as_its_table_for_every_character_of_the_plane() {
        for table in [NOT_PRINTABLE, WORD] {
            let bits = plane(table);
            for c in (0..0x1_0000).filter_map(char::from_u32) {
                assert_eq!(holds(&bits, table, c), within(table, c), "{c:?}");
            }
        }
        // A table of an odd length holds from its last entry to the end.
        let open = plane(&[0xFFFE]);
        assert!(holds(&open, &[0xFFFE], '\u{fffe}') && holds(&open, &[0xFFFE], '\u{ffff}'));
        assert!(!holds(&open, &[0xFFFE], '\u{fffd}'));
        assert!(holds(&open, &[0xFFFE], '\u{10000}'));
    }

    #[test]
    fn printable_is_what_python_writes_as_it_is() {
        for c in [
            ' ',
            'a',
            '~',
            '\u{e9}',
            '\u{3b1}',
            '\u{4e2d}',
            '\u{1f600}',
            '\u{20000}',
        ] {
            assert!(is_printable(c), "{c:?}");
        }
        for c in [
            '\0',
            '\n',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{ad}',
            '\u{378}',
            '\u{200b}',
            '\u{2028}',
            '\u{feff}',
            '\u{e000}',
            '\u{e0001}',
            '\u{10ffff}',
        ] {
            assert!(!is_printable(c), "{c:?}");
        }
    }

    #[test]
    fn a_word_is_letters_digits_and_numerals_of_every_script() {
        for c in [
            'a', 'Z', '0', '_', '\u{e9}', '\u{3b1}', '\u{4e2d}', '\u{b2}', '\u{2167}', '\u{661}',
        ] {
            assert!(is_word(c), "{c:?}");
        }
        for c in [' ', '-', '.', '\u{301}', '\u{a0}', '\u{1f600}'] {
            assert!(!is_word(c), "{c:?}");
        }
        for c in ['0', '9', '\u{661}', '\u{ff10}'] {
            assert!(is_decimal(c), "{c:?}");
        }
        for c in ['a', '\u{b2}', '\u{2167}', '\u{4e00}'] {
            assert!(!is_decimal(c), "{c:?}");
        }
        assert_eq!(
            [
                '0',
                '7',
                '\u{661}',
                '\u{ff19}',
                '\u{1d7ce}',
                '\u{1d7ff}',
                'a'
            ]
            .map(decimal_value),
            [Some(0), Some(7), Some(1), Some(9), Some(0), Some(9), None]
        );
    }

    /// Verifies: REQ-TEMPLATE-8. Technique: partition (a letter, the ten
    /// digits of a script, unassigned in Python 3.13's Unicode 15.1 and
    /// assigned by the tree's 18.0; a code point unassigned in both).
    /// Oracle: specification (decision 0205: the tree's one version
    /// answers; `unicode-version` in decision 0030).
    #[test]
    fn a_character_newer_than_python_s_unicode_answers_as_the_tree_s_version() {
        // ARABIC LETTER NOON WITH RING ABOVE, assigned after Unicode 15.1.
        assert!(is_printable('\u{88f}') && is_word('\u{88f}'));
        // GARAY DIGIT ZERO to NINE, of Unicode 16.0.
        for (value, c) in ('\u{10d40}'..='\u{10d49}').enumerate() {
            assert!(is_decimal(c) && is_word(c), "{c:?}");
            assert_eq!(decimal_value(c), u32::try_from(value).ok(), "{c:?}");
        }
        assert!(!is_printable('\u{378}') && !is_word('\u{378}'));
    }

    #[test]
    fn space_is_pythons_and_not_rusts() {
        for c in [
            '\t', '\n', '\u{b}', ' ', '\u{1c}', '\u{1f}', '\u{85}', '\u{a0}', '\u{3000}',
        ] {
            assert!(is_space(c), "{c:?}");
        }
        assert!(!is_space('\u{200b}') && !is_space('\u{180e}') && !is_space('a'));
        assert!(
            !'\u{1c}'.is_whitespace(),
            "Rust's own differs, and is not used"
        );
    }
}
