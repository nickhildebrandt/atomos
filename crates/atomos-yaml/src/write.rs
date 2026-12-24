// SPDX-License-Identifier: Apache-2.0

//! Text written as atomos's YAML: the one writer of a double-quoted scalar
//! and of a literal block, which every program of atomos that writes YAML
//! calls -- the configuration editor (`atomos config`) and the settings
//! file -- so that a value is written one way, with one set of escapes,
//! wherever it is written.
//!
//! **What is written escaped** ([`escaped`]) is every character a person
//! reading the file cannot see as it is, or that changes how the characters
//! around it are shown: the controls (general category Cc); the format
//! characters (Cf), among them the bidirectional controls of Unicode's
//! bidirectional algorithm (UAX #9: U+061C, U+200E, U+200F, U+202A to
//! U+202E, U+2066 to U+2069), the zero-width characters and the tags; the
//! line and paragraph separators (Zl, Zp); every default-ignorable code
//! point (Unicode's `Default_Ignorable_Code_Point`, UAX #44 and UAX #31:
//! the soft hyphen, the variation selectors, the Hangul fillers); and what
//! the reader holds only escaped ([`crate::events::holds`]: the byte order
//! mark and the noncharacters U+FFFE and U+FFFF). A value holding U+202E
//! (RIGHT-TO-LEFT OVERRIDE) written as it is shows a person another text
//! than the one a program reads -- the "Trojan Source" attack,
//! CVE-2021-42574 -- so it is written as `\u202E`, which reads back as the
//! same character and shows what it is.

use std::fmt::Write as _;

/// The characters written only escaped, as ranges of code points, sorted
/// and disjoint: the union of the general categories Cc, Cf, Zl and Zp, of
/// the property `Default_Ignorable_Code_Point`, and of the characters the
/// reader holds only escaped, as Unicode 16.0 has them. Held to Unicode's
/// own tables -- `regex`'s, of the version the lock pins -- character by
/// character, by this crate's tests (`tests/write.rs`).
const ESCAPED: [(u32, u32); 28] = [
    (0x0000, 0x001F),
    (0x007F, 0x009F),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0xFFFE, 0xFFFF),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// Whether `character` is written only escaped, in double quotes: a
/// control, a format character -- bidirectional, zero-width, a tag -- a
/// line or paragraph separator, a default-ignorable code point, or one the
/// reader holds only escaped (the module's documentation says why).
#[must_use]
pub fn escaped(character: char) -> bool {
    let code = u32::from(character);
    ESCAPED
        .binary_search_by(|&(first, last)| {
            if last < code {
                std::cmp::Ordering::Less
            } else if first > code {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// `text` as a double-quoted scalar, quotes included, that reads back as
/// `text`: the quote and the backslash escaped, a line break as `\n` and a
/// tab as `\t`, and every other character [`escaped`] says as `\u` and
/// four hexadecimal digits -- or, beyond the Basic Multilingual Plane, `\U`
/// and eight, as YAML reads no other escape of such a character.
#[must_use]
pub fn double_quoted(text: &str) -> String {
    let mut written = String::with_capacity(text.len() + 2);
    written.push('"');
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            _ if escaped(character) => {
                let code = u32::from(character);
                // Writing to a String cannot fail.
                let _ = if code > 0xFFFF {
                    write!(written, "\\U{code:08X}")
                } else {
                    write!(written, "\\u{code:04X}")
                };
            }
            _ => written.push(character),
        }
    }
    written.push('"');
    written
}

/// A text written as a literal block: its indicator and its lines, which
/// the writer indents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteralBlock<'a> {
    /// `|` where the text ends in a line break, `|-` where it does not.
    pub indicator: &'static str,
    /// Its lines, without the break after each and without indentation; an
    /// empty one is an empty line.
    pub lines: Vec<&'a str>,
}

/// `text` as a literal block, where it can be one and read back as `text`:
/// a text of several lines, or one line that ends in a line break; whose
/// first line is not empty and begins with no white space, and whose last
/// line is not white space alone -- where a reader could not tell where the
/// block's indentation or its end is -- with at most one line break at its
/// end, and no character [`escaped`] says but the line break and the tab,
/// since a literal block has no escapes. None otherwise: such a text is
/// written double-quoted.
#[must_use]
pub fn literal_block(text: &str) -> Option<LiteralBlock<'_>> {
    let (body, indicator) = match text.strip_suffix('\n') {
        Some(body) => (body, "|"),
        None => (text, "|-"),
    };
    let fits = (body.contains('\n') || indicator == "|")
        && !body.is_empty()
        && !body.ends_with('\n')
        && !body.starts_with(char::is_whitespace)
        && !body
            .rsplit('\n')
            .next()
            .is_some_and(|last| !last.is_empty() && last.trim().is_empty())
        && !body
            .chars()
            .any(|character| escaped(character) && !matches!(character, '\n' | '\t'));
    fits.then(|| LiteralBlock {
        indicator,
        lines: body.split('\n').collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::{ESCAPED, double_quoted, escaped, literal_block};

    // Requirement: the table is a set of ranges a binary search can read --
    // each range ordered, the ranges sorted and apart (technique: invariant
    // over the whole table; oracle: the ordering itself).
    #[test]
    fn the_table_is_sorted_and_its_ranges_apart() {
        for &(first, last) in &ESCAPED {
            assert!(first <= last, "{first:X}-{last:X}");
        }
        for pair in ESCAPED.windows(2) {
            assert!(pair[0].1 + 1 < pair[1].0, "{pair:X?}");
        }
    }

    // Requirement: every range's ends and the characters around them are
    // classed as the table says (technique: boundary values; oracle: the
    // table's ranges).
    #[test]
    fn each_range_s_bounds_are_escaped_and_its_neighbours_are_not() {
        for &(first, last) in &ESCAPED {
            for code in [first, last] {
                if let Some(character) = char::from_u32(code) {
                    assert!(escaped(character), "{code:X}");
                }
            }
            for code in [first.wrapping_sub(1), last + 1] {
                if let Some(character) = char::from_u32(code)
                    && !ESCAPED.iter().any(|&(a, b)| (a..=b).contains(&code))
                {
                    assert!(!escaped(character), "{code:X}");
                }
            }
        }
    }

    // Requirement: one escape per class of character (technique: partition;
    // oracle: YAML 1.2's escapes, section 5.7).
    #[test]
    fn each_kind_of_character_is_written_as_yaml_escapes_it() {
        for (text, written) in [
            ("plain", "\"plain\""),
            ("", "\"\""),
            ("a\"b\\c", "\"a\\\"b\\\\c\""),
            ("a\nb\tc", "\"a\\nb\\tc\""),
            ("\r\u{7}\u{0}", "\"\\u000D\\u0007\\u0000\""),
            ("x\u{202e}y", "\"x\\u202Ey\""),
            ("\u{feff}\u{fffe}\u{ffff}", "\"\\uFEFF\\uFFFE\\uFFFF\""),
            ("\u{e0001}\u{e007f}", "\"\\U000E0001\\U000E007F\""),
            (
                "gr\u{fc}\u{df} \u{1f600}, #]",
                "\"gr\u{fc}\u{df} \u{1f600}, #]\"",
            ),
        ] {
            assert_eq!(double_quoted(text), written, "{text:?}");
        }
    }

    // Requirement: a text is a literal block exactly where one reads back as
    // it (technique: partition of the refusals; oracle: YAML 1.2's literal
    // block scalar, section 8.1.2).
    #[test]
    fn a_literal_block_is_written_only_where_it_reads_back_as_the_text() {
        let block = literal_block("a\n\tb\n").expect("a block");
        assert_eq!((block.indicator, block.lines), ("|", vec!["a", "\tb"]));
        let block = literal_block("a\n\nb").expect("a block");
        assert_eq!((block.indicator, block.lines), ("|-", vec!["a", "", "b"]));
        let block = literal_block("one line\n").expect("a block");
        assert_eq!((block.indicator, block.lines), ("|", vec!["one line"]));
        for refused in [
            "one line",
            "",
            "\n",
            "a\n\n",
            " a\nb",
            "\na",
            "a\n  ",
            "a\nb\u{202e}",
            "a\r\nb",
            "a\n\u{feff}b",
        ] {
            assert_eq!(literal_block(refused), None, "{refused:?}");
        }
    }
}
