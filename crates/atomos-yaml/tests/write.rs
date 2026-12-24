// SPDX-License-Identifier: Apache-2.0

//! The one writer of atomos's YAML text (`atomos_yaml::write`), held to
//! Unicode's tables and to the reader: every character it writes escaped is
//! one of the classes a person cannot see as it is, every such character is
//! written escaped, and whatever it writes reads back as the text it was
//! given -- alone, as a table's value and in brackets.

use std::collections::BTreeMap;

use atomos_yaml::events::holds;
use atomos_yaml::write::{double_quoted, escaped, literal_block};
use proptest::prelude::*;

/// Unicode's class of the characters written only escaped: the controls,
/// the format characters, the line and paragraph separators and the
/// default-ignorable code points, from `regex`'s tables of Unicode.
fn unicode_class() -> regex::Regex {
    regex::Regex::new(r"^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]$")
        .expect("Unicode's classes")
}

/// Requirement: a character is written escaped exactly where it is a
/// control, a format, separator or default-ignorable character, or one the
/// reader holds only escaped (R22-10). Technique: exhaustive, every Unicode
/// scalar value. Oracle: Unicode's own tables, as `regex` compiles them, and
/// the reader's `holds`.
#[test]
fn every_character_is_escaped_exactly_where_unicode_classes_it_invisible_or_the_reader_needs_it() {
    let class = unicode_class();
    let mut buffer = [0; 4];
    let mut differing = Vec::new();
    for character in (0..=0x10_FFFF_u32).filter_map(char::from_u32) {
        let wanted = class.is_match(character.encode_utf8(&mut buffer)) || !holds(character);
        if escaped(character) != wanted {
            differing.push(format!("U+{:04X}", u32::from(character)));
        }
    }
    assert!(differing.is_empty(), "{differing:?}");
}

/// Requirement: the bidirectional controls and the invisible characters a
/// Trojan Source attack hides behind (CVE-2021-42574) are written escaped.
/// Technique: partition by class, one member each. Oracle: Unicode's
/// bidirectional controls (UAX #9) and the named invisible characters.
#[test]
fn the_bidirectional_controls_and_the_invisible_characters_are_escaped() {
    for code in [
        0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068,
        0x2069, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0xFE0F, 0xE0001, 0xE0041, 0x2028,
        0x2029, 0x0085,
    ] {
        let character = char::from_u32(code).expect("a character");
        assert!(escaped(character), "U+{code:04X}");
        let written = double_quoted(&format!("a{character}b"));
        assert!(!written.contains(character), "U+{code:04X}: {written}");
    }
    // Printable text of every script stays as it is.
    for text in [
        "gr\u{fc}\u{df}e",
        "\u{5e9}\u{5dc}\u{5d5}\u{5dd}",
        "\u{4e2d}\u{6587}",
        "\u{1f600}",
    ] {
        assert_eq!(double_quoted(text), format!("\"{text}\""));
    }
}

/// Any text: every Unicode scalar value, the characters YAML gives a meaning
/// weighted in.
fn any_text() -> impl Strategy<Value = String> {
    let character = prop_oneof![
        4 => any::<char>(),
        1 => prop::sample::select(vec![
            ',', '#', ' ', ']', '[', '{', '}', ':', '"', '\\', '\'', '\n', '\t', '\r', '\0',
            '\u{85}', '\u{feff}', '\u{fffe}', '\u{ffff}', '\u{202e}', '\u{2028}', '\u{e0001}',
            '-', '?', '|', '>', '&', '*', '!', '%', '@', '`',
        ]),
    ];
    prop::collection::vec(character, 0..24).prop_map(String::from_iter)
}

/// A text of several lines a literal block may hold.
fn lines() -> impl Strategy<Value = String> {
    prop::collection::vec("[a-z#:\"\\\\ \t\u{e4}\u{4e2d}]{0,8}", 1..5).prop_map(|lines| {
        let mut text = String::from("x");
        for line in lines {
            text.push('\n');
            text.push_str(&line);
        }
        text
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: what the writer writes reads back as the text it was
    /// given, wherever a value stands. Technique: property over any text.
    /// Oracle: the reader -- the round trip `read(double_quoted(t)) == t`.
    #[test]
    fn any_text_written_double_quoted_reads_back_as_itself_wherever_it_stands(text in any_text()) {
        let written = double_quoted(&text);
        let alone: String = atomos_yaml::read(&written)
            .map_err(|error| TestCaseError::fail(format!("{written}: {}", atomos_error::said(&error))))?;
        prop_assert_eq!(&alone, &text);
        let in_a_table: BTreeMap<String, String> =
            atomos_yaml::read(&format!("k: {written}\nl: 1\n"))
                .map_err(|error| TestCaseError::fail(format!("{written}: {}", atomos_error::said(&error))))?;
        prop_assert_eq!(in_a_table.get("k"), Some(&text));
        let in_brackets: Vec<String> = atomos_yaml::read(&format!("[{written}, {written}]"))
            .map_err(|error| TestCaseError::fail(format!("{written}: {}", atomos_error::said(&error))))?;
        prop_assert_eq!(in_brackets, vec![text.clone(), text]);
    }

    /// Requirement: no character a person cannot see stands in the written
    /// text as it is (R22-10). Technique: property over any text. Oracle:
    /// the class itself, applied to the output.
    #[test]
    fn nothing_invisible_stands_in_the_written_text_as_it_is(text in any_text()) {
        let written = double_quoted(&text);
        prop_assert!(!written.chars().any(escaped), "{:?}", written);
    }

    /// Requirement: a text the writer takes as a literal block reads back as
    /// itself, under a key and as a list's item. Technique: property over
    /// texts of several lines. Oracle: the reader.
    #[test]
    fn a_text_written_as_a_literal_block_reads_back_as_itself(
        text in lines(),
        broken in any::<bool>(),
    ) {
        let text = if broken { format!("{text}\n") } else { text };
        // Refused only where a reader could not tell where the block ends:
        // more than one line break at its end, or a last line of white space.
        let body = text.strip_suffix('\n').unwrap_or(&text);
        let last = body.rsplit('\n').next().unwrap_or_default();
        let ends_unclear = body.ends_with('\n') || (!last.is_empty() && last.trim().is_empty());
        let Some(block) = literal_block(&text) else {
            prop_assert!(ends_unclear, "{:?}", text);
            return Ok(());
        };
        prop_assert!(!ends_unclear, "{:?}", text);
        let indented: Vec<String> = block
            .lines
            .iter()
            .map(|line| if line.is_empty() { String::new() } else { format!("  {line}") })
            .collect();
        let under_a_key = format!("k: {}\n{}\nl: 1\n", block.indicator, indented.join("\n"));
        let read: BTreeMap<String, String> = atomos_yaml::read(&under_a_key)
            .map_err(|error| TestCaseError::fail(format!("{under_a_key}: {}", atomos_error::said(&error))))?;
        prop_assert_eq!(read.get("k"), Some(&text), "{}", under_a_key);
        let as_an_item = format!("- {}\n{}\n", block.indicator, indented.join("\n"));
        let read: Vec<String> = atomos_yaml::read(&as_an_item)
            .map_err(|error| TestCaseError::fail(format!("{as_an_item}: {}", atomos_error::said(&error))))?;
        prop_assert_eq!(read, vec![text], "{}", as_an_item);
    }
}
