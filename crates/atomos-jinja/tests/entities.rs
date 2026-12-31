// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The tables of `src/entities.rs` are what their sources make, byte for
//! byte, and `cargo xtask build golden --package atomos-jinja --test
//! entities` writes them: the
//! names HTML gives characters from WHATWG's list of them,
//! `data/entities-2026-12-31.json` (<https://html.spec.whatwg.org/entities.json>,
//! as fetched on that day, the very list Python's `html.entities.html5`
//! is made from); and what a numbered reference reads as from the HTML
//! standard's rules for one (its "numeric character reference end state",
//! section 13.2.5.80), which Python's `html` module follows -- a reference
//! to nought reads as U+FFFD, a C1 control as the character the
//! standard's table gives it, else as itself, a carriage return as itself,
//! and one to a control that is no ASCII white space, or to a
//! noncharacter, as nothing (Infra's "control" and "noncharacter").

use std::fmt::Write as _;

/// The table, from the crate's root.
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/entities.rs");

/// WHATWG's list of the names, as fetched, from the crate's root.
const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/entities-2026-12-31.json");

/// The day the list was fetched, which names its release.
const FETCHED: &str = "2026-12-31";

/// The list's SHA-256 as fetched, `d741d877...f362e6`, to which it is held
/// before a table is made of it: an edit of the list is no new release of
/// it.
const SHA256: [u8; 32] = [
    0xd7, 0x41, 0xd8, 0x77, 0xac, 0x77, 0xc4, 0x19, 0x4c, 0x4a, 0xd5, 0x26, 0xb5, 0xb4, 0xa1, 0x9a,
    0xef, 0x8d, 0xfe, 0x41, 0x1a, 0xb8, 0x40, 0xa4, 0x66, 0x89, 0x1c, 0xdb, 0xb9, 0xf3, 0x62, 0xe6,
];

/// The HTML standard's table of what a numbered reference to a C1 control
/// reads as (section 13.2.5.80, "numeric character reference end state"):
/// the number and the character.
const C1_REPLACED: [(u32, char); 27] = [
    (0x80, '\u{20ac}'),
    (0x82, '\u{201a}'),
    (0x83, '\u{192}'),
    (0x84, '\u{201e}'),
    (0x85, '\u{2026}'),
    (0x86, '\u{2020}'),
    (0x87, '\u{2021}'),
    (0x88, '\u{2c6}'),
    (0x89, '\u{2030}'),
    (0x8A, '\u{160}'),
    (0x8B, '\u{2039}'),
    (0x8C, '\u{152}'),
    (0x8E, '\u{17d}'),
    (0x91, '\u{2018}'),
    (0x92, '\u{2019}'),
    (0x93, '\u{201c}'),
    (0x94, '\u{201d}'),
    (0x95, '\u{2022}'),
    (0x96, '\u{2013}'),
    (0x97, '\u{2014}'),
    (0x98, '\u{2dc}'),
    (0x99, '\u{2122}'),
    (0x9A, '\u{161}'),
    (0x9B, '\u{203a}'),
    (0x9C, '\u{153}'),
    (0x9E, '\u{17e}'),
    (0x9F, '\u{178}'),
];

/// `text` as the inside of a Rust string literal: printable ASCII as it is,
/// a quotation mark and a backslash escaped, every other character by its
/// code.
fn escaped(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '!'..='~' => out.push(c),
            _ => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
        }
    }
    out
}

/// Every name of WHATWG's list `text` -- without its `&`, with its `;`
/// where the list writes one -- and its characters, in the order of their
/// bytes.
fn named(text: &str) -> Vec<(String, String)> {
    let list: atomos_json::Value = atomos_json::from_str(text)
        .unwrap_or_else(|error| panic!("{LIST}: {}", atomos_error::said(&error)));
    let mut named: Vec<(String, String)> = list
        .as_object()
        .unwrap_or_else(|| panic!("{LIST} is a table of names"))
        .iter()
        .map(|(name, entity)| {
            let bare = name
                .strip_prefix('&')
                .unwrap_or_else(|| panic!("{name} begins with &"));
            let characters = entity
                .get("characters")
                .and_then(atomos_json::Value::as_str)
                .unwrap_or_else(|| panic!("{name} gives its characters"));
            (bare.to_owned(), characters.to_owned())
        })
        .collect();
    named.sort_unstable();
    named
}

/// What a numbered reference to `number` reads as instead of its
/// character, where it reads as another: nought, a carriage return, a C1
/// control.
fn renumbered() -> Vec<(u32, char)> {
    let mut renumbered = vec![(0x00, '\u{fffd}'), (0x0D, '\r')];
    for number in 0x80..=0x9F {
        let replaced = C1_REPLACED
            .iter()
            .find(|(replaced, _)| *replaced == number)
            .map(|&(_, c)| c);
        let itself = char::from_u32(number).unwrap_or_else(|| panic!("{number:X}"));
        renumbered.push((number, replaced.unwrap_or(itself)));
    }
    renumbered
}

/// Whether a numbered reference to `number` reads as nothing: a control
/// that is no ASCII white space -- nought and the carriage return are
/// [`renumbered`] -- or a noncharacter.
fn nothing(number: u32) -> bool {
    let control = matches!(number, 0x01..=0x1F | 0x7F..=0x9F);
    let white = matches!(number, 0x09 | 0x0A | 0x0C | 0x0D);
    let noncharacter = matches!(number, 0xFDD0..=0xFDEF) || number & 0xFFFE == 0xFFFE;
    (control && !white) || (noncharacter && number <= 0x10_FFFF)
}

/// A number as a literal of the table: upper-case hexadecimal, the last
/// four digits apart where there are six.
fn hexadecimal(number: u32) -> String {
    let digits = format!("{number:X}");
    match digits.len() {
        6 => format!("0x{}_{}", &digits[..2], &digits[2..]),
        _ => format!("0x{digits}"),
    }
}

/// The table, made of WHATWG's list `text` and the standard's rules.
fn generated(text: &str) -> String {
    let mut out = format!(
        "// SPDX-License-Identifier: Apache-2.0\n\
         // @generated by `cargo xtask build golden --package atomos-jinja --test entities`\n\
         // from WHATWG's entities.json of {FETCHED} and the HTML standard's rules\n\
         // (ci/generated.tsv).\n\
         \n\
         //! atomos's own.\n\
         //!\n\
         //! The character references HTML names, as Python's `html` module holds them:\n\
         //! what `html.unescape` -- and with it `striptags` -- reads `&amp;`,\n\
         //! `&#x2014;` and `&notit;` as.\n\
         //!\n\
         //! Made by `tests/entities.rs` from WHATWG's list of the names,\n\
         //! `data/entities-{FETCHED}.json`, the very list Python's\n\
         //! `html.entities.html5` is made from, and from the HTML standard's\n\
         //! rules for a numbered reference (section 13.2.5.80), which Python's\n\
         //! `html` module follows: not by hand. The oracle test\n\
         //! `every_character_reference_unescapes_as_jinja2_reads_it` holds them to\n\
         //! that Python through `striptags`, every name with its `;` and without.\n\
         \n\
         /// Every name HTML gives a character, with its `;` where the standard writes\n\
         /// one and a few without, as `html.entities.html5` holds them: in the order\n\
         /// of their bytes, to be found by halving.\n\
         pub(crate) const NAMED: &[(&str, &str)] = &[\n"
    );
    for (name, characters) in named(text) {
        let _ = writeln!(out, "    (\"{name}\", \"{}\"),", escaped(&characters));
    }
    out.push_str(
        "];\n\
         \n\
         /// What a numbered reference to a C1 control, to nought or to a carriage\n\
         /// return reads as instead: the character Windows-1252 has there, as\n\
         /// browsers read it.\n\
         pub(crate) const RENUMBERED: &[(u32, &str)] = &[\n",
    );
    for (number, c) in renumbered() {
        let _ = writeln!(
            out,
            "    (0x{number:02X}, \"{}\"),",
            escaped(&c.to_string())
        );
    }
    out.push_str(
        "];\n\
         \n\
         /// The numbers a reference may not name, which read as nothing.\n\
         pub(crate) const NOTHING: &[u32] = &[\n",
    );
    let numbers: Vec<String> = (0..=0x10_FFFF)
        .filter(|&number| nothing(number))
        .map(hexadecimal)
        .collect();
    let mut line = String::new();
    for number in numbers {
        // Lines filled to 99 columns, as rustfmt fills an array of short
        // items: the table is formatted as it is written.
        if !line.is_empty() && line.len() + 1 + number.len() + 1 > WIDTH {
            let _ = writeln!(out, "{line}");
            line.clear();
        }
        line.push_str(if line.is_empty() { "    " } else { " " });
        line.push_str(&number);
        line.push(',');
    }
    let _ = writeln!(out, "{line}");
    out.push_str("];\n");
    out
}

/// The widest line of an array of short items rustfmt fills.
const WIDTH: usize = 99;

/// Verifies: REQ-TEMPLATE-8. Technique: exhaustive (every name of the
/// list, every number a reference can name). Oracle: reference (WHATWG's
/// list as fetched, to its SHA-256, and the HTML standard's rules) -- the
/// table in the tree is what they make, byte for byte.
#[test]
fn the_character_references_are_whatwg_s_names_and_the_standard_s_numbers() {
    let text = std::fs::read_to_string(LIST)
        .unwrap_or_else(|error| panic!("{LIST}: {}", atomos_error::said(&error)));
    assert_eq!(
        atomos_cryptography::digest::content(text.as_bytes()),
        SHA256,
        "{LIST} is not the list as fetched"
    );
    atomos_testkit::golden::held(TABLE, generated(&text));
}

/// Verifies: REQ-TEMPLATE-8. Technique: boundary (a name with its `;` and
/// without, a character a literal escapes, two characters). Oracle:
/// specification (names without their `&`, in the order of their bytes;
/// printable ASCII as it is).
#[test]
fn a_name_is_read_without_its_ampersand_and_written_as_a_literal_holds_it() {
    let list = r#"{ "&quot;": { "codepoints": [34], "characters": "\"" },
                   "&AMP": { "codepoints": [38], "characters": "&" },
                   "&NewLine;": { "codepoints": [10], "characters": "\n" },
                   "&bne;": { "codepoints": [61, 8421], "characters": "=\u20e5" } }"#;
    let named = named(list);
    assert_eq!(
        named
            .iter()
            .map(|(name, characters)| format!("{name}={}", escaped(characters)))
            .collect::<Vec<_>>(),
        ["AMP=&", "NewLine;=\\u{a}", "bne;==\\u{20e5}", "quot;=\\\""]
    );
    assert_eq!(escaped("\\"), "\\\\");
}

/// Verifies: REQ-TEMPLATE-8. Technique: boundary (nought, the carriage
/// return, a C1 control the standard replaces and one it does not, the
/// white space, a control, a noncharacter of the plane and one of the
/// last). Oracle: specification (the HTML standard's section 13.2.5.80).
#[test]
fn a_numbered_reference_reads_as_the_standard_says() {
    let renumbered = renumbered();
    assert_eq!(renumbered.len(), 34);
    assert_eq!(
        &renumbered[..3],
        [(0x00, '\u{fffd}'), (0x0D, '\r'), (0x80, '\u{20ac}')]
    );
    assert!(renumbered.contains(&(0x81, '\u{81}')));
    for number in [0x01, 0x0B, 0x1F, 0x7F, 0x9F, 0xFDD0, 0xFFFE, 0x10_FFFF] {
        assert!(nothing(number), "{number:X}");
    }
    for number in [0x00, 0x09, 0x0A, 0x0C, 0x0D, 0x20, 0xA0, 0xFFFD, 0x11_0000] {
        assert!(!nothing(number), "{number:X}");
    }
    assert_eq!(
        [0x1, 0x10_FFFE].map(hexadecimal),
        ["0x1".to_owned(), "0x10_FFFE".to_owned()]
    );
}
