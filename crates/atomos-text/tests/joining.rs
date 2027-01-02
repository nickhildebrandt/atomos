// SPDX-License-Identifier: Apache-2.0

//! `atomos_text::joining` held to the tree's Unicode Character Database:
//! every code point's joining read from `DerivedJoiningType.txt` of
//! 18.0.0, which the database `atomos-terminal-text` carries holds to its
//! SHA-256, alone and between two dual-joining letters.

mod common;

use std::collections::BTreeMap;

use atomos_text::bidirectional::{Direction, strong};
use atomos_text::joining::{Form, forms};

use common::database;

/// ARABIC LETTER BEH, dual-joining.
const BEH: char = '\u{628}';

/// Every code point's `Joining_Type` the tree's database lists, by its
/// short name; a code point it does not list is non-joining (U).
fn joining_types() -> BTreeMap<u32, String> {
    let mut types = BTreeMap::new();
    for line in database("DerivedJoiningType.txt").lines() {
        let data = line.split('#').next().unwrap_or_default();
        let Some((codes, kind)) = data.split_once(';') else {
            continue;
        };
        let codes = codes.trim();
        let (first, last) = codes.split_once("..").unwrap_or((codes, codes));
        let code = |field: &str| {
            u32::from_str_radix(field, 16).unwrap_or_else(|_| panic!("a code point: {field}"))
        };
        for code in code(first)..=code(last) {
            types.insert(code, kind.trim().to_owned());
        }
    }
    types
}

/// The forms of BEH, `kind`'s character and BEH, all at one level, as the
/// rules give them for a character of the type `kind` (the Unicode
/// Standard, section 9.2, R1 to R7).
fn expected(kind: &str) -> [Option<Form>; 3] {
    match kind {
        "D" => [Some(Form::Initial), Some(Form::Medial), Some(Form::Final)],
        "R" => [Some(Form::Initial), Some(Form::Final), Some(Form::Isolated)],
        "L" => [Some(Form::Isolated), Some(Form::Initial), Some(Form::Final)],
        // Join-causing, shown as itself; transparent, skipped.
        "C" | "T" => [Some(Form::Initial), None, Some(Form::Final)],
        _ => [Some(Form::Isolated), None, Some(Form::Isolated)],
    }
}

/// Verifies: REQ-TEXT-7. Technique: exhaustive (every code point, alone
/// and between two dual-joining letters, at the right-to-left level 1).
/// Oracle: specification (the tree's `DerivedJoiningType.txt`, and the
/// rules R1 to R7 of the Unicode Standard, section 9.2; a letter of a
/// left-to-right script, against its direction there, joins nothing).
#[test]
fn every_code_point_joins_as_its_joining_type_in_the_database_says() {
    let types = joining_types();
    assert!(
        types.len() > 2000,
        "the code points the file lists: {}",
        types.len()
    );
    let mut failed = Vec::new();
    for character in (0..=0x10_ffff).filter_map(char::from_u32) {
        let listed = types.get(&u32::from(character)).map_or("U", String::as_str);
        let kind = if strong(character) == Some(Direction::LeftToRight) {
            "U"
        } else {
            listed
        };
        let alone = match kind {
            "D" | "R" | "L" => Some(Form::Isolated),
            _ => None,
        };
        let between = forms(&[(BEH, 1), (character, 1), (BEH, 1)]);
        if forms(&[(character, 1)]) != [alone] || between != expected(kind) {
            failed.push(format!("U+{:04X} ({kind})", u32::from(character)));
        }
    }
    assert_eq!(failed, Vec::<String>::new());
}
