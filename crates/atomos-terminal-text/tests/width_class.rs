// SPDX-License-Identifier: MIT OR Apache-2.0

//! The width class of every Unicode scalar value against the Unicode
//! Character Database's files themselves, read here and not by the
//! generator the table is made by: `EastAsianWidth.txt`'s ambiguous
//! characters, `DerivedGeneralCategory.txt`'s private use and
//! `emoji-data.txt`'s emoji presentation, each a class where the columns
//! the crate gives rest on it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_terminal_text::{WidthClass, columns, width_class};

#[path = "common/database.rs"]
mod database;

/// The code points `file` gives `value`.
fn given(file: &str, value: &str) -> BTreeSet<u32> {
    database::ranges(file)
        .into_iter()
        .filter(|(_, _, given)| given == value)
        .flat_map(|(first, last, _)| first..=last)
        .collect()
}

/// Verifies: REQ-OUT-9. Technique: exhaustive (every Unicode scalar
/// value). Oracle: specification (the classes as `width_class` documents
/// them, of the properties `EastAsianWidth.txt`, `DerivedGeneralCategory.txt`
/// and `emoji-data.txt` give, read directly).
#[test]
fn every_character_s_class_is_the_property_its_columns_rest_on() {
    let ambiguous = given("EastAsianWidth.txt", "A");
    let private = given("DerivedGeneralCategory.txt", "Co");
    let marks = given("DerivedGeneralCategory.txt", "Mn");
    let presentation = given("emoji-data.txt", "Emoji_Presentation");
    let mut counted: BTreeMap<WidthClass, usize> = BTreeMap::new();
    for character in (0..=0x10_ffff).filter_map(char::from_u32) {
        let code = u32::from(character);
        let expected = match columns(character) {
            1 if private.contains(&code) => WidthClass::PrivateUse,
            1 if ambiguous.contains(&code) => WidthClass::Ambiguous,
            2 if presentation.contains(&code) => WidthClass::EmojiPresentation,
            _ => WidthClass::Settled,
        };
        assert_eq!(width_class(character), expected, "U+{code:04X}");
        *counted.entry(expected).or_default() += 1;
        if expected == WidthClass::Settled && ambiguous.contains(&code) {
            assert!(
                marks.contains(&code),
                "an ambiguous character settled is a mark, drawn on its base: U+{code:04X}"
            );
        }
    }
    // Every private-use character and every emoji of emoji presentation is
    // of its class: none is a mark or a control, which would settle it.
    assert_eq!(counted[&WidthClass::PrivateUse], private.len());
    assert_eq!(counted[&WidthClass::EmojiPresentation], presentation.len());
    assert!(counted[&WidthClass::Ambiguous] > 0);
}
