// SPDX-License-Identifier: GPL-3.0-or-later

//! A search finds the text typed, literally, ignoring case until a capital
//! letter is typed.

use atomos_console_model::search::{Search, of};
use proptest::prelude::*;

#[test]
fn every_character_of_pcre2_s_syntax_is_escaped() {
    let search = of(r"a.b*(c)[d]{2}|f?g+h^i$j\k");
    assert_eq!(
        search.map(|search| search.pattern),
        Some(r"a\.b\*\(c\)\[d\]\{2\}\|f\?g\+h\^i\$j\\k".to_owned())
    );
}

#[test]
fn a_nul_is_written_as_an_escape_and_the_rest_as_typed() {
    let search = of("a\0b-\u{fc}");
    assert_eq!(
        search,
        Some(Search {
            pattern: "a\\x{0}b-\u{fc}".to_owned(),
            caseless: true,
        })
    );
}

#[test]
fn a_capital_letter_makes_the_search_heed_case() {
    assert_eq!(of("make").map(|search| search.caseless), Some(true));
    assert_eq!(of("Make").map(|search| search.caseless), Some(false));
    assert_eq!(of("\u{c9}COLE").map(|search| search.caseless), Some(false));
    assert_eq!(of("123").map(|search| search.caseless), Some(true));
}

#[test]
fn empty_text_searches_for_nothing() {
    assert_eq!(of(""), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Removing the escapes gives the text back: nothing is lost or added.
    #[test]
    fn the_pattern_is_the_text_escaped(text in "\\PC{1,40}") {
        let pattern = of(&text).map_or_default(|search| search.pattern);
        let mut unescaped = String::new();
        let mut characters = pattern.chars();
        while let Some(character) = characters.next() {
            if character == '\\' {
                match characters.next() {
                    Some('x') => {
                        let escape: String = characters.by_ref().take(4).collect();
                        prop_assert_eq!(escape.as_str(), "{0}");
                        unescaped.push('\0');
                    }
                    Some(escaped) => unescaped.push(escaped),
                    None => prop_assert!(false, "a trailing backslash in {}", pattern),
                }
            } else {
                unescaped.push(character);
            }
        }
        prop_assert_eq!(unescaped, text);
    }
}
