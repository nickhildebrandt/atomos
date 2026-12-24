// SPDX-License-Identifier: GPL-3.0-or-later

//! The title a program gives its terminal (OSC 0 and 2), as a tab and the
//! window show it.

use atomos_console_model::title::{ELLIPSIS, MAX_CHARACTERS, read};
use proptest::prelude::*;

#[test]
fn a_title_is_shown_as_it_was_written() {
    assert_eq!(
        read("anna@laptop: ~/Projekte").as_deref(),
        Some("anna@laptop: ~/Projekte")
    );
    assert_eq!(
        read("Lebensl\u{e4}ufe \u{1f4c4}").as_deref(),
        Some("Lebensl\u{e4}ufe \u{1f4c4}")
    );
}

#[test]
fn white_space_is_one_space_and_the_ends_are_trimmed() {
    assert_eq!(
        read("  vim \t\n main.rs \r ").as_deref(),
        Some("vim main.rs")
    );
    assert_eq!(read(" \t "), None, "only white space is no title");
    assert_eq!(read(""), None);
}

#[test]
fn control_characters_and_direction_changes_are_removed() {
    assert_eq!(
        read("a\u{7}b\u{1b}c\u{7f}d\u{9b}e").as_deref(),
        Some("abcde")
    );
    // CVE-2021-42574's trick: text shown in another order than written.
    assert_eq!(read("rm\u{202e}txt.exe").as_deref(), Some("rmtxt.exe"));
    for mark in [
        '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{2066}', '\u{2069}',
    ] {
        assert_eq!(
            read(&format!("a{mark}b")).as_deref(),
            Some("ab"),
            "{mark:?}"
        );
    }
    assert_eq!(read("\u{1b}\u{7}"), None, "nothing shown is no title");
}

#[test]
fn a_long_title_is_cut_with_an_ellipsis() {
    let long = "x".repeat(MAX_CHARACTERS + 10);
    let shown = read(&long).expect("a title");
    assert_eq!(shown.chars().count(), MAX_CHARACTERS + 1);
    assert!(shown.ends_with(ELLIPSIS));
    // Exactly the bound is shown whole.
    assert_eq!(
        read(&"y".repeat(MAX_CHARACTERS))
            .expect("a title")
            .chars()
            .count(),
        MAX_CHARACTERS
    );
    // A space at the bound is where the cut comes.
    let spaced = format!("{} z", "y".repeat(MAX_CHARACTERS - 1));
    assert_eq!(
        read(&spaced),
        Some(format!("{}{ELLIPSIS}", "y".repeat(MAX_CHARACTERS - 1)))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// No title shown holds a control character, a direction change, two
    /// spaces in a row, or white space at its ends, and none is longer
    /// than the bound and its ellipsis.
    #[test]
    fn a_shown_title_is_clean(text in any::<String>()) {
        if let Some(title) = read(&text) {
            prop_assert!(!title.chars().any(char::is_control));
            prop_assert!(!title.contains("  "));
            prop_assert_eq!(title.trim(), title.as_str());
            prop_assert!(title.chars().count() <= MAX_CHARACTERS + 1);
            let turns = title.chars().any(|character| matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'));
            prop_assert!(!turns);
        }
    }
}
