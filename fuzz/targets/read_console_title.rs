// SPDX-License-Identifier: GPL-3.0-or-later

//! The title a program in the Console's terminal sets (OSC 0 and 2), read
//! by `atomos-console-model` before a tab and the window show it: text any
//! program, or a file `cat` shows, chose (§7: every parser boundary). The
//! title shown holds no control, no character that turns text around, no
//! run of white space, at most its bound and an ellipsis; and reading it
//! again changes nothing.
//!
//! Checksums: none.

use atomos_console_model::title;

/// One run: the text, as VTE hands it over, read, and the title held to
/// what a tab may show.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some(shown) = title::read(text) else {
        return;
    };
    assert!(!shown.is_empty());
    assert!(shown.chars().count() <= title::MAX_CHARACTERS + 1);
    assert!(!shown.chars().any(char::is_control), "{shown:?}");
    assert!(!shown.contains("  ") && !shown.starts_with(' ') && !shown.ends_with(' '));
    assert!(
        !shown.chars().any(|character| matches!(
            character,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )),
        "{shown:?}"
    );
    if !shown.ends_with(title::ELLIPSIS) {
        assert_eq!(
            title::read(&shown).as_deref(),
            Some(shown.as_str()),
            "reading it again changes it"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_console_title: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
