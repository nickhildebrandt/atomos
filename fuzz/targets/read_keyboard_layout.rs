// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine's keyboard layout as the compositor reads it from
//! `/etc/default/keyboard`, through `atomos_compositor::input::layout::read`
//! (CONTRIBUTING.md 7: every parser boundary). What is checked: it reads or
//! fails naming a line within the text, never panics; a layout that reads
//! holds only XKB's own characters, so that no name it hands XKB reaches
//! outside XKB's directory, and XKB compiles it or refuses, never panics;
//! `chosen`, handed the same text, falls back to `us` exactly where `read`
//! fails.
//!
//! Checksums: none.

use atomos_compositor::input::keyboard::Keyboard;
use atomos_compositor::input::layout::{self, Error, Layout};

/// Whether `name` holds only what an XKB name may.
fn is_xkb(name: &str) -> bool {
    name.chars()
        .all(|character| character.is_ascii_alphanumeric() || "_-+:().,".contains(character))
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data).into_owned();
    let read = layout::read(&text);
    let (chosen, why) = layout::chosen(Ok(text.clone()));
    match read {
        Ok(read) => {
            assert_eq!(chosen, read, "chosen is what reads");
            assert_eq!(why, None, "nothing to say of a layout that reads");
            for name in [&read.model, &read.layout, &read.variant, &read.options] {
                assert!(is_xkb(name), "{name:?} holds no XKB name's characters");
                assert!(!name.contains('/'), "{name:?} names a path");
            }
            assert!(!read.layout.is_empty(), "a layout names one");
            // Compiled, or refused; the compositor falls back on a refusal.
            let _compiled = Keyboard::new(&read);
        }
        Err(error) => {
            assert_eq!(chosen, Layout::default(), "a refusal falls back to us");
            assert!(why.is_some(), "a refusal is said");
            let lines = text.lines().count().max(1);
            let line = match error {
                Error::NoAssignment { line }
                | Error::Unquotable { line }
                | Error::Character { line, .. } => Some(line),
                Error::NoLayout => None,
            };
            if let Some(line) = line {
                assert!(line >= 1 && line <= lines, "line {line} of {lines}");
            }
        }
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
        eprintln!("read_keyboard_layout: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
