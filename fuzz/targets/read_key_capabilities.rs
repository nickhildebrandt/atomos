// SPDX-License-Identifier: GPL-3.0-or-later

//! An input device's keys as the compositor reads them from sysfs to
//! choose its compose key (decision 0222), through
//! `atomos_compositor::input::capabilities::read` (CONTRIBUTING.md 7: every
//! parser boundary). What is checked: the bitmap reads or is refused, never
//! a panic; one that reads names no key beyond `KEY_MAX`, holds at most
//! twelve words of hexadecimal digits apart by single spaces, and is a
//! keyboard exactly where it has every key from Escape to D.
//!
//! Checksums: none.

use atomos_compositor::input::capabilities;

/// The highest key code, `KEY_MAX`.
const KEY_MAX: u16 = 0x2ff;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(keys) = capabilities::read(text) else {
        return;
    };
    let bitmap = text.strip_suffix('\n').unwrap_or(text);
    assert!(bitmap.split(' ').count() <= 12, "{text:?} read");
    assert!(
        bitmap
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{text:?} read"
    );
    assert!(!keys.has(KEY_MAX + 1), "a key beyond KEY_MAX in {text:?}");
    assert_eq!(
        keys.is_keyboard(),
        (1..32).all(|code| keys.has(code)),
        "{text:?}"
    );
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
        eprintln!("read_key_capabilities: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
