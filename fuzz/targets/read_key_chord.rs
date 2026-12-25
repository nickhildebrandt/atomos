// SPDX-License-Identifier: Apache-2.0

//! A kiosk's administrator's chord as its configuration and its
//! compositor's command line write it (roadmap M22.15, §7: every parser
//! boundary). Whatever the bytes are, the reader refuses them, naming them,
//! or reads a chord -- never a crash -- and a chord read is written back as
//! the very text, and read again as itself: one form, no other.
//!
//! Checksums: none.

use atomos_kiosk_options::Chord;

/// One run: read the text, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Chord::read(text) {
        Ok(chord) => {
            let written = chord.to_string();
            assert_eq!(written, text);
            assert_eq!(Chord::read(&written), Ok(chord));
            assert!(chord.modifiers().count() >= 2);
            assert!((1..=atomos_kiosk_options::LAST_FUNCTION_KEY).contains(&chord.function()));
        }
        Err(error) => assert_eq!(error.written, text),
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_key_chord: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
