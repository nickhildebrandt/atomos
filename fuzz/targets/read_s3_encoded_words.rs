// SPDX-License-Identifier: Apache-2.0

//! A user metadata value as atomos-s3 reads its RFC 2047 encoded words
//! (§7: every parser boundary; roadmap M23.1): any text read or refused,
//! never a panic, no value longer than the bound read; a value read, and
//! the input itself where it is text, written as a header carries it and
//! read back as itself, each written word at most 75 characters.

use atomos_s3::encoded_words::{self, LONGEST};

/// That `value` is written as words of at most 75 characters, or as it
/// is, and reads back as itself.
fn written_back(value: &str) {
    let written = encoded_words::encoded(value);
    if written != value {
        assert!(
            written.split(' ').all(|word| word.len() <= 75),
            "each word written is at most 75 characters"
        );
    }
    if written.len() <= LONGEST {
        assert_eq!(
            encoded_words::read(&written).as_deref(),
            Ok(value),
            "a value written reads back as itself"
        );
    }
}

/// One run: the bytes as a header's value, and as a value to write.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    written_back(text);
    if let Ok(value) = encoded_words::read(text) {
        assert!(text.len() <= LONGEST, "no value past the bound is read");
        written_back(&value);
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
        eprintln!("read_s3_encoded_words: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
