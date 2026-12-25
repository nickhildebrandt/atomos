// SPDX-License-Identifier: Apache-2.0

//! An RFC 9485 I-Regexp as `atomos-jsonpath` reads it, for the `match`
//! and `search` functions of a `JSONPath` filter: the input up to its first
//! NUL byte is the regexp, each part after a further NUL a text to match.
//! Any text ends in a regexp or a refusal, never in a panic; matching and
//! searching any text end, never in a panic; and a text the regexp matches
//! whole, it also finds within that text and within any text around it.
//!
//! Checksums: none.

use atomos_jsonpath::iregexp::Regexp;

/// The characters of a text matched: few enough that a run stays far below
/// AFL's time limit with a program at its largest.
const LONGEST_TEXT: usize = 256;

/// One run: the regexp read, then matched against, and searched in, each
/// text and each text set between two other characters.
fn exercise(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    let mut parts = input.split('\0');
    let Ok(regexp) = Regexp::read(parts.next().unwrap_or_default()) else {
        return;
    };
    for text in parts.chain([""]) {
        let text: String = text.chars().take(LONGEST_TEXT).collect();
        let whole = regexp.is_match(&text);
        let within = regexp.search(&text);
        if whole {
            assert!(within, "a text matched whole is found in itself");
            assert!(
                regexp.search(&format!("a{text}\u{10ffff}")),
                "a text matched whole is found within another"
            );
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
        eprintln!("read_iregexp: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
