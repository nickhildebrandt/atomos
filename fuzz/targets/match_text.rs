// SPDX-License-Identifier: Apache-2.0

//! The one match of the atomos Desktop (decision 0205): what a person
//! types, the input's first line, against any text, the rest -- folded,
//! matched fuzzily and as contained words, never a panic: a contained
//! match is never better than the fuzzy one, and every part a match marks
//! is inside the text, on its characters' boundaries, in order.
//!
//! Checksums: none.

/// One run: the pattern and the text, matched both ways.
fn exercise(data: &[u8]) {
    use atomos_matching::{Candidate, Pattern};
    let input = String::from_utf8_lossy(data);
    let (typed, text) = input.split_once('\n').unwrap_or((&input, ""));
    let Some(pattern) = Pattern::new(typed) else {
        return;
    };
    let candidate = Candidate::new(text);
    let fuzzy = pattern.fuzzy(&candidate);
    let contained = pattern.contained(&candidate);
    if let Some(contained) = &contained {
        let fuzzy = fuzzy.as_ref().expect("a contained match is a fuzzy one");
        assert!(contained.score() <= fuzzy.score());
    }
    for matched in fuzzy.iter().chain(contained.iter()) {
        let mut end = 0;
        for range in matched.ranges() {
            assert!(range.start >= end && range.start < range.end && range.end <= text.len());
            assert!(text.is_char_boundary(range.start) && text.is_char_boundary(range.end));
            end = range.end;
        }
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
        eprintln!("match_text: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
