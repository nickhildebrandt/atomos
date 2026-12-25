// SPDX-License-Identifier: Apache-2.0

//! A line of a test daemon's console read as an answer (`docs/boot/testd.md`,
//! "What it says"), as `atomos test` reads the machine's daemon and the
//! prober off their serial consoles (§7: every parser boundary): a verdict,
//! a claim and its origin, the reason and the values expected and found --
//! or no answer, never a panic; each read written back on one line and read
//! again as itself.
//!
//! Checksums: none.

use atomos_test_world::answer::Answer;

/// One run: the bytes read as a line of a console, and what is read written
/// back and read again.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    if let Some(answer) = Answer::read(&line) {
        let written = answer.written();
        assert!(!written.contains(['\n', '\r']), "{written:?}");
        assert_eq!(Answer::read(&written), Some(answer));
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
        eprintln!("read_answer_line: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
