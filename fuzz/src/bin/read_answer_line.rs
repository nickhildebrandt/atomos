// SPDX-License-Identifier: Apache-2.0

//! A line of a test daemon's read as an answer (`docs/boot/testd.md`,
//! "What it says"), as `atomos test` reads the machine's daemon and the
//! prober off their transcripts (§7: every parser boundary): a verdict,
//! a claim and its origin, the reason and the values expected and found --
//! or no answer, never a panic; each read written back on one line and read
//! again as itself.
//!
//! Of the values, `steal` and `unaccounted` are said together or not at
//! all.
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
