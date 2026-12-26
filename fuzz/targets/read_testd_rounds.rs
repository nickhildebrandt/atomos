// SPDX-License-Identifier: Apache-2.0

//! What a test daemon said, a line each, as `atomos test` and the test kit
//! hold its rounds to their summaries and keep its breaking run's lines
//! (docs/boot/testd.md, "Said on its line" and "Breaking what it asked";
//! section 7: every parser boundary): any lines give the ways they fail their
//! rounds, each said, never a panic; a summary read is written as the very
//! line it was read from; a breaking run's line read is written, its fields
//! cut to their bounds, as a line that reads and is written as itself; and
//! what a run's evidence keeps of them is the breaking run's lines alone,
//! each within its bound.

use atomos_test_world::broken::{self, Broken};
use atomos_test_world::summary::{self, Summary};

/// One run: the lines held to their rounds, each line read as a summary and
/// as a breaking run's line and written again, and what evidence keeps.
fn exercise(data: &[u8]) {
    let said = String::from_utf8_lossy(data);
    for difference in summary::differences(&said) {
        assert!(!difference.to_string().is_empty());
    }
    for line in said.lines() {
        if let Some(read) = Summary::read(line) {
            assert_eq!(read.written(), line);
        }
        if let Some(read) = Broken::read(line) {
            let written = read.written();
            let again = Broken::read(&written).map(|again| again.written());
            assert_eq!(again.as_deref(), Some(written.as_str()));
        }
    }
    let kept = broken::kept(&said);
    for line in kept.lines() {
        assert!(line.starts_with(broken::PREFIX));
        assert!(line.len() <= broken::KEPT);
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
        eprintln!("read_testd_rounds: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
