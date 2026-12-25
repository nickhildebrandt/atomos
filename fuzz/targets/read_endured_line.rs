// SPDX-License-Identifier: Apache-2.0

//! A test daemon's console read as the long run's judgements
//! (`docs/boot/testd.md`, `endured`), as `atomos test` reads the machine's
//! daemon off its serial console (§7: every parser boundary): each line a
//! verdict, a resource, whose it is and why, up to the summary that counts
//! them -- or nothing, never a panic; each read written back and read again
//! as itself.

use atomos_test_world::endurance::{self, Endured, Summary};

/// One run: the bytes read as what a console said, and each judgement and
/// the summary written back and read again.
fn exercise(data: &[u8]) {
    let said = String::from_utf8_lossy(data);
    for line in said.lines() {
        if let Some(endured) = Endured::read(line) {
            let written = endured.line();
            assert!(!written.contains(['\n', '\r']), "{written:?}");
            assert_eq!(Endured::read(&written), Some(endured));
        }
        if let Some(summary) = Summary::read(line) {
            assert_eq!(Summary::read(&summary.line()), Some(summary));
        }
    }
    if let Some((endured, summary)) = endurance::read(&said) {
        assert!(endured.len() <= said.lines().count());
        // What is read counts no more than a count holds.
        assert!(summary.total().is_some(), "{summary:?}");
        let _ = endurance::unproven(&endured);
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
        eprintln!("read_endured_line: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
