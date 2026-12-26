// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: R18.2. Technique: fuzz. Oracle: invariant.
//! The Calculator's answers helper's questions as their one reader reads them
//! (`atomos_calculator_model::answers::question::read`; §7: every parser
//! boundary; decision 0262): one datagram, bounded, UTF-8, in its form.
//!
//! What reads is written again and reads back as itself.

use atomos_calculator_model::answers::question::read;

/// One run: read the input as a question.
fn exercise(data: &[u8]) {
    let Ok(read_once) = read(data) else {
        return;
    };
    assert_eq!(read(&read_once.bytes()).ok().as_ref(), Some(&read_once));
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
        eprintln!("read_calculator_question: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
