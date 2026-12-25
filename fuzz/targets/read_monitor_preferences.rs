// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-DISPLAY-10. Technique: syntax. Oracle: invariant, relation.
//!
//! A person's monitor preferences as the compositor reads them back from
//! their file, through `atomos_monitor::preference::read` (CONTRIBUTING.md
//! 7: every parser boundary; decision 0341). What is checked: it reads or
//! refuses, never panics; and what reads is written again as bytes that
//! read to the same preferences.

use atomos_monitor::preference::read;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(preferences) = read(data) else {
        return;
    };
    let written = preferences.write();
    assert_eq!(
        read(&written).ok().as_ref(),
        Some(&preferences),
        "written again"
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
        eprintln!("read_monitor_preferences: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
