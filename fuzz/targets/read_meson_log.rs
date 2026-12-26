// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-719. Technique: property. Oracle: invariant.
//! The run-checks of meson's `meson-logs/meson-log.txt`, as
//! `atomos_recipe::checks` reads them: a file a meson recipe's build
//! writes, whose every run-check the plan holds to having run its program
//! (CONTRIBUTING.md 7: every parser boundary). What is checked, and nothing
//! more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read without a
//!   panic, and the same each time;
//! - a run-check the loader refused never passes for one that ran, and a
//!   check is never without its name: none is empty or blank, whatever its
//!   status.
//!
//! Its seeds are the run-check fixture project's log, configured on a build
//! VM with its library laid noexec, a test holding it equal to the
//! fixture; and the first campaign's crash (2026-12-25), minimised: a name
//! of quotes after a refusal, with an answer that is none of meson's, once
//! read as a check named by nothing.

use atomos_recipe::checks::Log;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = Log::Meson.read(&text);
    assert_eq!(first, Log::Meson.read(&text), "the same runs each time");
    let Ok(runs) = first else {
        return;
    };
    for run in &runs {
        assert!(
            run.loader.is_none() || !run.ran(),
            "a refused program never ran"
        );
        assert!(!run.check.trim().is_empty(), "a check is named: {run:?}");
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
        eprintln!("read_meson_log: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
