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
//!   status;
//! - what the build found outside its places, read from the same text as
//!   the log and as `build.ninja` (`atomos_recipe::found`), is read without
//!   a panic and the same each time; each argument is named once, by a
//!   path that leaves the build's places, with the line it stands on, and
//!   the hold refuses exactly where something is named.
//!
//! Its seeds are the run-check fixture project's log, configured on a build
//! VM with its library laid noexec, a test holding it equal to the
//! fixture; and the first campaign's crash (2026-12-25), minimised: a name
//! of quotes after a refusal, with an answer that is none of meson's, once
//! read as a check named by nothing.
//!
//! Checksums: none.

use atomos_recipe::checks::Log;
use atomos_recipe::found::{foreign, held};

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let found = foreign(&text, &text);
    assert_eq!(found, foreign(&text, &text), "the same paths each time");
    for (at, each) in found.iter().enumerate() {
        assert!(each.line >= 1, "a line is counted from 1: {each:?}");
        assert!(
            each.found.contains('/') || each.found.ends_with(".."),
            "a path is named: {each:?}"
        );
        assert!(
            !found
                .iter()
                .skip(at + 1)
                .any(|other| other.found == each.found),
            "each once: {each:?}"
        );
    }
    assert_eq!(held(&text, &text).is_err(), !found.is_empty());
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
