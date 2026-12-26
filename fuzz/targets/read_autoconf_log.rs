// SPDX-License-Identifier: Apache-2.0

//! The effective switches' record of autoconf's `config.log`: its output
//! variables, `confdefs.h` and the summary `configure` logs last, as
//! `atomos_recipe::effective` reads it (brief recipeeffective, item 2), and
//! its run-checks, as `atomos_recipe::checks` reads them: a file an
//! autotools recipe's build writes, which the plan holds every switch the
//! recipe asks to and every run-check to having run its program
//! (CONTRIBUTING.md 7: every parser boundary). What is checked, and nothing
//! more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a record read holds a request made of its own entries: the check
//!   refuses nothing a record says;
//! - no entry's key is empty;
//! - its run-checks are read or refused without a panic, the same each
//!   time, a run-check the loader refused never passes for one that ran,
//!   and no check is without its name.
//!
//! Its seed is util-linux 2.42.4's, configured with its recipe's switches
//! on a build VM, a test holding it equal to the fixture.

use atomos_recipe::checks::Log;
use atomos_recipe::effective::{Format, Requested, differences};

/// The record's format.
const FORMAT: Format = Format::Autoconf;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let runs = Log::Autoconf.read(&text);
    assert_eq!(runs, Log::Autoconf.read(&text), "the same runs each time");
    if let Ok(runs) = runs {
        assert!(
            runs.iter().all(|run| run.loader.is_none() || !run.ran()),
            "a refused program never ran"
        );
        assert!(
            runs.iter().all(|run| !run.check.trim().is_empty()),
            "a check is named: {runs:?}"
        );
    }
    let first = FORMAT.read(&text);
    assert_eq!(
        first,
        FORMAT.read(&text),
        "read, or refused, the same each time"
    );
    let Ok(effective) = first else {
        return;
    };
    let own: Vec<Requested> = effective
        .entries
        .iter()
        .map(|(key, value)| Requested {
            switch: key.clone(),
            key: key.clone(),
            value: Some(value.clone()),
        })
        .collect();
    assert!(
        differences(FORMAT, &own, &effective).is_empty(),
        "a record holds its own entries"
    );
    assert!(
        effective.entries.keys().all(|key| !key.is_empty()),
        "no key is empty"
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
        eprintln!("read_autoconf_log: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
