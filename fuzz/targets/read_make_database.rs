// SPDX-License-Identifier: Apache-2.0

//! Verifies: 0300, D-20261224-0025.
//!
//! The effective switches' record of a Makefile configured by its
//! variables: GNU make's data base, as `make --print-data-base` prints it
//! and `atomos_recipe::effective` reads it (brief recipekinds, item 1): a
//! file the build captures, which the plan holds every variable the recipe
//! gives to (CONTRIBUTING.md 7: every parser boundary) -- read both for the
//! command line's variables and for the Makefile's own values
//! (`Format::MakeOwn`, the review of nssrecipe, finding 3). What is checked
//! of each reading, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a record read holds a request made of its own entries: the check
//!   refuses nothing a record says;
//! - no entry's key is empty.
//!
//! Its seeds are zstd 1.6.0's, printed with its recipe's variables, and NSS
//! 3.135's printed without its link variable's value, each on a build VM, a
//! test holding each equal to its fixture.
//!
//! Checksums: none.

use atomos_recipe::effective::{Format, Requested, differences};

/// The record's two readings: the command line's variables and the
/// Makefile's own values.
const FORMATS: [Format; 2] = [Format::MakeDatabase, Format::MakeOwn];

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for format in FORMATS {
        read(format, &text);
    }
}

/// One reading of `text` in `format`.
fn read(format: Format, text: &str) {
    let first = format.read(text);
    assert_eq!(
        first,
        format.read(text),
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
        differences(format, &own, &effective).is_empty(),
        "a record holds its own entries"
    );
    assert!(
        effective.entries.keys().all(|key| !key.is_empty()),
        "no key is empty"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
