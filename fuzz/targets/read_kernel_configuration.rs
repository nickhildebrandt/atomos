// SPDX-License-Identifier: Apache-2.0

//! The effective switches' record of the kernel's `.config` after `make
//! olddefconfig`, as `atomos_recipe::effective` reads it (brief
//! recipeeffective, item 2): a file a kernel recipe's build (01-kernelline)
//! leaves, which the plan holds every switch the recipe asks to
//! (CONTRIBUTING.md 7: every parser boundary). What is checked, and nothing
//! more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a record read holds a request made of its own entries: the check
//!   refuses nothing a record says;
//! - no entry's key is empty.
//!
//! Its seed is Linux 7.3.10's own `.config`, made from a requested fragment
//! on a build VM, a test holding it equal to the fixture.
//!
//! Checksums: none.

use atomos_recipe::effective::{Format, Requested, differences};

/// The record's format.
const FORMAT: Format = Format::Kconfig;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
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
        eprintln!("read_kernel_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
