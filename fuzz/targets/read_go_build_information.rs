// SPDX-License-Identifier: Apache-2.0

//! The effective switches' record of what `go version -m` prints of the
//! programs a Go build made, as `atomos_recipe::effective` reads it (brief
//! k3srecipe): a file a Go recipe's build captures, which the plan holds
//! every switch the recipe asks to (CONTRIBUTING.md 7: every parser
//! boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a record read names the Go it was built with, and holds a request
//!   made of its own entries: the check refuses nothing a record says;
//! - no entry's key is empty;
//! - a record read once more after its first program is said again holds
//!   the same entries: every program of a build is built alike.
//!
//! Its seed is k3s v1.37.4+k3s1's, built by its recipe's plan on a build
//! VM with the Go that Go's chain, built by hand there, made; a test holds
//! it equal to the fixture.

use atomos_recipe::effective::{Format, Requested, differences};

/// The record's format.
const FORMAT: Format = Format::Go;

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
    assert!(
        effective.entries.contains_key("go"),
        "a record names its Go"
    );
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
    // The first program's lines said again, as a second program built
    // alike: the same entries.
    let lines: Vec<&str> = text.lines().collect();
    let length = lines
        .iter()
        .skip(1)
        .position(|line| !line.starts_with('\t'))
        .map_or(lines.len(), |at| at + 1);
    let mut twice = lines[..length].join("\n");
    twice.push('\n');
    twice.push_str(&lines[..length].join("\n"));
    twice.push('\n');
    assert_eq!(
        FORMAT.read(&twice).map(|read| read.entries),
        FORMAT
            .read(&(lines[..length].join("\n") + "\n"))
            .map(|read| read.entries),
        "a program said twice is the same record as said once"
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
        eprintln!("read_go_build_information: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
