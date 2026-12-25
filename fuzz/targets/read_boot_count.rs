// SPDX-License-Identifier: Apache-2.0

//! A UKI's boot count, read out of its file name by PID 1 as atomos Setup
//! gives back its try (roadmap M8.32), and by the updater as it puts a
//! version in place: the name of a file on the ESP, which whoever reaches
//! the ESP chooses. Whatever the name, the reading ends in a count, none, or
//! a refusal -- never a panic, which in PID 1 is a machine that stops before
//! it can say why -- and every transition of the state machine holds: what
//! is read is written back as read, a start takes one try and counts one
//! done as systemd-boot's does, and Setup's give-back is that start undone,
//! never with more tries than the version had.
//!
//! Checksums: none.

use atomos_init::esp::boot_count::{self, MOST};

/// One run: the name read, written back, started, given back and failed.
fn exercise(data: &[u8]) {
    let Ok(name) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(named) = boot_count::read(name) else {
        assert!(!name.to_ascii_lowercase().ends_with(".efi"));
        return;
    };
    let written = named.to_string();
    assert_eq!(boot_count::read(&written).ok().as_ref(), Some(&named));
    let Some(count) = named.count() else {
        assert_eq!(written, name);
        return;
    };
    let started = count.started();
    assert_eq!(started.left(), count.left().saturating_sub(1));
    assert_eq!(started.done(), count.done().saturating_add(1).min(MOST));
    let back = started.given_back().expect("a start to give back");
    assert!(back.left() <= count.left().max(1));
    if count.left() >= 2 {
        assert_eq!(back.left(), count.left());
    }
    if count.done() < MOST {
        assert_eq!(back.done(), count.done());
    }
    let failed = count.failed();
    assert!(!failed.has_a_try());
    assert_eq!(failed.done(), count.done());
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
        eprintln!("read_boot_count: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
