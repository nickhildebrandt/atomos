// SPDX-License-Identifier: Apache-2.0

//! A version's boot count, read out of its system entry's file name by
//! PID 1 as it repairs the ESP and tells a boot on trial (roadmap M8.32),
//! and by the updater as it puts a version in place: the name of a file on
//! the ESP, which whoever reaches the ESP chooses. Whatever the name, the
//! reading ends in a count, none, or a refusal -- never a panic, which in
//! PID 1 is a machine that stops before it can say why -- and every
//! transition of the state machine holds: what is read is written back as
//! read, a start takes one try and counts one done as systemd-boot's does,
//! and `systemd-bless-boot bad` leaves no try and keeps the done count.
//!
//! Checksums: none.

use atomos_boot_disk::esp::boot_count::{self, MOST};

/// One run: the name read, written back, started and failed.
fn exercise(data: &[u8]) {
    let Ok(name) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(named) = boot_count::read(name) else {
        assert!(!name.to_ascii_lowercase().ends_with(".conf"));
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
    let failed = count.failed();
    assert!(!failed.has_a_try());
    assert_eq!(failed.done(), count.done());
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
