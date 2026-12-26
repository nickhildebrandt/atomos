// SPDX-License-Identifier: Apache-2.0

//! The kernel's files the compositor reads what the machine took of its
//! clock from (`atomos_wayland::clients::machine`; porting record F-14):
//! `/proc/stat`'s processors' steal, a thread's `stat`, a control group's
//! `memory.pressure`, and the process's control group. What is checked,
//! and nothing more:
//!
//! - any bytes are read or refused by each reader without a panic, and the
//!   same each time;
//! - no processor is numbered past the kernel's own bound, so no file makes
//!   the reader hold a list longer than it;
//! - a group read is a path below the groups' root, of names alone, that
//!   never leaves it.

use std::path::Component;

use atomos_wayland::clients::machine::{group, processors, stall, task};

/// One run.
fn exercise(data: &[u8]) {
    let read = processors::read(data);
    assert_eq!(processors::read(data), read, "read twice, the same");
    if let Ok(taken) = &read {
        assert!(
            taken.len() <= processors::PROCESSORS,
            "{} processors",
            taken.len()
        );
    }
    assert_eq!(task::read(data), task::read(data), "read twice, the same");
    assert_eq!(stall::read(data), stall::read(data), "read twice, the same");
    assert_eq!(group::read(data), group::read(data), "read twice, the same");
    if let Ok(group) = group::read(data) {
        assert!(
            group
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
            "{group:?} leaves the groups' root"
        );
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
        eprintln!("read_machine_times: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
