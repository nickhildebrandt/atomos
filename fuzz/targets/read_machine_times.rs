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
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
