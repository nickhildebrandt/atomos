// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-REPLICATION-19. Technique: fuzz. Oracle: invariant.
//!
//! The machines a guard Lease's annotation names, which the CSI controller
//! writes and every node agent reads (`atomos_holder::guard::read`, §7:
//! every parser boundary). Whatever the bytes are, the reader refuses them
//! or reads one to the most names, each a node's and once, that joined
//! again are exactly the input -- never a crash.

use atomos_holder::guard::{self, MOST_MACHINES};
use atomos_kubernetes::object;

/// One run: read the list, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(machines) = guard::read(text) {
        assert!(!machines.is_empty() && machines.len() <= MOST_MACHINES);
        assert!(machines.iter().all(|machine| object::label(machine)));
        assert_eq!(machines.join(","), text);
    }
}

/// Under AFL -- `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_holder_machines: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
