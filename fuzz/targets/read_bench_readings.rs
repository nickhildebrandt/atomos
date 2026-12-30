// SPDX-License-Identifier: Apache-2.0

//! What the machine under test said coming up took, as `cargo xtask scenario verify`
//! reads it from the console `atomos test` keeps (roadmap M0.44,
//! docs/boot/testd.md "What coming up took"): any bytes a serial line
//! carried -- the kernel's and systemd's lines among the daemon's, a line
//! another writer broke into, a console cut off. Whatever the bytes, the
//! reader answers readings or refuses; what it answers holds a processor
//! time at its start, and, of the readings said alone, a readiness no
//! earlier than the start by the clock and as many units as there are
//! `memory` lines, a count of them among the lines.
//!
//! Verifies: REQ-CI-802. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none.

use atomos_ci::bench::readings::{MARK, read};

/// One run: the input read as a console.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(readings) = read(&text) else {
        return;
    };
    let said: Vec<&str> = text
        .lines()
        .filter_map(|line| line.find(MARK).map(|at| &line[at + MARK.len()..]))
        .collect();
    assert!(
        readings.started.processor > 0,
        "a start without processor time"
    );
    if let Ok(ready) = &readings.ready {
        assert!(
            ready.processor > 0 && ready.clock >= readings.started.clock,
            "readiness without processor time or before the start"
        );
    }
    if let Ok(memory) = &readings.memory {
        assert!(
            said.iter().any(|rest| rest.starts_with("units ")),
            "memory with no count of its units"
        );
        let lines = said
            .iter()
            .filter(|rest| rest.starts_with("memory "))
            .count();
        assert_eq!(
            memory.len(),
            lines,
            "a unit a memory line, every one of them"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
