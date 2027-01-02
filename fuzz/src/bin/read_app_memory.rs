// SPDX-License-Identifier: Apache-2.0

//! The kernel's files as the hardware harness's `app-memory` claim reads
//! them (§7: every parser boundary; decision 0263; roadmap M0.142,
//! measurement 0396): a process's `smaps_rollup`, a control group's
//! `cpu.stat` and the memory's pressure stall information, each reader fed
//! the same input.
//!
//! Each reader answers or refuses, never panics, and the same each time;
//! a number read, written on its own line as the kernel writes it, reads
//! back to itself.
//!
//! Checksums: none.

use atomos_hardware_harness::memory::{pressure, rollup, stat};

/// One run: each reader given the input, and held to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let pss = rollup::read(text);
    assert_eq!(pss, rollup::read(text));
    if let Ok(kibibytes) = pss {
        assert_eq!(
            rollup::read(&format!("Pss: {kibibytes} kB\n")),
            Ok(kibibytes)
        );
    }
    let spent = stat::read(text);
    assert_eq!(spent, stat::read(text));
    if let Ok(microseconds) = spent {
        assert_eq!(
            stat::read(&format!("usage_usec {microseconds}\n")),
            Ok(microseconds)
        );
    }
    let stalled = pressure::read(text);
    assert_eq!(stalled, pressure::read(text));
    if let Ok(microseconds) = stalled {
        let line = format!("some avg10=0.00 avg60=0.00 avg300=0.00 total={microseconds}\n");
        assert_eq!(pressure::read(&line), Ok(microseconds));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
