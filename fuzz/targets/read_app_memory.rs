// SPDX-License-Identifier: Apache-2.0

//! The kernel's files as the hardware harness's `app-memory` claim reads
//! them (§7: every parser boundary; roadmap M0.142, measurement 0396): a
//! process's `smaps_rollup`, a control group's `cpu.stat` and the memory's
//! pressure stall information, each reader fed the same input.
//!
//! Each reader answers or refuses, never panics, and the same each time;
//! a number read, written on its own line as the kernel writes it, reads
//! back to itself.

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
        eprintln!("read_app_memory: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
