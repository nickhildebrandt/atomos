// SPDX-License-Identifier: Apache-2.0

//! What the machine under test said coming up took, as `cargo xtask
//! scenario verify` reads it from the daemon's transcript `atomos test`
//! keeps (roadmap M0.44, M0.648, docs/boot/testd.md "What coming up
//! took"): any lines -- readings, the daemon's other lines, lines that hold
//! the mark after other words, values with words after them. Whatever the
//! lines, the reader answers readings or refuses; what it answers holds a
//! processor time at its start, and, of the readings said alone, a
//! readiness no earlier than the start by the clock and as many units as
//! there are `memory` lines, a count of them among the lines that begin
//! with the mark -- each line read by the test daemon's one definition of
//! it, `atomos_test_world::measured`.
//!
//! Verifies: REQ-CI-802. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none.

use atomos_ci::bench::readings::read;
use atomos_test_world::measured::Measured;

/// One run: the input read as what the daemon said on its transcript.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(readings) = read(&text) else {
        return;
    };
    let said: Vec<Measured> = text
        .split_terminator('\n')
        .filter_map(Measured::read)
        .filter_map(Result::ok)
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
            said.iter()
                .any(|reading| matches!(reading, Measured::Units(_))),
            "memory with no count of its units"
        );
        let lines = said
            .iter()
            .filter(|reading| matches!(reading, Measured::Memory { .. }))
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
