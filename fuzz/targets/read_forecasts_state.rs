// SPDX-License-Identifier: Apache-2.0

//! The state the forecast service keeps beside its forecasts, as
//! `atomos-forecasts` reads it back (§7: every parser boundary; decision
//! 0206): MET's last request to wait, the cells asked of MET this hour and
//! each person's waits after a failure, each a cell's centre with its
//! user's number, and when a deprecation was said.
//!
//! What reads is written again and reads back as itself.
//!
//! Checksums: none.

use atomos_forecasts::state::read;

/// One run: read the input as the state.
fn exercise(data: &[u8]) {
    let Ok(state) = read(data) else {
        return;
    };
    assert_eq!(read(&state.json()).ok().as_ref(), Some(&state));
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
        eprintln!("read_forecasts_state: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
