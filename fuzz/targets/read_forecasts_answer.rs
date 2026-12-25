// SPDX-License-Identifier: Apache-2.0

//! MET Norway's answer as `atomos-forecasts` reads it (§7: every parser
//! boundary; decision 0206): its complete GeoJSON, bounded, every number
//! finite, its moments RFC 3339's, its symbols of a symbol's form, its
//! steps in order.
//!
//! What reads is a forecast the service writes and reads back as itself.
//!
//! Checksums: none.

use atomos_forecasts::answer::read;
use atomos_forecasts::cell::Cell;
use atomos_forecasts::forecast::{self, STEPS};

/// One run: read the input as MET's answer.
fn exercise(data: &[u8]) {
    let Ok(answer) = read(data) else {
        return;
    };
    assert!(!answer.steps.is_empty() && answer.steps.len() <= STEPS);
    let Ok(cell) = Cell::of(59.91, 10.75) else {
        return;
    };
    let forecast = answer.forecast(&cell, 0, 1_800);
    let written = forecast.json().to_string();
    assert_eq!(
        forecast::read(written.as_bytes()).ok().as_ref(),
        Some(&forecast)
    );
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
        eprintln!("read_forecasts_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
