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
use atomos_forecasts_interface::forecast::{self, STEPS};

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
