// SPDX-License-Identifier: Apache-2.0

//! The machine's offset as `atomos-location` keeps it in its state
//! directory and reads it at its start (§7: every parser boundary;
//! decision 0201): its draw north and east and the hour it was moved to.
//!
//! What reads is written again and reads back as itself, its draw within
//! the bound the reader holds it to.
//!
//! Checksums: none.

use atomos_location::coarsening::Offset;

/// The largest draw the reader takes, in deviations.
const LARGEST_DRAW: f64 = 9.0;

/// One run: read the input as a kept offset.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(offset) = Offset::read(text) else {
        return;
    };
    let (north, east) = offset.draw();
    assert!(north.abs() <= LARGEST_DRAW && east.abs() <= LARGEST_DRAW);
    assert_eq!(Offset::read(&offset.written()), Ok(offset));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
