// SPDX-License-Identifier: Apache-2.0

//! A forecast the service held, as `atomos-forecasts` reads its cache's
//! file back (§7: every parser boundary; decision 0206): bounded as a
//! forecast is, its position a cell's centre, its date an HTTP date.
//!
//! What reads is written again and reads back as itself, and names nothing
//! but its forecast and the date MET gave it: a forecast is its person's by
//! where it is kept, never by what it says.
//!
//! Checksums: none.

use atomos_forecasts::cache::read;

/// One run: read the input as a cell's file.
fn exercise(data: &[u8]) {
    let Ok(kept) = read(data) else {
        return;
    };
    assert!(kept.cell().is_some());
    let written = kept.json();
    assert_eq!(read(&written).ok().as_ref(), Some(&kept));
    let Ok(atomos_json::Value::Object(fields)) = atomos_json::from_slice(&written) else {
        panic!("a kept forecast is written as an object");
    };
    assert!(
        fields
            .keys()
            .all(|key| key == "forecast" || key == "modified")
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
