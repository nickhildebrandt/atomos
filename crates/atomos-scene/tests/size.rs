// SPDX-License-Identifier: Apache-2.0

//! What the serial form costs: the drawing strand's list window of 200
//! rows written within its measured bound.

mod common;

use atomos_scene::{read, write};

use common::list_window;

/// The bytes the 200-row window is written in at most: measured at 64,133
/// on 2026-12-26 -- 202 fragments, 811 items and 13,591 masks, under five
/// bytes a mask with its run's share -- and rounded up to the next 4 KiB,
/// so that a change of the form that costs a byte a glyph more fails here.
/// With each fragment in its node's own coordinates and the scrolled view
/// a node of its own, 63,335 on 2026-12-31 -- 203 fragments, the same
/// items and masks: a reference's origin costs fewer bytes than the
/// window's coordinates the rows no longer hold.
const BOUND: usize = 65_536;

/// Verifies: REQ-SCENE-11. Technique: scenario, boundary. Oracle: specification.
#[test]
fn the_200_row_window_is_written_within_its_measured_bound() {
    let window = list_window(200);
    let writing = write(&window);
    let totals = window.totals();
    println!(
        "the 200-row window: {} bytes, {} fragments, {} items, {} masks",
        writing.len(),
        totals.fragments,
        totals.items,
        totals.masks
    );
    assert!(writing.len() <= BOUND, "{} bytes", writing.len());
    assert_eq!(read(&writing), Ok(window));
}
