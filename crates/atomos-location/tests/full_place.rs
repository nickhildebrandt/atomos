// SPDX-License-Identifier: Apache-2.0

//! atomos-location started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::Recording;
use atomos_testkit::full_place::{self, Row, nothing_erred, now};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-location started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_location_keeps_its_offset_on_a_full_place",
    laid: offset_laid,
    served: offset_served,
}];

/// That the rows here are the table's for atomos-location.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-location, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-location", ROWS);
}

// atomos-location's offset: its start (`program::run`) reads it and moves
// it on to the hour, keeping it where it moved; where that cannot be kept
// the offset kept answers, unmoved, and the start goes on. Only a first
// start, with none kept, must keep what it draws before it serves.

/// How many hours before the start the offset was laid at: the start
/// moves it on, and cannot keep what it moved.
const HOURS_BEFORE: u64 = 5;

fn offset_laid(place: &Path) {
    let mut said = Recording::default();
    let hour = now() / 3600 - HOURS_BEFORE;
    atomos_location::program::kept_offset(&place.join("offset"), hour, &mut said)
        .expect("an offset kept");
}

fn offset_served(place: &Path) {
    use atomos_journal::message::location::LOCATION_OFFSET_NOT_MOVED;
    use atomos_location::coarsening::Offset;
    let path = place.join("offset");
    let laid = Offset::read(&std::fs::read_to_string(&path).expect("the offset laid"))
        .expect("an offset that reads");
    let mut said = Recording::default();
    let offset = atomos_location::program::kept_offset(&path, now() / 3600, &mut said)
        .unwrap_or_else(|why| panic!("its offset on a full place: {}", atomos_error::said(&why)));
    nothing_erred(&said).unwrap_or_else(|erred| panic!("said at the error level: {erred:?}"));
    assert_eq!(said.said(), [LOCATION_OFFSET_NOT_MOVED.id]);
    assert_eq!(offset.draw(), laid.draw());
}
