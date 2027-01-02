// SPDX-License-Identifier: Apache-2.0

//! atomos-time started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-time started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_time_reads_its_saved_clock_on_a_full_place",
    laid: clock_laid,
    served: clock_served,
}];

/// That the rows here are the table's for atomos-time.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-time, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-time", ROWS);
}

// atomos-time's saved clock: its start (`synchronise::synchronise`) finds
// the saved time (`saved::found`) before it steers; it writes it only once
// synchronised, a later act.

/// When the clock was saved, in seconds since 1970.
const SAVED_AT: u64 = 1_798_761_600;

/// The moment the clock was saved at.
fn saved_at() -> SystemTime {
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(SAVED_AT)
}

fn clock_laid(place: &Path) {
    use atomos_time::saved;
    use atomos_time::steering::Bounds;
    // An image of the day before.
    let image = i64::try_from(SAVED_AT).expect("a moment") - 86_400;
    saved::write(
        &place.join("clock"),
        saved_at(),
        Bounds::of_the_image(image),
    )
    .expect("the clock saved");
}

fn clock_served(place: &Path) {
    use atomos_time::saved;
    let (read, _) = saved::found(&place.join("clock"), SystemTime::now);
    let read = read.unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert_eq!(read, Some(saved::moment(saved_at())));
}
