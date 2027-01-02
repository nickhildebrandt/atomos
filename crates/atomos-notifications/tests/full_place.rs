// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos-notifications started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-notifications started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_notifications_keeps_its_record_on_a_full_home",
    laid: notifications_laid,
    served: notifications_served,
}];

/// That the rows here are the table's for atomos-notifications.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-notifications, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-notifications", ROWS);
}

// The notifications' record: the service's start reads it
// (`record::started`) before it takes its names on the bus, and writes it only
// as a notification comes or goes, later.

fn notifications_laid(place: &Path) {
    use atomos_notifications::store::Store;
    atomos_notifications::record::save(
        &Store::of(Vec::new(), 7, true),
        &atomos_notifications::record::path(place),
    )
    .expect("the record kept");
}

fn notifications_served(place: &Path) {
    let (_, store) = atomos_notifications::record::started(place);
    assert_eq!((store.next(), store.do_not_disturb()), (7, true));
}
