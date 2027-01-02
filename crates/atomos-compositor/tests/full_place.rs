// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos-compositor started on what it keeps with no room left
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
/// atomos-compositor started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_compositor_places_its_kept_windows_on_a_full_home",
    laid: windows_laid,
    served: windows_served,
}];

/// That the rows here are the table's for atomos-compositor.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-compositor, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-compositor", ROWS);
}

// The compositor's windows kept: its start (`keep_layouts`) opens the
// record (`Keeper::open`), which sets a record that does not read aside
// and reads it otherwise; its writer writes only what it is handed later.

/// What the person saw when the record was kept.
fn windows_kept() -> atomos_compositor::restoration::Record {
    let mut record = atomos_compositor::restoration::Record::default();
    record.see(atomos_compositor::restoration::Scene {
        workspace: 3,
        focused: None,
        open: Vec::new(),
    });
    record
}

fn windows_laid(place: &Path) {
    let (_, keeper) = atomos_compositor::restoration::keeper::Keeper::open(place);
    keeper.write(windows_kept().write());
}

fn windows_served(place: &Path) {
    let (record, keeper) = atomos_compositor::restoration::keeper::Keeper::open(place);
    drop(keeper);
    assert_eq!(record, windows_kept());
}
