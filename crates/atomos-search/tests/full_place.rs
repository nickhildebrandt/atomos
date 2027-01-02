// SPDX-License-Identifier: Apache-2.0

//! atomos-search started on what it keeps with no room left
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
/// atomos-search started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_search_finds_by_its_kept_names_on_a_full_home",
    laid: names_laid,
    served: names_served,
}];

/// That the rows here are the table's for atomos-search.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-search, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-search", ROWS);
}

// The search's names kept: its start reads them (`store::kept`) into the
// index it serves from at once; its follower writes them again after the
// first walk, and a write refused is said and the service goes on
// (follower.rs's `keep`).

/// The name kept, below the home.
const NAME: &[u8] = b"kept-before-the-home-filled";

fn names_laid(place: &Path) {
    use atomos_search::names::{Kind, Names, ROOT};
    let mut names = Names::new();
    names.insert(ROOT, NAME, Kind::File).expect("a name");
    atomos_search::store::keep(&names, &place.join("names")).expect("the names kept");
}

fn names_served(place: &Path) {
    let names = atomos_search::store::kept(&place.join("names"), &|_, _, said: &str, _| {
        panic!("its names on a full home: {said}")
    })
    .expect("the names kept");
    assert!(names.at_path(NAME).is_some(), "the name kept is not found");
}
