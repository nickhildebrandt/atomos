// SPDX-License-Identifier: Apache-2.0

//! atomos-printd started on what it keeps with no room left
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
/// atomos-printd started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_printd_starts_its_spool_on_a_full_place",
    laid: spool_laid,
    served: spool_served,
}];

/// That the rows here are the table's for atomos-printd.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-printd, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-printd", ROWS);
}

// The print service: its start (`main`) makes its spool below its state
// directory where it is not there and empties it of what a run before left
// (`Service::new`); the printers and the rights beside it are handed to it
// and read at each request.

/// A discovery that finds nothing: the row asks the start alone.
struct Nowhere;

impl atomos_printd::printers::Discovery for Nowhere {
    fn found(&self) -> Result<Vec<atomos_mdns::browse::Instance>, atomos_mdns::browse::Unasked> {
        Ok(Vec::new())
    }
}

/// The spool below the state directory, as `main` names it.
fn spool(place: &Path) -> std::path::PathBuf {
    place.join("jobs")
}

fn spool_laid(place: &Path) {
    // As `main` makes it. Nothing is left in it: a document taken away
    // would free room a write after it could take unseen.
    std::fs::create_dir(spool(place)).expect("the spool");
}

fn spool_served(place: &Path) {
    use atomos_printd::service::{Places, Service};
    let (sender, said) = std::sync::mpsc::channel::<atomos_journal::Recorded>();
    let service = Service::new(
        Box::new(Nowhere),
        Places {
            printers: place.join("printers"),
            rights: place.join("rights"),
            spool: spool(place),
            longest: 1 << 20,
            budget: 1 << 20,
        },
        atomos_printd::jobs::PATIENCE,
        Box::new(atomos_journal::Sending(sender)),
    );
    assert!(service.is_idle() && service.jobs().is_empty());
    let left: Vec<_> = std::fs::read_dir(spool(place))
        .expect("the spool")
        .collect();
    assert!(left.is_empty(), "the spool kept {left:?}");
    drop(service);
    let said: Vec<_> = said.try_iter().collect();
    assert!(said.is_empty(), "{said:?}");
}
