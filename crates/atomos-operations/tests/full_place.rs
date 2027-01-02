// SPDX-License-Identifier: Apache-2.0

//! atomos-operations started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-operations started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_operations_recovers_its_journals_on_a_full_home",
    laid: operations_laid,
    served: operations_served,
}];

/// That the rows here are the table's for atomos-operations.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-operations, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-operations", ROWS);
}

// The operations: its start (`Service::recover`) reads each work's journal
// in its folder; it takes away one that records no work and cuts a torn
// end off another -- neither a file made larger --, each failure said. A
// journal is begun only as an app hands work over, a later act.

/// The token the work laid's journal is named by.
const OPERATION: u64 = 0x0123_4567_89ab_cdef;

fn operation() -> atomos_operations::work::Work {
    use atomos_operations::work::{Conflict, Copy, Kind, Words, Work};
    Work {
        kind: Kind::Copy(Copy {
            sources: vec![std::path::PathBuf::from("/home/user/Pictures/a.jpg")],
            destination: std::path::PathBuf::from("/media/stick"),
            conflict: Conflict::Refuse,
        }),
        words: Words {
            title: "Copying a.jpg".to_owned(),
            interrupted: "Copying a.jpg was interrupted".to_owned(),
            resume: "Resume".to_owned(),
            discard: "Discard".to_owned(),
        },
    }
}

/// A runner no start reaches: work found after a restart waits for the
/// person.
struct Unrun;

impl atomos_operations::running::Runner for Unrun {
    fn run(
        &self,
        _handed: &atomos_operations::running::Handed<'_>,
        _request: &atomos_operations::running::Request,
        _control: &atomos_operations::copying::Control,
    ) -> atomos_operations::running::Ran {
        panic!("a start on a full home ran no work")
    }
}

fn operations_laid(place: &Path) {
    use atomos_operations::journal::{Boot, Owner, Record};
    let begun = Record::Begun {
        boot: Boot([1; 16]),
        token: OPERATION,
        owner: Owner::App("de.ts13.atomos.Files".to_owned()),
        work: operation(),
    }
    .framed()
    .expect("a record");
    atomos_operations::journal_store::Journals::new(place.to_owned())
        .begin(&format!("{OPERATION:016x}"), &begun)
        .expect("a journal begun");
}

fn operations_served(place: &Path) {
    use atomos_operations::journal::Boot;
    use atomos_operations::service::{Places, Service, Setting, Store};
    let (ping, _ended) = atomos_event_loop::make_ping().expect("a ping");
    let mut service = Service::new(Setting {
        runner: std::sync::Arc::new(Unrun),
        places: Places {
            journals: place.to_owned(),
            processes: std::path::PathBuf::from("/proc"),
        },
        store: Store::default(),
        // The machine started again since the work was handed over.
        boot: Boot([2; 16]),
        uid: atomos_syscall::process::getuid().as_raw(),
        barrier: None,
        ping,
        serves: |_| false,
    });
    let notices = service.recover(Vec::new());
    assert_eq!(notices.len(), 1, "the app told its work waits");
    let said = service.said();
    let erred: Vec<_> = said
        .iter()
        .filter(|said| said.priority <= Priority::Error)
        .collect();
    assert!(erred.is_empty(), "{erred:?}");
    let found = format!("{OPERATION:016x}: waits for the person: restart");
    assert!(said.iter().any(|said| said.text == found), "{said:?}");
    assert!(!service.busy());
}
