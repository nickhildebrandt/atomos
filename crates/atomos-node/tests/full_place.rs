// SPDX-License-Identifier: Apache-2.0

//! atomos-node started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use atomos_journal::Recording;
use atomos_syscall_process::kept::Directory;
use atomos_testkit::full_place::{self, Row, nothing_erred};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-node started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[
    Row {
        name: "atomos_node_ships_from_its_cursor_on_a_full_place",
        laid: cursor_laid,
        served: cursor_served,
    },
    Row {
        name: "atomos_node_opens_its_metrics_buffer_on_a_full_place",
        laid: buffer_laid,
        served: buffer_served,
    },
    Row {
        name: "atomos_node_finds_the_cluster_s_authorities_on_a_full_place",
        laid: authorities_laid,
        served: authorities_served,
    },
];

/// That the rows here are the table's for atomos-node.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-node, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-node", ROWS);
}

// atomos-node's shipper of the journal: its start (`program::shipper`,
// `Shipper::new`) takes away what a stopped round left under the cursor's
// staging prefix and reads the cursor; the journal it ships and the
// receiver are elsewhere. Nothing is left here: a name taken away would
// free room a write after it could take unseen (measurement 0595 holds
// that the taking needs none).

/// The journal file the cursor says was shipped, and how far.
const SHIPPED: ([u8; 16], u64) = ([7; 16], 42);

/// A receiver no round reaches: the row asks the start alone.
struct Unasked;

impl atomos_node::program::Receiver for Unasked {
    fn sent(&mut self, _body: &[u8], _now: u64) -> atomos_node::shipping::Outcome {
        panic!("a start on a full place sent nothing")
    }
}

fn cursor_laid(place: &Path) {
    use atomos_node::journal::cursor::Cursor;
    use atomos_node::journal::file::FileId;
    use atomos_node::program::{CURSOR, CURSOR_STAGING};
    let kept = Directory::handed(place).expect("the state directory");
    let mut cursor = Cursor::default();
    cursor.set(FileId(SHIPPED.0), SHIPPED.1);
    cursor
        .keep(&kept, OsStr::new(CURSOR), CURSOR_STAGING)
        .expect("the cursor kept");
}

fn cursor_served(place: &Path) {
    use atomos_node::journal::file::FileId;
    let journal = tempfile::tempdir().expect("an empty journal");
    let mut said = Recording::default();
    let shipper = atomos_node::program::Shipper::new(
        Unasked,
        atomos_node::records::Machine {
            name: "full".to_owned(),
            id: "0123456789abcdef0123456789abcdef".to_owned(),
        },
        journal.path(),
        Directory::handed(place).expect("the state directory"),
        &mut said,
    );
    nothing_erred(&said).unwrap_or_else(|erred| panic!("said at the error level: {erred:?}"));
    assert_eq!(shipper.cursor.shipped(&FileId(SHIPPED.0)), SHIPPED.1);
}

// atomos-node's shipper of the machine's metrics: its start
// (`sampling::sampler`) opens the buffer (`Buffer::open`), which takes
// away what a stopped write left; the sources it samples are elsewhere.

/// A request the buffer holds.
const BUFFERED: &[u8] = b"a request the receiver did not take yet";

fn buffer_laid(place: &Path) {
    use atomos_node::buffer::{BOUND, Buffer};
    Buffer::open(place, BOUND)
        .and_then(|mut buffer| buffer.kept(BUFFERED))
        .expect("a request kept");
}

fn buffer_served(place: &Path) {
    use atomos_node::buffer::{BOUND, Buffer};
    let buffer = Buffer::open(place, BOUND).expect("the buffer opened on a full place");
    let oldest = buffer.oldest().expect("the oldest read");
    assert_eq!(
        oldest.map(|(_, request)| request).as_deref(),
        Some(BUFFERED)
    );
}

// atomos-node's authorities of the cluster: its start
// (`cluster::authorities`) lays the vault's entry down on k3s's data,
// each file held to the vault's where it is there, and the token where
// k3s reads it, under /run -- in memory, here a directory beside.

/// The cluster's entry, made once for the run: the row lays it and starts
/// on the same.
fn cluster_entry() -> &'static [u8] {
    static ENTRY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    ENTRY.get_or_init(|| {
        atomos_pki::authority::Cluster::made("full", SystemTime::now())
            .expect("a cluster")
            .entry()
            .expose_secret()
            .to_vec()
    })
}

fn authorities_laid(place: &Path) {
    let token = tempfile::tempdir().expect("a directory in memory");
    let laid = atomos_node::cluster::lay_down(cluster_entry(), place, &token.path().join("token"))
        .expect("the authorities laid");
    assert_eq!(laid.kept, 0, "{laid:?}");
}

fn authorities_served(place: &Path) {
    let token = tempfile::tempdir().expect("a directory in memory");
    let laid = atomos_node::cluster::lay_down(cluster_entry(), place, &token.path().join("token"))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert_eq!(laid.written, 0, "{laid:?}");
    assert!(laid.kept > 0, "{laid:?}");
}
