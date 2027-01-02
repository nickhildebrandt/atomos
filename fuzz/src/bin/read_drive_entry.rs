// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DRIVE-1, REQ-DRIVE-13, REQ-DRIVE-19. Technique: fuzz, syntax. Oracle: invariant, relation.
//!
//! An entry of a space's log, and an epoch's opening, as a device receives
//! them from the drive's server (drivestudy-report.md §4.3; §7: every parser
//! boundary): the input as a statement's canonical bytes (decision 0349),
//! read by the statement form's own reader (`Statement::read`) and then as
//! an entry and as an opening. Whatever the bytes are, each reader refuses
//! them or reads them -- never a crash -- and what it read is written again
//! as the very statement it was read from: an entry has one writing. The
//! device's signature after the lines is 40-drivecrypt's, unread here.
//!
//! Checksums: none.

use atomos_drive_model::entry::Entry;
use atomos_drive_model::epoch::Opening;
use atomos_statement::Statement;

/// One run: the input as a statement, read as an entry and as an opening.
fn exercise(data: &[u8]) {
    let Ok(statement) = Statement::read(data) else {
        return;
    };
    assert_eq!(
        statement.bytes(),
        data,
        "a statement is written as it was read"
    );
    if let Ok(entry) = Entry::read(&statement) {
        assert_eq!(
            entry.statement().as_ref().ok(),
            Some(&statement),
            "an entry is written as it was read"
        );
    }
    if let Ok(opening) = Opening::read(&statement) {
        assert_eq!(
            opening.statement().as_ref().ok(),
            Some(&statement),
            "an opening is written as it was read"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
