// SPDX-License-Identifier: GPL-3.0-or-later

//! The places of a person's windows as the compositor reads them at its
//! start, from the file it keeps them in (§7: every parser boundary;
//! decision 0361): any bytes read or refused, never a panic; a record read
//! holds no more identities than its bound, and is written as bytes that
//! read as a record written as those very bytes again.
//!
//! Checksums: none.

use atomos_compositor::restoration::{MOST_IDENTITIES, Record};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(record) = Record::read(data) else {
        return;
    };
    assert!(
        record.len() <= MOST_IDENTITIES,
        "{} identities",
        record.len()
    );
    let written = record.write();
    let again = Record::read(&written).expect("a record written reads");
    assert_eq!(again.write(), written, "written again otherwise");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
