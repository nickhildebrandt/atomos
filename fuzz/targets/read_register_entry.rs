// SPDX-License-Identifier: Apache-2.0

//! An entry of the admission register's log and an act of the register, as
//! every acceptor and relying party reads one that anybody brings it
//! (decision 0379, §7: every parser boundary): the act's fields read after
//! the form's reader (`read_statement`) took the statement. Whatever the
//! bytes are, each reader refuses them or reads them
//! -- never a crash -- and what it read, written again, is the very text it
//! was read from, as an entry has one writing; its act, written again from
//! what was read of it, is the very statement it was read from. The act
//! is a statement of the one form, whose reader `read_statement` holds to
//! any input. A grant's `right` lines stay within their bound, a right this
//! reader does not know is never among those it holds, and `full` is the
//! one line where it is granted.
//!
//! Checksums: none.

use atomos_register::{act, entry};

/// One run: read the input as an act and as an entry.
fn exercise(data: &[u8]) {
    // An act read field by field in each one's one writing: written again
    // from what was read, the very statement it was read from.
    if let Ok(read) = act::read(data) {
        assert_eq!(read.text().as_bytes(), data);
        assert_eq!(
            read.act().statement().ok().as_ref(),
            Some(read.statement().statement())
        );
        // A right this reader does not know, read as held nowhere: within
        // the bound of right lines, and never among the rights it holds.
        if let Some(rights) = read.act().body.rights() {
            assert!(rights.unknown().count() + rights.known().iter().count() <= act::RIGHTS);
            assert!(rights.unknown().all(|right| {
                rights
                    .known()
                    .iter()
                    .all(|grant| grant.right.word() != right.right())
            }));
            // `full` stands alone, beside no line known or not (0096).
            assert!(
                !rights.known().is_full()
                    || (rights.unknown().count() == 0 && rights.known().iter().count() == 1)
            );
        }
    }
    if let Ok(read) = entry::read(data) {
        assert_eq!(read.text().as_bytes(), data);
        assert!(read.alarms.len() <= entry::ALARMS);
        assert!(data.len() <= entry::LARGEST);
        // Its act read field by field in each one's one writing: written
        // again from what was read, the very statement it was read from.
        assert_eq!(
            read.act.act().statement().ok().as_ref(),
            Some(read.act.statement().statement())
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
