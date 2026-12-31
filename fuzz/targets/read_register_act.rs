// SPDX-License-Identifier: Apache-2.0

//! An act of the admission register and an entry of its log, as every
//! acceptor and relying party reads one that anybody brings it (decision
//! 0379, §7: every parser boundary): whatever the bytes are, each reader
//! refuses them or reads them -- never a crash -- and what it read, written
//! again, is the very text it was read from, as an act and an entry have
//! one writing each; a grant's right lines within their bound, a right
//! this reader does not know never among those it holds, and `full` the
//! one line where it is granted.
//!
//! Checksums: none.

use atomos_register::{act, entry};

/// One run: read the input as an act and as an entry.
fn exercise(data: &[u8]) {
    // An act read carries its actor's one signature by its type
    // (`act::Signed`), so the text written back is the whole bound.
    if let Ok(read) = act::read(data) {
        assert_eq!(read.text().as_bytes(), data);
        // A right this reader does not know, read as held nowhere: within
        // the bound of right lines, and never among the rights it holds.
        if let Some(rights) = read.act.body.rights() {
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
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
