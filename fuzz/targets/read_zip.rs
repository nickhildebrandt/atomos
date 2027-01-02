// SPDX-License-Identifier: Apache-2.0

//! A ZIP archive, as the Archive Manager and the vulnerability scan read one
//! (§7: every parser boundary): its end, ZIP64's, its central directory and
//! each local header held to it, then every entry's head and its data --
//! stored or inflated, held to its size and CRC-32, charged to a budget --
//! as far as it goes: the reader answers or refuses, never panics, and
//! stops. And as a build takes one file of a release's archive
//! (`atomos_engine::download::entry_of`): each entry found again by its
//! whole name, the one it is, and its data streamed out no further than
//! its size and one byte.
//!
//! Its input comes from a file the Archive Manager opens, OSV's archive of
//! advisories and a font project's release archive. Its seeds are archives
//! Info-ZIP's zip and 7-Zip wrote, and a release's archive as Noto's are, a
//! face deflated below the family's directory beside a licence named
//! `../OFL.txt`.
//!
//! Checksums: the CRC32 and the size of every entry's data, and the CRC32 of
//! a Unicode Path field's name.

use std::io::{Cursor, Read as _};

use atomos_archive_read::limits::{Budget, Limits};
use atomos_archive_read::zip;

fn exercise(data: &[u8]) {
    // An entry's data bounded, so that a run stays a run: a bomb the ratio
    // lets through is a test's, not the fuzzer's.
    let limits = Limits {
        entry_bytes: 1 << 20,
        expanded_bytes: 1 << 22,
        ..Limits::default()
    };
    let mut archive = Cursor::new(data);
    if let Ok(read) = zip::read(&mut archive, &limits) {
        // Every entry held whole, each charged to one budget, a part of the
        // archive's bound, so that the charge refuses as well as passes;
        // and each one's head, as a reader judges an entry first.
        let mut budget = Budget::new(limits.expanded_bytes / 2);
        for entry in &read.entries {
            let _ = entry.head(&mut archive, 64);
            let _ = entry.contents(&mut archive, &mut budget);
        }
        for entry in &read.entries {
            let found = read.named(&entry.name);
            assert_eq!(found, Some(entry), "one entry of each name, found by it");
            if let Ok(streamed) = entry.data(&mut archive) {
                let _ = std::io::copy(
                    &mut streamed.take(entry.size.saturating_add(1)),
                    &mut std::io::sink(),
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
