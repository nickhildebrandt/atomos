// SPDX-License-Identifier: Apache-2.0

//! A `Packages` index, as the build reads one once it holds to the hash its
//! verified release file names (§7: every parser boundary): each package's
//! name, version, architecture, SHA-256 and file -- what every `.deb` the
//! pool keeps is held to -- derived into the table the cache keeps, which
//! has to read back as one whatever the index held.
//!
//! The reader answers or refuses, never panics, and stops; what it answers,
//! the catalogue reads, every package's relationships and source too, which
//! it reads at the first asking. The input itself, taken for a kept table,
//! is read as one -- as the store's bytes are, under their seal -- and
//! answers or refuses, never panics. A seed is a stanza of Debian's own
//! index, one with every field the table keeps, and one cut short.
//!
//! Checksums: the SHA-256 the verified release file names for the index,
//! checked before it is read; the reader behind it called directly,
//! `derived`; a kept table's seal, checked before it is read; the reader
//! behind it called directly, `Catalogue::of`.

use atomos_engine::index::{Catalogue, Component};

fn exercise(data: &[u8]) {
    if let Ok(table) = atomos_engine::index::derived(data) {
        let Ok(text) = std::str::from_utf8(&table) else {
            panic!("a derived table that is not text");
        };
        let catalogue = match Catalogue::of(text, "http://archive/debian", Some(Component::Main)) {
            Ok(catalogue) => catalogue,
            Err(error) => panic!("a derived table the catalogue does not read: {error}"),
        };
        for ((name, _, _), entry) in catalogue.packages() {
            if let Err(unread) = entry.relationships() {
                panic!("a derived table whose row of {name} does not read: {unread}");
            }
        }
    }
    if let Ok(kept) = std::str::from_utf8(data)
        && let Ok(catalogue) = Catalogue::of(kept, "http://archive/debian", None)
    {
        for (_, entry) in catalogue.packages() {
            let _ = entry.relationships();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
