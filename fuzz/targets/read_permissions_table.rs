// SPDX-License-Identifier: Apache-2.0

//! A table of grants (§7: every parser boundary; decision 0274): the
//! project's, which the build writes into the image as
//! `/etc/atomos/permissions`, and a person's, which the permission service
//! keeps and reads at its start -- one format, read as each origin: the
//! project's of a machine with persons and of one without, and a person's.
//!
//! What reads is its one text: written again, it is the input byte for
//! byte, and reads back as itself.
//!
//! Checksums: none.

use atomos_permissions::table::{Machine, Origin, Table};

/// One run: read the input as a table of each origin.
fn exercise(data: &[u8]) {
    for origin in [
        Origin::Project(Machine::WithPersons),
        Origin::Project(Machine::WithoutPerson),
        Origin::Person,
    ] {
        let Ok(table) = Table::read(data, origin) else {
            continue;
        };
        let written = table.written();
        assert_eq!(written.as_bytes(), data);
        assert_eq!(Table::read(written.as_bytes(), origin), Ok(table));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
