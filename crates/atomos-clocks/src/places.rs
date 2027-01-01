// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The location table the world clocks are of: `atomos-places`' table,
//! compiled in and read once, the first time a place is looked up (after
//! the window's first frame where no clock is kept).

use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_PLACES_NOT_READ;
use atomos_places::{Error as TableError, Place, Table};

/// The table; none, said to the journal, where it does not read -- which
/// `atomos-places`' tests of the committed table rule out.
#[must_use]
pub fn table() -> Option<&'static Table> {
    read(Table::embedded())
}

/// The place of `identifier`, where the table has it.
#[must_use]
pub fn place(identifier: &str) -> Option<&'static Place> {
    table()?.find(identifier)
}

/// The table read, or none where it did not read.
fn read(table: Result<&'static Table, TableError>) -> Option<&'static Table> {
    table
        .inspect_err(|error| {
            atomos_journal::say(
                Priority::Error,
                &CLOCKS_PLACES_NOT_READ,
                format_args!(
                    "the table of places could not be read: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use atomos_places::Table;

    use super::{place, read, table};

    #[test]
    fn the_table_is_read_and_a_place_found() {
        assert!(table().is_some());
        assert!(place("@UTC").is_some());
        assert!(place("Nowhere/Atlantis").is_none());
    }

    #[test]
    fn a_table_that_does_not_read_is_none() {
        let broken = Table::read("not a table").map(|_| ());
        let error = broken.expect_err("garbage read as a table");
        assert!(read(Err(error)).is_none());
    }
}
