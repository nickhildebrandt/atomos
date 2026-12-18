// SPDX-License-Identifier: GPL-3.0-or-later

//! The location table the world clocks are of: the engine's, compiled in
//! and read once, the first time a place is looked up (after the window's
//! first frame where no clock is kept).

use atomos_clocks_model::locations::{Error as TableError, Place, Table};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

/// The table; none, said to the journal, where it does not read -- which
/// the engine's tests of the committed table rule out.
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
            journal::failed(
                Priority::Error,
                "the table of places could not be read",
                error,
            );
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::locations::Table;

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
