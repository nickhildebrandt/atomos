// SPDX-License-Identifier: GPL-3.0-or-later

//! The table compiled in, as the tests read it.

use atomos_places::Table;

/// The table compiled in, or the test fails saying why it does not read.
pub(crate) fn table() -> &'static Table {
    Table::embedded()
        .unwrap_or_else(|error| panic!("the table reads: {}", atomos_journal::said(&error)))
}
