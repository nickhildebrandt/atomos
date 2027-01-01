// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The table of places the forecasts are shown for: `atomos-places`' table,
//! compiled in and read once, the first time a place is looked up -- after
//! the window's first frame (R12.4, R16.2) -- and each place's name as a
//! person reads it.

use atomos_journal::Priority;
use atomos_journal::message::weather::WEATHER_PLACES_UNREAD;
use atomos_places::{Error as TableError, Place, Table};

use crate::messages;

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
                &WEATHER_PLACES_UNREAD,
                format_args!(
                    "the table of places could not be read: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
}

/// What a place's row says under its name: its state and its country, as
/// many of them as the table names, in the user's language (F12: upstream
/// named the country alone, and two towns of one name could not be told
/// apart, gw#227).
#[must_use]
pub fn description(place: &Place) -> String {
    [place.state.as_ref(), place.country.as_ref()]
        .into_iter()
        .flatten()
        .map(messages::place_name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A place's name and its country, as the places button and the welcome
/// page's offer say it (upstream's `getNameAndCountry` joined).
#[must_use]
pub fn name_and_country(place: &Place) -> String {
    let name = messages::place_name(&place.name);
    match &place.country {
        Some(country) => atomos_gettext::filled(
            &messages::translated(messages::NAME_AND_COUNTRY),
            &[name, messages::place_name(country)],
        ),
        None => name,
    }
}

#[cfg(test)]
mod tests {
    use atomos_places::Table;

    use super::{description, name_and_country, place, read, table};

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

    #[test]
    fn a_place_is_named_with_its_state_and_country() {
        let oslo = place("NO/Oslo").expect("Oslo");
        assert_eq!(name_and_country(oslo), "Oslo, Norway");
        let utc = place("@UTC").expect("UTC");
        assert_eq!(description(utc), "");
        assert!(!name_and_country(utc).contains(','));
        let state = table()
            .expect("the table")
            .places()
            .iter()
            .find(|place| place.state.is_some())
            .expect("a place in a state");
        assert_eq!(description(state).matches(", ").count(), 1);
    }
}
