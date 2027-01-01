// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-location-dialog.vala`,
//! `src/world-location-dialog-row.vala`; ported to Rust, a place named by its identifier and
//! one with a clock already marked.
//!
//! A place the location search found (GNOME Clocks'
//! `World.ClockLocation`, `src/world-location-dialog.vala`, and the texts
//! its row computed, `src/world-location-dialog-row.vala`): its name, its
//! country, its zone with the difference to the local time, and whether it
//! is chosen or has a clock already.

mod imp;

use atomos_clocks_model::TimeZone;
use atomos_clocks_model::difference;
use atomos_clocks_model::world;
use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_PLACE_DIFFERENCE_NOT_SHOWN;
use atomos_places::{Place, UnknownZone};
use glib::subclass::prelude::*;

use crate::clock::Clock;
use crate::messages;

glib::wrapper! {
    /// A place the location search found.
    pub struct LocationItem(ObjectSubclass<imp::LocationItem>);
}

impl LocationItem {
    /// The result of `place` in `zone`, as read off the main thread
    /// ([`crate::zones`]), its difference read at `clock`'s time; chosen
    /// already where it has a clock (`added`). A zone the system does not
    /// hold is said to the journal, and the result shows its name alone.
    #[must_use]
    pub fn new(
        place: &Place,
        zone: Result<&TimeZone, &UnknownZone>,
        clock: &Clock,
        added: bool,
    ) -> Self {
        let item: Self = glib::Object::new();
        let imp = item.imp();
        imp.identifier.replace(place.identifier.to_owned());
        imp.name.replace(messages::place_name(&place.name));
        imp.country
            .replace(place.country.as_ref().map(messages::place_name));
        imp.added.set(added);
        // The zone uses underscores instead of spaces (upstream).
        let zone_name = place.zone.replace('_', " ");
        let description = match zone {
            Ok(zone) => {
                let seconds = world::offset(&clock.zone(), zone, clock.timestamp());
                let words = clock.words();
                let text = messages::text(&difference::time_difference(seconds, words.radix));
                format!("{zone_name} \u{2022} {text}")
            }
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &CLOCKS_PLACE_DIFFERENCE_NOT_SHOWN,
                    format_args!(
                        "the difference to {} is not shown: {}",
                        place.identifier,
                        atomos_desktop_kit::journal::said(error)
                    ),
                );
                zone_name
            }
        };
        imp.description.replace(description);
        item
    }
}
