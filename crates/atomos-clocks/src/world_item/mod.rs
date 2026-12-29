// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-item.vala`; ported to Rust, read by the model, only what
//! changed told, the sun computed once per place and day.
//!
//! A world clock: a place of the location table and what a row and the
//! standalone page show of it (GNOME Clocks' `World.Item`,
//! `src/world-item.vala`).
//!
//! The engine reads the place's time, day, difference and sun
//! ([`atomos_clocks_model::world::read`]); the item writes them in the
//! user's language and format and tells only what changed, at each tick of
//! the clock. Upstream made a new `GWeather.Info` for every clock every
//! minute and redrew the whole list (F4); the sunrise and sunset are
//! computed here once per place and day.

mod imp;

use atomos_clocks_model::TimeZone;
use atomos_clocks_model::clock_face;
use atomos_clocks_model::world;
use atomos_places::Place;
use atomos_places::sun;
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::clock::Clock;
use crate::messages;

/// What a time the sun does not reach is written as.
const NO_TIME: &str = "-";

glib::wrapper! {
    /// A world clock.
    pub struct WorldItem(ObjectSubclass<imp::WorldItem>);
}

impl WorldItem {
    /// The clock of `place` in `zone`, its zone as read off the main thread
    /// ([`crate::zones`]), read at `clock`'s time.
    #[must_use]
    pub fn new(place: &'static Place, zone: TimeZone, clock: &Clock) -> Self {
        let item: Self = glib::Object::new();
        let imp = item.imp();
        let _ = imp.located.set((place, zone));
        imp.identifier.replace(place.identifier.to_owned());
        let name = messages::place_name(&place.name);
        let state = place.state.as_ref().map(messages::place_name);
        imp.title.replace(match &state {
            Some(state) => format!("{name}, {state}"),
            None => name.clone(),
        });
        imp.name.replace(name);
        imp.state_name.replace(state);
        imp.country_name
            .replace(place.country.as_ref().map(messages::place_name));
        item.update(clock);
        item
    }

    /// The place.
    #[must_use]
    pub fn place(&self) -> Option<&'static Place> {
        self.imp().located.get().map(|(place, _)| *place)
    }

    /// Reads the place's time at `clock`'s, and tells what changed.
    pub fn update(&self, clock: &Clock) {
        if let Some((place, zone)) = self.imp().located.get() {
            self.update_at(place, zone, clock);
        }
    }

    /// Reads `place`'s time in `zone` at `clock`'s, and tells what changed.
    fn update_at(&self, place: &Place, zone: &jiff::tz::TimeZone, clock: &Clock) {
        let imp = self.imp();
        let now = clock.timestamp();
        let words = clock.words();
        let format = clock.format();
        let reading = world::read(place, zone, &clock.zone(), now, words.radix);
        let day = reading.day.as_ref().map_or_default(messages::text);
        let difference = messages::text(&reading.difference);
        let subtitle = if day.is_empty() {
            difference
        } else {
            format!("{day} \u{2022} {difference}")
        };
        let (rise, set) = self.sun_times(place, zone, now.to_zoned_datetime(zone.clone()).date());
        let written = |time: Option<jiff::civil::Time>| {
            time.map_or_else(
                || NO_TIME.to_owned(),
                |time| clock_face::written(time, format, false, &words),
            )
        };
        let sunrise = written(rise);
        let sunset = written(set);
        let changes = [
            (
                &imp.time_label,
                clock_face::written(reading.time, format, false, &words),
                "time-label",
            ),
            (
                &imp.time_label_seconds,
                clock_face::written(reading.time, format, true, &words),
                "time-label-seconds",
            ),
            (&imp.day_label, day, "day-label"),
            (&imp.subtitle, subtitle, "subtitle"),
            (&imp.sun_state, reading.sun.word().to_owned(), "sun-state"),
            (&imp.sunrise_label, sunrise, "sunrise-label"),
            (&imp.sunset_label, sunset, "sunset-label"),
        ];
        for (cell, value, property) in changes {
            if *cell.borrow() != value {
                cell.replace(value);
                self.notify(property);
            }
        }
        let offset = i64::from(zone.to_offset(now).seconds());
        if imp.offset.replace(offset) != offset {
            self.notify_offset();
        }
    }

    /// The times of the sunrise and the sunset of `date` there, computed
    /// once for the day; none for a place without coordinates.
    fn sun_times(
        &self,
        place: &Place,
        zone: &jiff::tz::TimeZone,
        date: jiff::civil::Date,
    ) -> (Option<jiff::civil::Time>, Option<jiff::civil::Time>) {
        let imp = self.imp();
        let Some(coordinates) = place.coordinates else {
            return (None, None);
        };
        let day = {
            let mut cached = imp.sun_day.borrow_mut();
            match *cached {
                Some((cached_date, day)) if cached_date == date => day,
                _ => {
                    let day = sun::day(date, zone, coordinates);
                    *cached = Some((date, day));
                    day
                }
            }
        };
        let local = |instant: Option<jiff::Timestamp>| {
            instant.map(|instant| instant.to_zoned_datetime(zone.clone()).time())
        };
        (local(day.rise), local(day.set))
    }

    /// Whether the item is of `place`.
    #[must_use]
    pub fn is_of(&self, place: &Place) -> bool {
        *self.imp().identifier.borrow() == place.identifier
    }
}
