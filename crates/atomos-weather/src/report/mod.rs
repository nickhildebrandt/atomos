// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/city.ts`; ported to Rust as the view model of the place's
//! page, every value the forecast's step in force.
//!
//! The forecast of the place shown, as the place's page shows it (GNOME
//! Weather's `WeatherWidget.update`, `src/app/city.ts:240-280`): the
//! view model the window's template binds its labels to (R4.2). It holds
//! the engine's forecast and writes every text from it once, at the time it
//! is made, in the place's zone, the locale's units and the desktop's clock
//! format; only "Updated ..." is written again as time passes
//! ([`Report::age`]).
//!
//! Every value is the forecast's step in force (F3: a value MET did not
//! give is an em dash, never 0); the sunrise and sunset are
//! `atomos-places`' sun for the place, the Clocks' computation (decision
//! 0206).

mod imp;

use atomos_places::Coordinates;
use atomos_places::sun;
use atomos_weather_model::current::{self, Current};
use atomos_weather_model::days;
use atomos_weather_model::forecast::Forecast;
use atomos_weather_model::hours::{self, Hours};
use atomos_weather_model::text::{self, Text};
use atomos_weather_model::trends;
use atomos_weather_model::units::Units;
use atomos_weather_model::updated;
use gio::prelude::*;
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::day_item::DayItem;
use crate::messages;

glib::wrapper! {
    /// The forecast of the place shown.
    pub struct Report(ObjectSubclass<imp::Report>);
}

/// What a report is made of.
#[derive(Debug, Clone)]
pub struct Reading {
    /// The place's name and country.
    pub place: String,
    /// Where the place is, for its sunrise and sunset.
    pub coordinates: Coordinates,
    /// The place's zone, which its days and hours are in.
    pub zone: TimeZone,
    /// The forecast.
    pub forecast: Forecast,
    /// The time now.
    pub now: Timestamp,
    /// The units the values are written in.
    pub units: Units,
    /// The clock format the times are written in.
    pub clock: text::Clock,
}

impl Report {
    /// The report of `reading`.
    #[must_use]
    pub fn new(reading: Reading) -> Self {
        let report: Self = glib::Object::new();
        let imp = report.imp();
        let _ = imp.reading.set(reading.clone());
        let Reading {
            place,
            coordinates,
            zone,
            forecast,
            now,
            units,
            clock,
        } = reading;
        imp.place.replace(place);
        imp.held.set(!forecast.steps.is_empty());
        imp.stepless.set(forecast.steps.is_empty());
        let current = current::current(&forecast, now, &zone);
        report.conditions(current.as_ref(), units);
        report.details(current.as_ref(), units);
        let today = now.to_zoned_datetime(zone.clone()).date();
        let day = sun::day(today, &zone, coordinates);
        let time = |at: Option<Timestamp>| {
            at.map_or_else(Text::missing, |at| Text::Time {
                time: at.to_zoned_datetime(zone.clone()).time(),
                clock: clock.clone(),
            })
        };
        let (sunrise, sunset) = match (day.rise, day.set) {
            (None, None) => {
                let polar = polar(today, &zone, coordinates);
                (polar.clone(), polar)
            }
            (rise, set) => (messages::text(&time(rise)), messages::text(&time(set))),
        };
        imp.sunrise.replace(sunrise);
        imp.sunset.replace(sunset);
        let trends = gtk::StringList::new(&[]);
        for trend in trends::trends(&forecast, now, &zone) {
            trends.append(&messages::text(&trend.text(&clock, units)));
        }
        imp.trending.set(trends.n_items() > 0);
        imp.trends.replace(Some(trends));
        let week = days::days(&forecast, now, &zone);
        let store = gio::ListStore::new::<DayItem>();
        for day in &week.days {
            store.append(&DayItem::new(day, &week, units));
        }
        imp.days.replace(Some(store));
        let _ = imp
            .hours
            .set(hours::hours(&forecast, now, &zone, units.measurement));
        let hourly = imp
            .hours
            .get()
            .is_some_and(|hours| !hours.points.is_empty());
        imp.hourly.set(hourly);
        imp.hourless.set(imp.held.get() && !hourly);
        let _ = imp.clock.set(clock);
        let _ = imp.units.set(units);
        imp.fetched.set(Some(forecast.fetched));
        imp.updated
            .replace(messages::text(&updated::updated(forecast.fetched, now)));
        report
    }

    /// The condition, the temperature and today's range.
    fn conditions(&self, current: Option<&Current>, units: Units) {
        let imp = self.imp();
        let missing = || messages::text(&Text::missing());
        imp.icon.replace(
            current
                .and_then(|current| current.symbol)
                .map(|symbol| symbol.icon().large().to_owned()),
        );
        imp.temperature.replace(messages::text(
            &units.temperature(current.map(|current| current.temperature)),
        ));
        imp.apparent.replace(
            current
                .and_then(|current| current.feels_like(units))
                .map_or_default(|text| messages::text(&text)),
        );
        imp.condition.replace(
            current
                .and_then(Current::condition)
                .map_or_else(missing, |text| messages::text(&text)),
        );
        imp.range.replace(
            current
                .and_then(|current| current.range(units))
                .map_or_else(missing, |text| messages::text(&text)),
        );
    }

    /// The details: wind, humidity, pressure, dew point, ultraviolet index
    /// and fog.
    fn details(&self, current: Option<&Current>, units: Units) {
        let imp = self.imp();
        let details = current.map_or_default(|current| current.details);
        imp.wind.replace(messages::text(&details.wind(units)));
        imp.humidity
            .replace(messages::text(&units.percentage(details.relative_humidity)));
        imp.pressure.replace(messages::text(
            &units.pressure(details.air_pressure_at_sea_level),
        ));
        imp.dew_point.replace(messages::text(
            &units.temperature(details.dew_point_temperature),
        ));
        imp.ultraviolet.replace(messages::text(
            &units.ultraviolet_index(details.ultraviolet_index_clear_sky),
        ));
        imp.fog
            .replace(messages::text(&units.percentage(details.fog_area_fraction)));
    }

    /// The report of a place without a forecast: its name, and an em dash
    /// for every value.
    #[must_use]
    pub fn empty(place: String, units: Units) -> Self {
        let report: Self = glib::Object::new();
        let imp = report.imp();
        imp.place.replace(place);
        report.conditions(None, units);
        report.details(None, units);
        let missing = messages::text(&Text::missing());
        imp.sunrise.replace(missing.clone());
        imp.sunset.replace(missing);
        report
    }

    /// The report of the same forecast at `now`, where the place's date or
    /// the step in force has changed since this one was made, so that an
    /// open window never keeps yesterday as today; none where this one
    /// still holds, and for a report without a forecast.
    #[must_use]
    pub fn at(&self, now: Timestamp) -> Option<Report> {
        let reading = self.imp().reading.get()?;
        let moment = |at: Timestamp| {
            (
                at.to_zoned_datetime(reading.zone.clone()).date(),
                reading.forecast.step_at(at).map(|step| step.time),
            )
        };
        (moment(now) != moment(reading.now)).then(|| {
            Report::new(Reading {
                now,
                ..reading.clone()
            })
        })
    }

    /// Writes "Updated ..." again for `now`; a report without a forecast
    /// says nothing of it.
    pub fn age(&self, now: Timestamp) {
        let Some(fetched) = self.imp().fetched.get() else {
            return;
        };
        let written = messages::text(&updated::updated(fetched, now));
        if *self.imp().updated.borrow() != written {
            self.imp().updated.replace(written);
            self.notify_updated();
        }
    }

    /// The hours the graph draws.
    #[must_use]
    pub fn hours(&self) -> Option<&Hours> {
        self.imp().hours.get()
    }

    /// The clock format the hours are labelled in.
    #[must_use]
    pub fn clock(&self) -> Option<&text::Clock> {
        self.imp().clock.get()
    }

    /// The units the values are written in.
    #[must_use]
    pub fn units(&self) -> Option<Units> {
        self.imp().units.get().copied()
    }
}

/// What a day without a sunrise and a sunset says for both: the polar day
/// where the sun is up at the place's noon, else the polar night.
fn polar(date: jiff::civil::Date, zone: &TimeZone, place: Coordinates) -> String {
    let up = date
        .at(12, 0, 0, 0)
        .to_zoned_datetime(zone.clone())
        .is_ok_and(|noon| sun::elevation(noon.timestamp(), place) > 0.0);
    messages::translated(if up {
        messages::POLAR_DAY
    } else {
        messages::POLAR_NIGHT
    })
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::Report;
    use crate::locale;

    #[test]
    fn a_report_without_a_forecast_says_no_age() {
        let empty = Report::empty("Oslo, Norway".to_owned(), locale::units());
        // Monday, 21 December 2026, 11:00 UTC.
        empty.age(Timestamp::from_second(1_797_850_800).expect("a time"));
        assert_eq!(empty.updated(), "");
        assert!(!empty.held());
        assert_eq!(empty.temperature(), "\u{2014}");
    }
}
