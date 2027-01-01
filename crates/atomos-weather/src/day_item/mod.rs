// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/dailyForecast.ts`; ported to Rust, the wind's value and unit
//! written from one measurement system.
//!
//! A day of the daily view (GNOME Weather's `DayEntry`,
//! `src/app/dailyForecast.ts:205-380`): the engine's day written for its
//! row -- the weekday and the date in the locale's words, the picture, the
//! low and the high and where they lie on the week's scale, what falls --
//! and the four parts its popover shows, each written once, when the day is
//! made.
//!
//! Upstream wrote a part's wind with `toFixed(1)` and the unit of another
//! setting than its value's (gw#262, gw#311); the engine writes both from
//! one measurement system, in the locale's radix (F10). A part MET does
//! not forecast -- today's, gone by -- shows an em dash and no picture.

mod imp;

use atomos_weather_model::condition::Symbol;
use atomos_weather_model::days::{Day, Week};
use atomos_weather_model::text::{self, Text};
use atomos_weather_model::units::Units;
use glib::subclass::prelude::*;

use crate::messages;

glib::wrapper! {
    /// A day of the daily view.
    pub struct DayItem(ObjectSubclass<imp::DayItem>);
}

/// The picture of a period's symbol, small; none where MET gave none.
fn small(symbol: Option<Symbol>) -> Option<String> {
    symbol.map(|symbol| symbol.icon().small().to_owned())
}

/// Where `value` lies between `lowest` and `highest`, 0 to 1; the middle
/// where the scale is one degree wide or none.
#[must_use]
pub fn fraction(value: f64, lowest: Option<f64>, highest: Option<f64>) -> f64 {
    match (lowest, highest) {
        (Some(lowest), Some(highest)) if highest > lowest => {
            ((value - lowest) / (highest - lowest)).clamp(0.0, 1.0)
        }
        _ => 0.5,
    }
}

impl DayItem {
    /// The item of `day` of `week`, its values written in `units`, its
    /// weekday and date in the locale's words.
    #[must_use]
    pub fn new(day: &Day, week: &Week, units: Units) -> Self {
        let item: Self = glib::Object::new();
        let imp = item.imp();
        let (weekday, date) = labels(day);
        imp.weekday.replace(weekday);
        imp.date.replace(date.clone());
        imp.icon.replace(small(day.symbol));
        let (low, high) = (
            messages::text(&units.temperature(Some(day.low))),
            messages::text(&units.temperature(Some(day.high))),
        );
        imp.description
            .replace(description(&date, day.symbol, &low, &high));
        imp.low.replace(low);
        imp.high.replace(high);
        imp.precipitation
            .replace(messages::text(&units.precipitation(day.precipitation)));
        imp.low_fraction
            .set(fraction(day.low, week.lowest, week.highest));
        imp.high_fraction
            .set(fraction(day.high, week.lowest, week.highest));
        let cells = [
            (
                &imp.night_icon,
                &imp.night_condition,
                &imp.night_temperature,
                &imp.night_humidity,
                &imp.night_wind,
            ),
            (
                &imp.morning_icon,
                &imp.morning_condition,
                &imp.morning_temperature,
                &imp.morning_humidity,
                &imp.morning_wind,
            ),
            (
                &imp.afternoon_icon,
                &imp.afternoon_condition,
                &imp.afternoon_temperature,
                &imp.afternoon_humidity,
                &imp.afternoon_wind,
            ),
            (
                &imp.evening_icon,
                &imp.evening_condition,
                &imp.evening_temperature,
                &imp.evening_humidity,
                &imp.evening_wind,
            ),
        ];
        for ((icon, condition, temperature, humidity, speed), part) in
            cells.into_iter().zip(&day.parts)
        {
            let missing = messages::text(&Text::missing());
            if let Some(part) = part {
                icon.replace(small(part.symbol));
                condition.replace(part.symbol.map(|symbol| messages::text(&symbol.text())));
                temperature.replace(messages::text(&units.temperature(Some(part.temperature))));
                humidity.replace(messages::text(&units.percentage(part.humidity)));
                speed.replace(messages::text(&units.wind_speed(part.wind_speed)));
            } else {
                temperature.replace(missing.clone());
                humidity.replace(missing.clone());
                speed.replace(missing);
            }
        }
        item
    }
}

/// What a day's row says to the accessibility tree: its `date`, its
/// condition where MET gives one, and its `low` and `high`.
fn description(date: &str, symbol: Option<Symbol>, low: &str, high: &str) -> String {
    match symbol {
        Some(symbol) => atomos_gettext::filled(
            &messages::translated(messages::DAY_DESCRIPTION),
            &[
                date.to_owned(),
                messages::text(&symbol.text()),
                low.to_owned(),
                high.to_owned(),
            ],
        ),
        None => atomos_gettext::filled(
            &messages::translated(messages::DAY_RANGE_DESCRIPTION),
            &[date.to_owned(), low.to_owned(), high.to_owned()],
        ),
    }
}

/// A day's weekday and date, as GLib writes them in the locale: `%a`, and
/// upstream's translated `%b %e` (`src/app/dailyForecast.ts:294-298`).
fn labels(day: &Day) -> (String, String) {
    let date = glib::DateTime::from_utc(
        i32::from(day.date.year()),
        i32::from(day.date.month()),
        i32::from(day.date.day()),
        12,
        0,
        0.0,
    );
    let written = |format: &str| {
        date.as_ref()
            .ok()
            .and_then(|date| date.format(format).ok())
            .map_or_default(|written| written.trim().to_owned())
    };
    (
        written("%a"),
        written(&messages::text(&Text::of(text::DAY_AND_MONTH))),
    )
}

#[cfg(test)]
mod tests {
    use atomos_weather_model::days::{Day, Week};

    use super::{DayItem, fraction};

    #[test]
    fn a_part_not_forecast_is_an_em_dash_without_a_picture() {
        let day = Day {
            date: jiff::civil::date(2026, 12, 21),
            high: 3.0,
            low: -1.0,
            symbol: None,
            precipitation: None,
            probability: None,
            parts: [None, None, None, None],
        };
        let week = Week {
            days: vec![day.clone()],
            lowest: Some(-1.0),
            highest: Some(3.0),
        };
        let item = DayItem::new(&day, &week, crate::locale::units());
        assert_eq!(item.night_temperature(), "\u{2014}");
        assert_eq!(item.evening_humidity(), "\u{2014}");
        assert_eq!(item.morning_wind(), "\u{2014}");
        assert_eq!(item.afternoon_icon(), None);
        assert_eq!(item.weekday(), "Mon");
        assert!((item.high_fraction() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn a_value_lies_on_the_week_s_scale() {
        assert!((fraction(5.0, Some(0.0), Some(10.0)) - 0.5).abs() < 1e-9);
        assert!((fraction(-5.0, Some(0.0), Some(10.0))).abs() < 1e-9);
        assert!((fraction(15.0, Some(0.0), Some(10.0)) - 1.0).abs() < 1e-9);
        assert!((fraction(3.0, Some(3.0), Some(3.0)) - 0.5).abs() < 1e-9);
        assert!((fraction(3.0, None, None) - 0.5).abs() < 1e-9);
    }
}
