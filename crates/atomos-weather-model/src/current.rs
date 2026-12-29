// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/city.ts`, `src/misc/util.ts`; ported to Rust, every value the
//! forecast's step in force and none shown as 0.
//!
//! What the top of a place's page shows now: GNOME Weather's
//! `WeatherWidget.update` (`src/app/city.ts:240-280`) -- the condition, the
//! temperature, "Feels like" -- with today's range and the details.
//!
//! Upstream took the "current" values from libgweather, which read them
//! from an airport's METAR report while the forecast came from MET, three
//! temperatures for one moment (gw#252, gw#467, gw#455); it showed 0° where
//! a value was missing, and computed the apparent temperature itself with a
//! flawed heat index (gw#20). Here every value is the step in force at
//! `now` ([`Forecast::step_at`]): its temperature, MET's apparent
//! temperature, the condition of its shortest period, and its wind, gusts,
//! humidity, pressure, dew point, ultraviolet index, fog and cloud, each
//! `None` where MET gives none. "Feels like" is shown, as upstream showed
//! it (`:260`), only where it differs from the temperature -- here as the
//! reader reads them, in whole degrees.

use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

use crate::condition::Symbol;
use crate::days;
use crate::forecast::Forecast;
use crate::text::{self, Text};
use crate::units::{self, Units, whole};

/// The details of a moment, each where MET gives it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Details {
    /// The wind's speed, in metres per second.
    pub wind_speed: Option<f64>,
    /// The speed of its gusts, in metres per second.
    pub wind_speed_of_gust: Option<f64>,
    /// The direction it blows from, in degrees.
    pub wind_from_direction: Option<f64>,
    /// The relative humidity, in percent.
    pub relative_humidity: Option<f64>,
    /// The air pressure at sea level, in hectopascals.
    pub air_pressure_at_sea_level: Option<f64>,
    /// The dew point, in degrees Celsius.
    pub dew_point_temperature: Option<f64>,
    /// The ultraviolet index of a clear sky.
    pub ultraviolet_index_clear_sky: Option<f64>,
    /// The area in fog, in percent: how far one sees.
    pub fog_area_fraction: Option<f64>,
    /// The sky covered by clouds, in percent.
    pub cloud_area_fraction: Option<f64>,
}

/// The conditions now.
#[derive(Debug, Clone, PartialEq)]
pub struct Current {
    /// The step's time, in the place's zone.
    pub time: ZonedDateTime,
    /// The temperature, in degrees Celsius.
    pub temperature: f64,
    /// MET's apparent temperature.
    pub apparent_temperature: Option<f64>,
    /// The symbol of the step's shortest period.
    pub symbol: Option<Symbol>,
    /// Today's highest temperature.
    pub high: Option<f64>,
    /// Today's lowest temperature.
    pub low: Option<f64>,
    /// The details.
    pub details: Details,
}

impl Details {
    /// The wind in one text: its speed, its gusts and the point it blows
    /// from, each part MET gives -- "12.6 km/h, gusts to 20.0 km/h, from the
    /// southwest" -- one whole message for each combination (rules R9.2);
    /// "Calm" where there is no wind to a tenth, and an em dash where MET
    /// gives no speed.
    #[must_use]
    pub fn wind(&self, units: Units) -> Text {
        let speed = units.wind_speed(self.wind_speed);
        let calm = Text::libgweather(text::CALM, Vec::new());
        if self.wind_speed.is_none() || speed == calm {
            return speed;
        }
        let gusts = self
            .wind_speed_of_gust
            .map(|gust| units.wind_speed(Some(gust)));
        let from = self
            .wind_from_direction
            .map(|degrees| units::direction(Some(degrees)));
        match (gusts, from) {
            (Some(gusts), Some(from)) => {
                Text::with(text::WIND_GUSTS_FROM, vec![speed, gusts, from])
            }
            (Some(gusts), None) => Text::with(text::WIND_GUSTS, vec![speed, gusts]),
            (None, Some(from)) => Text::with(text::WIND_FROM, vec![speed, from]),
            (None, None) => speed,
        }
    }
}

impl Current {
    /// Today's low and high, each with its unit: "7 °C / 19 °C"
    /// (`src/misc/util.ts:99-111`); none where the forecast does not hold
    /// today.
    #[must_use]
    pub fn range(&self, units: Units) -> Option<Text> {
        let (low, high) = (self.low?, self.high?);
        Some(Text::with(
            text::RANGE,
            vec![units.temperature(Some(low)), units.temperature(Some(high))],
        ))
    }

    /// "Feels like 2°", where the apparent temperature reads otherwise than
    /// the temperature in whole degrees; none where it reads the same or
    /// MET gives none.
    #[must_use]
    pub fn feels_like(&self, units: Units) -> Option<Text> {
        let apparent = self.apparent_temperature?;
        let read = |celsius: f64| whole(units.system.temperature(celsius), units.radix);
        (read(apparent) != read(self.temperature)).then(|| units.feels_like(apparent))
    }

    /// The condition's text; none without a period.
    #[must_use]
    pub fn condition(&self) -> Option<Text> {
        self.symbol.map(Symbol::text)
    }
}

/// The conditions of `forecast` at `now`, in `zone`; none where no step is
/// in force.
#[must_use]
pub fn current(forecast: &Forecast, now: Timestamp, zone: &TimeZone) -> Option<Current> {
    let step = forecast.step_at(now)?;
    let today = now.to_zoned_datetime(zone.clone()).date();
    let week = days::days(forecast, now, zone);
    let range = week.days.first().filter(|day| day.date == today);
    Some(Current {
        time: step.time.to_zoned_datetime(zone.clone()),
        temperature: step.temperature,
        apparent_temperature: step.apparent_temperature,
        symbol: step.shortest().map(|period| period.symbol),
        high: range.map(|day| day.high),
        low: range.map(|day| day.low),
        details: Details {
            wind_speed: step.wind_speed,
            wind_speed_of_gust: step.wind_speed_of_gust,
            wind_from_direction: step.wind_from_direction,
            relative_humidity: step.relative_humidity,
            air_pressure_at_sea_level: step.air_pressure_at_sea_level,
            dew_point_temperature: step.dew_point_temperature,
            ultraviolet_index_clear_sky: step.ultraviolet_index_clear_sky,
            fog_area_fraction: step.fog_area_fraction,
            cloud_area_fraction: step.cloud_area_fraction,
        },
    })
}
