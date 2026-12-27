// SPDX-License-Identifier: GPL-3.0-or-later

//! Forecasts for the tests: MET Norway's answer for Oslo as the service
//! serves it (`tests/fixtures/forecast/oslo.json`, made by its
//! `make-fixtures.py`), a forecast written by the interface's own writer,
//! the one the service writes with, and steps made to order.

use atomos_forecasts_interface::forecast as interface;
use atomos_forecasts_interface::reply;
use atomos_json::Value;
use atomos_weather_model::condition::Symbol;
use atomos_weather_model::forecast::{Forecast, Length, Period, Step, read};
use atomos_weather_model::{TimeZone, Timestamp};

/// The service's answer for Oslo, fetched on 2026-12-21 at 01:31:04 UTC.
pub(crate) const OSLO: &str = include_str!("../fixtures/forecast/oslo.json");

/// The Oslo forecast read.
pub(crate) fn oslo() -> Forecast {
    let value: Value = atomos_json::from_str(OSLO).expect("the fixture is JSON");
    read(&value).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Oslo's zone.
pub(crate) fn oslo_zone() -> TimeZone {
    TimeZone::get("Europe/Oslo").expect("the system's tz database holds Oslo")
}

/// An instant by its seconds since the epoch.
pub(crate) fn instant(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).expect("an instant jiff holds")
}

/// An instant written as RFC 3339, `2026-12-21T01:31:04Z`.
pub(crate) fn utc(text: &str) -> Timestamp {
    text.parse().expect("an RFC 3339 instant")
}

/// The answer the service writes for `forecast`: the parameters of a reply
/// to `Forecast`, written by the interface's own writer, the service's
/// (`atomos_forecasts_interface::reply::forecast`).
pub(crate) fn written(forecast: &Forecast) -> Value {
    let carried = interface::Forecast {
        latitude: forecast.latitude,
        longitude: forecast.longitude,
        altitude: forecast.altitude,
        updated: forecast.updated.as_second(),
        fetched: forecast.fetched.as_second(),
        expires: forecast.expires.as_second(),
        steps: forecast.steps.iter().map(carried_step).collect(),
    };
    Value::Object(reply::forecast(&carried).parameters)
}

/// A step as the interface carries it.
fn carried_step(step: &Step) -> interface::Step {
    interface::Step {
        time: step.time.as_second(),
        temperature: step.temperature,
        temperature_percentile_10: step.temperature_percentile_10,
        temperature_percentile_90: step.temperature_percentile_90,
        apparent_temperature: step.apparent_temperature,
        wind_speed: step.wind_speed,
        wind_speed_of_gust: step.wind_speed_of_gust,
        wind_from_direction: step.wind_from_direction,
        relative_humidity: step.relative_humidity,
        air_pressure_at_sea_level: step.air_pressure_at_sea_level,
        cloud_area_fraction: step.cloud_area_fraction,
        fog_area_fraction: step.fog_area_fraction,
        dew_point_temperature: step.dew_point_temperature,
        ultraviolet_index_clear_sky: step.ultraviolet_index_clear_sky,
        periods: step.periods.iter().map(carried_period).collect(),
    }
}

/// A period as the interface carries it.
fn carried_period(period: &Period) -> interface::Period {
    interface::Period {
        hours: u8::try_from(period.length.hours()).expect("1, 6 or 12 hours"),
        symbol: period.symbol.code(),
        precipitation: period.precipitation,
        precipitation_minimum: period.precipitation_minimum,
        precipitation_maximum: period.precipitation_maximum,
        precipitation_probability: period.precipitation_probability,
        thunder_probability: period.thunder_probability,
        temperature_minimum: period.temperature_minimum,
        temperature_maximum: period.temperature_maximum,
    }
}

/// A period of `length` with `symbol`'s code and `precipitation`.
pub(crate) fn period(length: Length, symbol: &str, precipitation: Option<f64>) -> Period {
    Period {
        length,
        symbol: symbol.parse::<Symbol>().expect("one of MET's symbols"),
        precipitation,
        precipitation_minimum: None,
        precipitation_maximum: None,
        precipitation_probability: None,
        thunder_probability: None,
        temperature_minimum: None,
        temperature_maximum: None,
    }
}

/// A step at `time` of `temperature` with `periods` and nothing else.
pub(crate) fn step(time: Timestamp, temperature: f64, periods: Vec<Period>) -> Step {
    Step {
        time,
        temperature,
        temperature_percentile_10: None,
        temperature_percentile_90: None,
        apparent_temperature: None,
        wind_speed: None,
        wind_speed_of_gust: None,
        wind_from_direction: None,
        relative_humidity: None,
        air_pressure_at_sea_level: None,
        cloud_area_fraction: None,
        fog_area_fraction: None,
        dew_point_temperature: None,
        ultraviolet_index_clear_sky: None,
        periods,
    }
}

/// A forecast of `steps`, fetched at the first.
pub(crate) fn forecast(steps: Vec<Step>) -> Forecast {
    let fetched = steps
        .first()
        .map_or(Timestamp::UNIX_EPOCH, |step| step.time);
    Forecast {
        latitude: 59.92,
        longitude: 10.74,
        altitude: None,
        updated: fetched,
        fetched,
        expires: fetched,
        steps,
    }
}

/// `count` hourly steps from `start`, each of `temperature` with a period
/// of an hour of `symbol`.
pub(crate) fn hourly(start: Timestamp, count: i64, temperature: f64, symbol: &str) -> Vec<Step> {
    (0..count)
        .map(|hour| {
            let time = start
                .checked_add(jiff::SignedDuration::from_hours(hour))
                .expect("an instant jiff holds");
            step(
                time,
                temperature,
                vec![period(Length::OneHour, symbol, Some(0.0))],
            )
        })
        .collect()
}
