// SPDX-License-Identifier: GPL-3.0-or-later

//! Forecasts for the tests: MET Norway's answer for Oslo as the service
//! serves it (`tests/fixtures/forecast/oslo.json`, made by its
//! `make-fixtures.py`), a writer of the interface's answer -- the test's
//! stand-in for the service's, which this crate may not depend on -- and
//! steps made to order.

use atomos_json::{Map, Value, json};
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
/// to `Forecast`, every field the interface declares, a nullable one left
/// out where it is `None`.
pub(crate) fn written(forecast: &Forecast) -> Value {
    let steps: Vec<Value> = forecast.steps.iter().map(written_step).collect();
    let mut object = Map::new();
    object.insert("latitude".to_owned(), json!(forecast.latitude));
    object.insert("longitude".to_owned(), json!(forecast.longitude));
    optional(&mut object, "altitude", forecast.altitude);
    object.insert("updated".to_owned(), json!(forecast.updated.as_second()));
    object.insert("fetched".to_owned(), json!(forecast.fetched.as_second()));
    object.insert("expires".to_owned(), json!(forecast.expires.as_second()));
    object.insert("steps".to_owned(), Value::Array(steps));
    json!({ "forecast": Value::Object(object) })
}

/// `value` under `field`, where there is one.
fn optional(object: &mut Map<String, Value>, field: &str, value: Option<f64>) {
    if let Some(value) = value {
        object.insert(field.to_owned(), json!(value));
    }
}

/// A step as the interface writes it.
fn written_step(step: &Step) -> Value {
    let mut object = Map::new();
    object.insert("time".to_owned(), json!(step.time.as_second()));
    object.insert("temperature".to_owned(), json!(step.temperature));
    let fields = [
        ("temperature_percentile_10", step.temperature_percentile_10),
        ("temperature_percentile_90", step.temperature_percentile_90),
        ("apparent_temperature", step.apparent_temperature),
        ("wind_speed", step.wind_speed),
        ("wind_speed_of_gust", step.wind_speed_of_gust),
        ("wind_from_direction", step.wind_from_direction),
        ("relative_humidity", step.relative_humidity),
        ("air_pressure_at_sea_level", step.air_pressure_at_sea_level),
        ("cloud_area_fraction", step.cloud_area_fraction),
        ("fog_area_fraction", step.fog_area_fraction),
        ("dew_point_temperature", step.dew_point_temperature),
        (
            "ultraviolet_index_clear_sky",
            step.ultraviolet_index_clear_sky,
        ),
    ];
    for (field, value) in fields {
        optional(&mut object, field, value);
    }
    let periods: Vec<Value> = step.periods.iter().map(written_period).collect();
    object.insert("periods".to_owned(), Value::Array(periods));
    Value::Object(object)
}

/// A period as the interface writes it.
fn written_period(period: &Period) -> Value {
    let mut object = Map::new();
    object.insert("hours".to_owned(), json!(period.length.hours()));
    object.insert("symbol".to_owned(), json!(period.symbol.code()));
    let fields = [
        ("precipitation", period.precipitation),
        ("precipitation_minimum", period.precipitation_minimum),
        ("precipitation_maximum", period.precipitation_maximum),
        (
            "precipitation_probability",
            period.precipitation_probability,
        ),
        ("thunder_probability", period.thunder_probability),
        ("temperature_minimum", period.temperature_minimum),
        ("temperature_maximum", period.temperature_maximum),
    ];
    for (field, value) in fields {
        optional(&mut object, field, value);
    }
    Value::Object(object)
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
