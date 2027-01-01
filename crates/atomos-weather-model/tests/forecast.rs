// SPDX-License-Identifier: GPL-3.0-or-later

//! The forecast service's answer read: MET Norway's answer for Oslo as the
//! service serves it, what a writer of the interface writes read back the
//! same, and any input read without a fault into a forecast that keeps the
//! reader's bounds, or refused naming its field; a symbol MET adds read as
//! unknown, a code of another form refused.

mod common;

use atomos_forecasts_interface::forecast::STEPS;
use atomos_forecasts_interface::symbol::well_formed;
use atomos_json::Value;
use atomos_testkit::floats;
use atomos_weather_model::Timestamp;
use atomos_weather_model::condition::{Condition, Icon, Symbol, Variant};
use atomos_weather_model::forecast::{Error, Forecast, Length, Period, Step, read};
use proptest::prelude::*;

use common::forecasts::{OSLO, instant, oslo, utc, written};

#[test]
fn met_s_answer_for_oslo_reads_whole() {
    let forecast = oslo();
    assert_eq!(forecast.steps.len(), 85, "53 hours, then six-hourly steps");
    assert_eq!(forecast.altitude, Some(3.0));
    assert_eq!(forecast.updated, utc("2026-12-21T00:28:52Z"));
    assert_eq!(forecast.fetched, utc("2026-12-21T01:31:04Z"));
    assert_eq!(forecast.expires, utc("2026-12-21T01:37:13Z"));
    let first = &forecast.steps[0];
    assert_eq!(first.time, utc("2026-12-21T01:00:00Z"));
    assert_eq!(first.temperature, 3.4);
    assert_eq!(first.apparent_temperature, Some(2.1));
    assert_eq!(first.fog_area_fraction, Some(2.4));
    let lengths: Vec<Length> = first.periods.iter().map(|period| period.length).collect();
    assert_eq!(
        lengths,
        [Length::OneHour, Length::SixHours, Length::TwelveHours]
    );
    // The period that starts at the step: the next hour's cloud and the
    // next six hours' fog, not the period that ended at it (F1).
    let symbol = |length| first.period(length).map(|period| period.symbol.code());
    assert_eq!(symbol(Length::OneHour), Some("cloudy".to_owned()));
    assert_eq!(symbol(Length::SixHours), Some("fog".to_owned()));
    assert_eq!(
        first
            .period(Length::SixHours)
            .and_then(|period| period.temperature_maximum),
        Some(3.3)
    );
    let last = forecast.steps.last().expect("steps");
    assert_eq!(last.time, utc("2026-12-31T00:00:00Z"));
    assert!(last.periods.is_empty(), "MET's last step has no period");
    assert_eq!(last.wind_speed_of_gust, None, "MET gives no gusts that far");
}

#[test]
fn the_written_answer_reads_back_the_same() {
    let forecast = oslo();
    assert_eq!(read(&written(&forecast)), Ok(forecast));
}

/// A number in `range`, or none.
fn optional(range: std::ops::RangeInclusive<f64>) -> impl Strategy<Value = Option<f64>> {
    proptest::option::of(floats::within(range))
}

/// A symbol of MET's, or now and then a code of a symbol's form that MET
/// may add.
fn symbol() -> impl Strategy<Value = Symbol> {
    let known = (0..Condition::ALL.len(), 0..3_usize).prop_map(|(index, variant)| {
        let condition = Condition::ALL[index];
        let variant = condition
            .has_variants()
            .then(|| [Variant::Day, Variant::Night, Variant::PolarTwilight][variant]);
        Symbol::new(condition, variant).expect("a symbol of MET's")
    });
    let added = WELL_FORMED.prop_map(|code| code.parse::<Symbol>().expect("a symbol's form"));
    prop_oneof![4 => known, 1 => added]
}

/// Codes of a symbol's form, at most 8 * 4 + 3 = 35 bytes.
const WELL_FORMED: &str = "[a-z]{1,8}(_[a-z]{1,8}){0,3}";

#[test]
fn a_symbol_met_adds_reads_and_a_code_of_another_form_is_refused() {
    let mut value = written(&oslo());
    value["forecast"]["steps"][0]["periods"][0]["symbol"] = Value::from("sandstorm_day");
    let forecast = read(&value).expect("a code of a symbol's form reads");
    let symbol = forecast.steps[0].periods[0].symbol;
    assert_eq!(
        (symbol.code(), symbol.condition(), symbol.text().to_string()),
        ("sandstorm_day".to_owned(), None, "Unknown".to_owned())
    );
    assert_eq!(read(&written(&forecast)), Ok(forecast));
    value["forecast"]["steps"][0]["periods"][0]["symbol"] = Value::from("Sandstorm");
    assert_eq!(
        read(&value).map_err(|error| error.to_string()),
        Err("the forecast service's answer is malformed: forecast.steps[0].periods[0].symbol is no symbol's form".to_owned())
    );
}

/// A period of `length`.
fn period(length: Length) -> impl Strategy<Value = Period> {
    (
        symbol(),
        optional(0.0..=1000.0),
        optional(0.0..=1000.0),
        optional(0.0..=1000.0),
        optional(0.0..=100.0),
        optional(0.0..=100.0),
        optional(-100.0..=100.0),
        optional(-100.0..=100.0),
    )
        .prop_map(move |values| Period {
            length,
            symbol: values.0,
            precipitation: values.1,
            precipitation_minimum: values.2,
            precipitation_maximum: values.3,
            precipitation_probability: values.4,
            thunder_probability: values.5,
            temperature_minimum: values.6,
            temperature_maximum: values.7,
        })
}

/// The periods of a step: each length at most once, the shortest first.
fn periods() -> impl Strategy<Value = Vec<Period>> {
    (
        proptest::option::of(period(Length::OneHour)),
        proptest::option::of(period(Length::SixHours)),
        proptest::option::of(period(Length::TwelveHours)),
    )
        .prop_map(|(one, six, twelve)| [one, six, twelve].into_iter().flatten().collect())
}

/// A step at `time`.
fn step(time: Timestamp) -> impl Strategy<Value = Step> {
    (
        floats::within(-100.0..=100.0_f64),
        (
            optional(-100.0..=100.0),
            optional(-100.0..=100.0),
            optional(-100.0..=100.0),
            optional(0.0..=150.0),
            optional(0.0..=150.0),
            optional(0.0..=360.0),
        ),
        (
            optional(0.0..=100.0),
            optional(500.0..=1500.0),
            optional(0.0..=100.0),
            optional(0.0..=100.0),
            optional(-100.0..=100.0),
            optional(0.0..=50.0),
        ),
        periods(),
    )
        .prop_map(move |(temperature, first, second, periods)| Step {
            time,
            temperature,
            temperature_percentile_10: first.0,
            temperature_percentile_90: first.1,
            apparent_temperature: first.2,
            wind_speed: first.3,
            wind_speed_of_gust: first.4,
            wind_from_direction: first.5,
            relative_humidity: second.0,
            air_pressure_at_sea_level: second.1,
            cloud_area_fraction: second.2,
            fog_area_fraction: second.3,
            dew_point_temperature: second.4,
            ultraviolet_index_clear_sky: second.5,
            periods,
        })
}

/// A forecast the interface can carry.
fn forecast() -> impl Strategy<Value = Forecast> {
    (
        proptest::collection::vec(1..=86_400_i64, 0..12),
        0..4_000_000_000_i64,
    )
        .prop_flat_map(|(gaps, start)| {
            let times: Vec<Timestamp> = gaps
                .iter()
                .scan(start, |time, gap| {
                    *time += gap;
                    Some(instant(*time))
                })
                .collect();
            let steps: Vec<_> = times.into_iter().map(step).collect();
            (
                floats::within(-90.0..=90.0_f64),
                floats::within(-180.0..=180.0_f64),
                optional(-1000.0..=10000.0),
                (
                    0..4_000_000_000_i64,
                    0..4_000_000_000_i64,
                    0..4_000_000_000_i64,
                ),
                steps,
            )
        })
        .prop_map(
            |(latitude, longitude, altitude, (updated, fetched, expires), steps)| Forecast {
                latitude,
                longitude,
                altitude,
                updated: instant(updated),
                fetched: instant(fetched),
                expires: instant(expires),
                steps,
            },
        )
}

/// A JSON value of any shape, a few levels deep.
fn json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        floats::within(-1e6..1e6_f64).prop_map(Value::from),
        "[a-z_]{0,12}".prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::btree_map("[a-z_]{1,10}", inner, 0..8)
                .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    })
}

/// The bounds every forecast read keeps.
fn bounded(forecast: &Forecast) -> bool {
    forecast.steps.len() <= STEPS
        && forecast
            .steps
            .windows(2)
            .all(|pair| pair[0].time < pair[1].time)
        && forecast.steps.iter().all(|step| {
            step.periods.len() <= 3
                && step
                    .periods
                    .windows(2)
                    .all(|pair| pair[0].length < pair[1].length)
                && step.temperature.is_finite()
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_the_writer_writes_reads_back_the_same(forecast in forecast()) {
        prop_assert_eq!(read(&written(&forecast)), Ok(forecast));
    }

    #[test]
    fn any_json_reads_without_a_fault(value in json()) {
        let wrapped = atomos_json::json!({ "forecast": value.clone() });
        for input in [&value, &wrapped] {
            match read(input) {
                Ok(forecast) => prop_assert!(bounded(&forecast)),
                Err(Error::Malformed { at, .. }) => prop_assert!(
                    at.starts_with("parameters") || at.starts_with("forecast")
                ),
                Err(other) => prop_assert!(false, "{}", atomos_error::said(&other)),
            }
        }
    }

    #[test]
    fn a_field_of_the_answer_taken_away_or_changed_is_refused_or_read(
        step in 0..85_usize,
        field in 0..16_usize,
        replacement in json(),
    ) {
        let mut value: Value = atomos_json::from_str(OSLO).expect("JSON");
        let entry = &mut value["forecast"]["steps"][step];
        let Value::Object(object) = entry else {
            return Err(TestCaseError::fail("a step is an object"));
        };
        let key = object.keys().nth(field % object.len()).cloned().expect("a field");
        object.insert(key, replacement);
        if let Ok(forecast) = read(&value) {
            prop_assert!(bounded(&forecast));
        }
    }

    #[test]
    fn a_code_reads_exactly_where_it_is_of_a_symbol_s_form(
        code in prop_oneof![
            WELL_FORMED,
            "[a-z_]{0,70}",
            "[a-zA-Z0-9_ -]{0,12}",
            "\\PC{0,8}",
        ],
    ) {
        match code.parse::<Symbol>() {
            Ok(symbol) => {
                prop_assert!(well_formed(&code));
                prop_assert_eq!(symbol.code(), code.clone());
                prop_assert_eq!(code.parse::<Symbol>(), Ok(symbol));
                if symbol.condition().is_none() {
                    prop_assert_eq!(
                        (symbol.severity(), symbol.precipitation(), symbol.icon()),
                        (0, None, Icon::Overcast)
                    );
                }
            }
            Err(malformed) => {
                prop_assert!(!well_formed(&code));
                prop_assert!(code.starts_with(&malformed.code));
            }
        }
    }
}
