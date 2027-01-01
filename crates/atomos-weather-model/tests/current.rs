// SPDX-License-Identifier: GPL-3.0-or-later

//! What the top of the page shows: Oslo's step in force at the fetch, MET's
//! apparent temperature shown only where it reads otherwise
//! (`src/app/city.ts:254-260`), today's range through upstream's
//! "%s / %s" (`src/misc/util.ts:107`), and the wind in one sentence.

mod common;

use atomos_quantity_notation::{Measurement, Numbers};
use atomos_weather_model::current::{Details, current};
use atomos_weather_model::text::{self, Text};
use atomos_weather_model::units::Units;

use common::forecasts::{oslo, oslo_zone, utc};

const METRIC: Units = Units {
    measurement: Measurement::Metric,
    numbers: Numbers::C,
};

#[test]
fn oslo_now_is_the_step_in_force() {
    let forecast = oslo();
    let now = current(&forecast, forecast.fetched, &oslo_zone()).expect("a step in force");
    assert_eq!(now.time.timestamp(), utc("2026-12-21T01:00:00Z"));
    assert_eq!(now.temperature, 3.4);
    assert_eq!(
        METRIC.temperature(Some(now.temperature)).to_string(),
        "3\u{a0}\u{b0}C"
    );
    assert_eq!(
        now.condition().map(|text| text.to_string()),
        Some("Cloudy".to_owned())
    );
    assert_eq!((now.low, now.high), (Some(2.3), Some(3.4)));
    assert_eq!(
        now.range(METRIC).map(|text| text.to_string()),
        Some("2\u{a0}\u{b0}C / 3\u{a0}\u{b0}C".to_owned())
    );
    assert!(now.feels_like(METRIC).is_some(), "2.1 reads 2, 3.4 reads 3");
    assert_eq!(now.details.relative_humidity, Some(98.5));
    assert_eq!(now.details.ultraviolet_index_clear_sky, Some(0.0));
    assert_eq!(
        now.details.wind(METRIC),
        Text::with(
            text::WIND_GUSTS_FROM,
            vec![
                speed("5.4"),
                speed("9.7"),
                Text::libgweather(text::EAST_IN_SENTENCE, Vec::new())
            ]
        )
    );
}

#[test]
fn feels_like_is_shown_only_where_it_reads_otherwise() {
    let forecast = oslo();
    let mut now = current(&forecast, forecast.fetched, &oslo_zone()).expect("a step in force");
    now.apparent_temperature = Some(3.2);
    assert_eq!(now.feels_like(METRIC), None);
    now.apparent_temperature = None;
    assert_eq!(now.feels_like(METRIC), None);
    now.low = None;
    assert_eq!(now.range(METRIC), None);
    now.symbol = None;
    assert_eq!(now.condition(), None);
}

/// A speed in kilometres per hour, as libgweather's message writes it.
fn speed(value: &str) -> Text {
    Text::libgweather(
        text::KILOMETRES_PER_HOUR,
        vec![Text::Literal(value.to_owned())],
    )
}

#[test]
fn the_wind_says_the_parts_met_gives() {
    let wind = |speed, gust, direction| {
        Details {
            wind_speed: speed,
            wind_speed_of_gust: gust,
            wind_from_direction: direction,
            ..Details::default()
        }
        .wind(METRIC)
    };
    let southwest = Text::libgweather(text::SOUTHWEST_IN_SENTENCE, Vec::new());
    assert_eq!(wind(None, Some(3.0), Some(90.0)).to_string(), "\u{2014}");
    assert_eq!(wind(Some(0.0), Some(3.0), Some(90.0)).to_string(), "Calm");
    assert_eq!(wind(Some(1.0), None, None), speed("3.6"));
    assert_eq!(
        wind(Some(1.0), None, Some(225.0)),
        Text::with(text::WIND_FROM, vec![speed("3.6"), southwest])
    );
    assert_eq!(
        wind(Some(1.0), Some(2.0), None),
        Text::with(text::WIND_GUSTS, vec![speed("3.6"), speed("7.2")])
    );
    assert_eq!(
        Text::with(
            text::WIND_FROM,
            vec![
                Text::Literal("3.6 km/h".to_owned()),
                Text::Literal("southwest".to_owned())
            ]
        )
        .to_string(),
        "3.6 km/h, from the southwest"
    );
}

#[test]
fn no_step_in_force_is_no_current_conditions() {
    let forecast = oslo();
    assert_eq!(
        current(&forecast, utc("2026-12-20T00:00:00Z"), &oslo_zone()),
        None
    );
}
