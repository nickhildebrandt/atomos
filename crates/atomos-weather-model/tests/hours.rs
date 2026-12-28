// SPDX-License-Identifier: GPL-3.0-or-later

//! The hourly graph: MET's answer for Oslo from the step in force, labelled
//! "Now" (`src/app/hourlyForecast.ts:138-139`), over 48 hours in Oslo's
//! zone, with the scale a graph needs; and for any forecast, points in
//! order within the window and a scale that holds them.

mod common;

use atomos_quantity_notation::Measurement;
use atomos_testkit::floats;
use atomos_weather_model::TimeZone;
use atomos_weather_model::hours::{HOURS, hours};
use atomos_weather_model::text::Clock;
use proptest::prelude::*;

use common::forecasts::{forecast, hourly, instant, oslo, oslo_zone, utc};

#[test]
fn oslo_s_hours_begin_now_and_run_48_hours() {
    let forecast = oslo();
    let shown = hours(
        &forecast,
        forecast.fetched,
        &oslo_zone(),
        Measurement::Metric,
    );
    assert_eq!(shown.points.len(), 49, "the hour in force and 48 after it");
    let first = &shown.points[0];
    assert!(first.now);
    assert_eq!(first.time.timestamp(), utc("2026-12-21T01:00:00Z"));
    assert_eq!(first.label(&Clock::TwentyFourHour).to_string(), "Now");
    let second = &shown.points[1];
    assert!(!second.now);
    assert_eq!(second.label(&Clock::TwentyFourHour).to_string(), "03:00");
    let twelve = Clock::TwelveHour {
        am: "AM".to_owned(),
        pm: "PM".to_owned(),
    };
    assert_eq!(second.label(&twelve).to_string(), " 3\u{2236}00 AM");
    assert_eq!(second.symbol.code(), "cloudy");
    assert_eq!(first.temperature_percentile_10, Some(2.5));
    assert_eq!(first.probability, Some(0.7));
    let last = shown.points.last().expect("points");
    assert_eq!(last.time.timestamp(), utc("2026-12-23T01:00:00Z"));
    let scale = shown.scale.expect("a scale");
    assert_eq!(
        (scale.lowest, scale.highest),
        (-1.0, 7.0),
        "0.8 to 5.9, a degree beyond"
    );
    assert_eq!(scale.wettest, 1.0, "at least a millimetre");
    let fahrenheit = hours(
        &forecast,
        forecast.fetched,
        &oslo_zone(),
        Measurement::UnitedStates,
    )
    .scale
    .expect("a scale");
    assert_eq!((fahrenheit.lowest, fahrenheit.highest), (32.0, 44.0));
}

#[test]
fn the_graph_ends_at_the_last_hourly_step() {
    // Oslo's hours end at 06:00 on the 23rd, local: from the evening of the
    // 22nd, fewer than 48 hours remain, and the six-hourly steps after them
    // are no bars.
    let forecast = oslo();
    let evening = utc("2026-12-22T18:30:00Z");
    let shown = hours(&forecast, evening, &oslo_zone(), Measurement::Metric);
    assert_eq!(
        shown.points.len(),
        12,
        "18:00 UTC to 05:00 UTC, the last hour"
    );
    assert_eq!(
        shown.points.last().map(|point| point.time.timestamp()),
        Some(utc("2026-12-23T05:00:00Z"))
    );
    // Once the step in force is six-hourly, there is no hour to show.
    let late = hours(
        &forecast,
        utc("2026-12-25T01:00:00Z"),
        &oslo_zone(),
        Measurement::Metric,
    );
    assert_eq!(late.points.len(), 0);
    assert_eq!(late.scale, None);
}

#[test]
fn a_forecast_run_out_has_no_points_and_no_scale() {
    let forecast = oslo();
    let shown = hours(
        &forecast,
        utc("2027-01-02T00:00:00Z"),
        &oslo_zone(),
        Measurement::Metric,
    );
    assert_eq!(shown.points.len(), 0);
    assert_eq!(shown.scale, None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn points_are_in_order_within_the_window(count in 0..80_i64, delay in -5..90_i64, temperature in floats::within(-40.0..40.0_f64)) {
        let start = utc("2026-12-21T00:00:00Z");
        let forecast = forecast(hourly(start, count, temperature, "rain"));
        let now = instant(start.as_second() + delay * 3600 + 1800);
        let shown = hours(&forecast, now, &TimeZone::UTC, Measurement::Metric);
        prop_assert!(shown.points.len() <= usize::try_from(HOURS).expect("hours") + 1);
        prop_assert!(shown.points.windows(2).all(|pair| pair[0].time < pair[1].time));
        prop_assert!(shown.points.iter().filter(|point| point.now).count() <= 1);
        if let Some(scale) = shown.scale {
            prop_assert!(scale.lowest < temperature && temperature < scale.highest);
            prop_assert!(scale.lowest.fract() == 0.0 && scale.highest.fract() == 0.0);
        }
    }
}
