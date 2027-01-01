// SPDX-License-Identifier: GPL-3.0-or-later

//! The forecast's trends: Oslo's falling highs, each kind from a forecast
//! made for it, the bounds of each rule, and a list that stays the same
//! when a step is added that changes nothing.

mod common;

use atomos_quantity_notation::{Measurement, Numbers};
use atomos_testkit::floats;
use atomos_weather_model::TimeZone;
use atomos_weather_model::condition::Kind;
use atomos_weather_model::forecast::{Forecast, Length, Step};
use atomos_weather_model::text::Clock;
use atomos_weather_model::trends::{Trend, trends};
use atomos_weather_model::units::Units;
use proptest::prelude::*;

use common::forecasts::{forecast, hourly, instant, oslo, oslo_zone, period, step, utc};

const METRIC: Units = Units {
    measurement: Measurement::Metric,
    numbers: Numbers::C,
};

/// The start of the forecasts made here: midnight, UTC.
fn midnight() -> i64 {
    utc("2026-12-21T00:00:00Z").as_second()
}

/// Hourly steps over `days` days from midnight, the temperature of each
/// hour by `temperature` and its symbol by `symbol`.
fn made(
    days: i64,
    temperature: &dyn Fn(i64) -> f64,
    symbol: &dyn Fn(i64) -> &'static str,
) -> Forecast {
    let steps: Vec<Step> = (0..days * 24)
        .map(|hour| {
            step(
                instant(midnight() + hour * 3600),
                temperature(hour),
                vec![period(Length::OneHour, symbol(hour), Some(0.0))],
            )
        })
        .collect();
    forecast(steps)
}

/// The trends at `hour` after midnight, UTC.
fn at(forecast: &Forecast, hour: i64) -> Vec<Trend> {
    trends(
        forecast,
        instant(midnight() + hour * 3600 + 600),
        &TimeZone::UTC,
    )
}

#[test]
fn oslo_s_highs_fall_over_the_coming_days() {
    let forecast = oslo();
    let found = trends(&forecast, forecast.fetched, &oslo_zone());
    assert_eq!(
        found,
        [Trend::HighsFalling],
        "4.2 down to -0.5 over nine days"
    );
    assert_eq!(
        found[0].text(&Clock::TwentyFourHour, METRIC).to_string(),
        "Highs falling over the coming days"
    );
}

#[test]
fn rain_beginning_within_twelve_hours_is_named_with_its_hour() {
    let forecast = made(1, &|_| 5.0, &|hour| {
        if hour >= 13 { "rain" } else { "cloudy" }
    });
    let found = at(&forecast, 10);
    let [Trend::Begins { kind, at }] = found.as_slice() else {
        panic!("rain begins: {found:?}");
    };
    assert_eq!(*kind, Kind::Rain);
    assert_eq!(at.timestamp(), instant(midnight() + 13 * 3600));
    assert_eq!(
        found[0].text(&Clock::TwentyFourHour, METRIC).to_string(),
        "Rain expected from 13\u{2236}00"
    );
    assert!(
        at_hour_is_quiet(&forecast, 0),
        "thirteen hours ahead is beyond the horizon"
    );
}

#[test]
fn a_symbol_met_adds_neither_begins_nor_ends_precipitation() {
    let ended = made(1, &|_| 5.0, &|hour| match hour {
        0..3 => "rain",
        3..5 => "sandstorm",
        _ => "cloudy",
    });
    assert!(
        at_hour_is_quiet(&ended, 0),
        "rain before a new code is not said to end: {:?}",
        at(&ended, 0)
    );
    let begun = made(1, &|_| 5.0, &|hour| match hour {
        0..3 => "cloudy",
        3 => "sandstorm_day",
        _ => "rain",
    });
    assert!(
        at_hour_is_quiet(&begun, 0),
        "nothing is said past a new code"
    );
    let unknown_now = made(1, &|_| 5.0, &|hour| {
        if hour < 2 { "sandstorm" } else { "rain" }
    });
    assert!(
        at_hour_is_quiet(&unknown_now, 0),
        "a new code now says neither dry nor wet"
    );
    let before = made(1, &|_| 5.0, &|hour| match hour {
        0..2 => "cloudy",
        2..4 => "rain",
        _ => "sandstorm",
    });
    let found = at(&before, 0);
    assert!(
        matches!(
            found.as_slice(),
            [Trend::Begins {
                kind: Kind::Rain,
                ..
            }]
        ),
        "a change before the new code is named: {found:?}"
    );
}

fn at_hour_is_quiet(forecast: &Forecast, hour: i64) -> bool {
    at(forecast, hour)
        .iter()
        .all(|trend| !matches!(trend, Trend::Begins { .. } | Trend::Ends { .. }))
}

#[test]
fn snow_and_sleet_ending_and_beginning_are_told_apart() {
    let snowing = made(1, &|_| -1.0, &|hour| {
        if hour < 5 { "snow" } else { "cloudy" }
    });
    let found = at(&snowing, 1);
    assert!(
        matches!(
            found.as_slice(),
            [Trend::Ends {
                kind: Kind::Snow,
                ..
            }]
        ),
        "{found:?}"
    );
    assert_eq!(
        found[0].text(&Clock::TwentyFourHour, METRIC).to_string(),
        "Snow ending around 05\u{2236}00"
    );
    let sleet = made(1, &|_| 1.0, &|hour| {
        if hour >= 3 { "lightsleet" } else { "fog" }
    });
    assert_eq!(
        at(&sleet, 0)[0]
            .text(&Clock::TwentyFourHour, METRIC)
            .to_string(),
        "Sleet expected from 03\u{2236}00"
    );
    let raining = made(1, &|_| 4.0, &|hour| {
        if hour < 2 {
            "rainshowers_night"
        } else {
            "cloudy"
        }
    });
    assert_eq!(
        at(&raining, 0)[0]
            .text(&Clock::TwentyFourHour, METRIC)
            .to_string(),
        "Rain ending around 02\u{2236}00"
    );
    let sleeting = made(1, &|_| 4.0, &|hour| {
        if hour < 2 { "sleet" } else { "cloudy" }
    });
    assert_eq!(
        at(&sleeting, 0)[0]
            .text(&Clock::TwentyFourHour, METRIC)
            .to_string(),
        "Sleet ending around 02\u{2236}00"
    );
    let snow = made(1, &|_| -4.0, &|hour| {
        if hour >= 2 { "heavysnow" } else { "cloudy" }
    });
    assert_eq!(
        at(&snow, 0)[0]
            .text(&Clock::TwentyFourHour, METRIC)
            .to_string(),
        "Snow expected from 02\u{2236}00"
    );
    let always = made(1, &|_| 4.0, &|_| "rain");
    assert!(
        at_hour_is_quiet(&always, 0),
        "rain that does not stop is no change"
    );
}

#[test]
fn frost_tonight_is_named_while_it_is_above_freezing() {
    // Mild by day, -2 °C from 01:00 to 06:00.
    let frosty = |hour: i64| if (25..=30).contains(&hour) { -2.0 } else { 3.0 };
    let forecast = made(2, &frosty, &|_| "clearsky_night");
    assert_eq!(at(&forecast, 15), [Trend::FrostTonight { lowest: -2.0 }]);
    assert_eq!(
        Trend::FrostTonight { lowest: -2.0 }
            .text(&Clock::TwentyFourHour, METRIC)
            .to_string(),
        "Frost tonight, down to \u{2212}2\u{a0}\u{b0}C"
    );
    // At 23:00 the night is under way; before 06:00 it is the night of now.
    assert_eq!(at(&forecast, 23), [Trend::FrostTonight { lowest: -2.0 }]);
    assert_eq!(at(&forecast, 24), [Trend::FrostTonight { lowest: -2.0 }]);
    assert!(at(&forecast, 25).is_empty(), "freezing now already");
    let cold = made(2, &|_| -3.0, &|_| "clearsky_night");
    assert!(
        at(&cold, 15).is_empty(),
        "a frost that holds is not named again"
    );
}

#[test]
fn frost_counts_the_six_hour_minimum() {
    let start = instant(midnight() + 19 * 3600);
    let mut night = period(Length::SixHours, "clearsky_night", None);
    night.temperature_minimum = Some(-0.5);
    let steps = vec![
        step(
            start,
            2.0,
            vec![period(Length::OneHour, "clearsky_night", None), night],
        ),
        step(instant(midnight() + 25 * 3600), 1.0, Vec::new()),
    ];
    let found = trends(&forecast(steps), start, &TimeZone::UTC);
    assert_eq!(found, [Trend::FrostTonight { lowest: -0.5 }]);
}

#[test]
fn tomorrow_three_degrees_warmer_or_colder_is_named() {
    // Today's high 4 °C at noon, tomorrow's 9 °C, then the same.
    let warmer = |hour: i64| {
        if hour % 24 == 12 {
            if hour < 24 { 4.0 } else { 9.0 }
        } else {
            1.0
        }
    };
    let forecast = made(3, &warmer, &|_| "cloudy");
    let found = at(&forecast, 8);
    assert_eq!(found, [Trend::WarmerTomorrow { high: 9.0 }]);
    assert_eq!(
        found[0].text(&Clock::TwentyFourHour, METRIC).to_string(),
        "Warmer tomorrow, with a high of 9\u{a0}\u{b0}C"
    );
    let colder = |hour: i64| {
        if hour % 24 == 12 {
            if hour < 24 { 9.0 } else { 5.5 }
        } else {
            1.0
        }
    };
    let forecast = made(3, &colder, &|_| "cloudy");
    let found = at(&forecast, 8);
    assert_eq!(found, [Trend::ColderTomorrow { high: 5.5 }]);
    assert_eq!(
        found[0].text(&Clock::TwentyFourHour, METRIC).to_string(),
        "Colder tomorrow, with a high of 6\u{a0}\u{b0}C"
    );
    let slight = |hour: i64| {
        if hour % 24 == 12 {
            if hour < 24 { 9.0 } else { 6.5 }
        } else {
            1.0
        }
    };
    assert!(
        at(&made(3, &slight, &|_| "cloudy"), 8).is_empty(),
        "2.5 degrees is no trend"
    );
}

#[test]
fn today_s_high_is_compared_only_while_the_forecast_holds_its_noon() {
    let warmer = |hour: i64| {
        if hour % 24 == 12 {
            if hour < 24 { 4.0 } else { 9.0 }
        } else {
            1.0
        }
    };
    let whole = made(3, &warmer, &|_| "cloudy");
    let afternoon = Forecast {
        steps: whole.steps.iter().skip(14).cloned().collect(),
        ..whole.clone()
    };
    assert_eq!(at(&afternoon, 14).len(), 0);
}

#[test]
fn a_forecast_that_skips_today_compares_nothing() {
    // Yesterday's evening, then three days from tomorrow: the first day is
    // not today.
    let mut steps = made(
        4,
        &|hour| if hour % 24 == 12 { 9.0 } else { 1.0 },
        &|_| "cloudy",
    )
    .steps;
    steps.drain(..24);
    steps.insert(
        0,
        step(
            instant(midnight() - 3600),
            1.0,
            vec![period(Length::OneHour, "cloudy", None)],
        ),
    );
    let found = at(&forecast(steps), 0);
    assert!(
        found.iter().all(|trend| !matches!(
            trend,
            Trend::WarmerTomorrow { .. } | Trend::ColderTomorrow { .. }
        )),
        "{found:?}"
    );
}

#[test]
fn the_coming_days_highs_rising_by_three_degrees_are_a_trend() {
    let rising = |hour: i64| {
        if hour % 24 == 12 {
            2.0 + f64::from(u8::try_from(hour / 24).expect("a day"))
        } else {
            0.0
        }
    };
    let found = at(&made(6, &rising, &|_| "cloudy"), 8);
    assert_eq!(
        found,
        [Trend::HighsRising],
        "1 a day over five days: 4 degrees"
    );
    assert_eq!(
        found[0].text(&Clock::TwentyFourHour, METRIC).to_string(),
        "Highs rising over the coming days"
    );
    let gentle = |hour: i64| {
        if hour % 24 == 12 {
            2.0 + 0.5 * f64::from(u8::try_from(hour / 24).expect("a day"))
        } else {
            0.0
        }
    };
    assert!(
        at(&made(6, &gentle, &|_| "cloudy"), 8).is_empty(),
        "2 degrees is no trend"
    );
    let short = |hour: i64| {
        if hour % 24 == 12 {
            2.0 * f64::from(u8::try_from(hour / 24).expect("a day"))
        } else {
            0.0
        }
    };
    assert!(
        !at(&made(3, &short, &|_| "cloudy"), 8).contains(&Trend::HighsRising),
        "two days are too few to fit"
    );
}

#[test]
fn no_step_in_force_makes_no_trend_of_now() {
    let forecast = made(1, &|_| 3.0, &|hour| {
        if hour > 3 { "rain" } else { "cloudy" }
    });
    assert_eq!(
        trends(&forecast, instant(midnight() - 7200), &TimeZone::UTC).len(),
        0
    );
    assert_eq!(
        trends(
            &common::forecasts::forecast(Vec::new()),
            instant(midnight()),
            &TimeZone::UTC
        )
        .len(),
        0
    );
}

/// A symbol of five: dry, rain, snow, dry by day, and one MET may add.
fn symbol_of(index: u8) -> &'static str {
    ["cloudy", "rain", "snow", "fair_day", "sandstorm"][usize::from(index % 5)]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_step_that_changes_nothing_changes_no_trend(
        temperatures in proptest::collection::vec(floats::within(-5.0..10.0_f64), 192),
        symbols in proptest::collection::vec(0..5_u8, 192),
        delay in 0..48_i64,
        inserted in 0..191_usize,
    ) {
        let forecast = made(
            8,
            &|hour| temperatures[usize::try_from(hour).expect("an hour")],
            &|hour| symbol_of(symbols[usize::try_from(hour).expect("an hour")]),
        );
        let now = instant(midnight() + delay * 3600 + 900);
        let before = trends(&forecast, now, &TimeZone::UTC);
        let mut more = forecast.clone();
        let mut copy = more.steps[inserted].clone();
        copy.time = instant(copy.time.as_second() + 1800);
        more.steps.insert(inserted + 1, copy);
        prop_assert_eq!(trends(&more, now, &TimeZone::UTC), before);
    }

    #[test]
    fn trends_are_few_and_the_same_for_the_same_forecast(
        count in 0..72_i64,
        temperature in floats::within(-20.0..20.0_f64),
        delay in 0..30_i64,
    ) {
        let forecast = forecast(hourly(instant(midnight()), count, temperature, "rain"));
        let now = instant(midnight() + delay * 3600);
        let found = trends(&forecast, now, &oslo_zone());
        prop_assert!(found.len() <= 4);
        prop_assert_eq!(trends(&forecast, now, &oslo_zone()), found);
    }
}
