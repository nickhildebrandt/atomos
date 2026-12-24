// SPDX-License-Identifier: GPL-3.0-or-later

//! The daily view: MET's answer for Oslo split into its days in Oslo's
//! zone, today first and the trailing day of one instant dropped; the
//! parts of a day at upstream's hours (`src/misc/util.ts:126-179`;
//! `tests/fixtures/days/parts.tsv`); a day's symbol by its noon, else its
//! most severe period; and for any forecast, days that partition its steps
//! from today on.

mod common;

use atomos_weather_model::Date;
use atomos_weather_model::TimeZone;
use atomos_weather_model::condition::{Condition, Symbol};
use atomos_weather_model::days::{LIMIT, PartOfDay, days};
use atomos_weather_model::forecast::{Forecast, Length};
use atomos_weather_model::text::Text;
use proptest::prelude::*;

use common::fixtures::{number, rows};
use common::forecasts::{forecast, instant, oslo, oslo_zone, period, step, utc};

/// The rows of upstream's parts of a day.
const PARTS: &str = include_str!("fixtures/days/parts.tsv");

fn date(text: &str) -> Date {
    text.parse().expect("a date")
}

fn close(left: Option<f64>, right: f64) -> bool {
    left.is_some_and(|left| (left - right).abs() < 1e-9)
}

#[test]
fn oslo_s_days_begin_today_in_oslo_s_zone() {
    let forecast = oslo();
    let week = days(&forecast, forecast.fetched, &oslo_zone());
    let dates: Vec<Date> = week.days.iter().map(|day| day.date).collect();
    assert_eq!(
        dates.first(),
        Some(&date("2026-12-21")),
        "today, not tomorrow"
    );
    assert_eq!(dates.len(), LIMIT);
    assert_eq!(
        dates.last(),
        Some(&date("2026-12-30")),
        "the 31st's one instant dropped"
    );
    let today = &week.days[0];
    assert_eq!((today.high, today.low), (3.4, 2.3));
    assert!(close(today.precipitation, 0.0));
    assert_eq!(today.probability, Some(0.7));
    assert_eq!(today.symbol.map(Symbol::code), Some("cloudy".to_owned()));
    let tomorrow = &week.days[1];
    assert_eq!((tomorrow.high, tomorrow.low), (4.2, 2.7));
    assert!(close(tomorrow.precipitation, 0.5));
    assert_eq!(tomorrow.probability, Some(48.8));
    assert_eq!(
        tomorrow.symbol.and_then(Symbol::condition),
        Some(Condition::LightRain)
    );
    // The six-hourly range: the extremes of MET's periods count too.
    let christmas = &week.days[4];
    assert_eq!(christmas.date, date("2026-12-25"));
    assert_eq!((christmas.high, christmas.low), (5.3, 3.1));
    assert!(close(christmas.precipitation, 3.0));
    assert_eq!(week.lowest, Some(-2.5));
    assert_eq!(week.highest, Some(5.3));
}

#[test]
fn a_day_s_parts_are_the_steps_nearest_upstream_s_hours() {
    let forecast = oslo();
    let week = days(&forecast, forecast.fetched, &oslo_zone());
    let shown = |index: usize| -> Vec<(String, f64, Option<String>)> {
        week.days[index]
            .parts
            .iter()
            .map(|part| {
                let part = part.as_ref().expect("all four parts");
                (
                    part.time.time().to_string(),
                    part.temperature,
                    part.symbol.map(Symbol::code),
                )
            })
            .collect()
    };
    assert_eq!(
        shown(1),
        [
            ("02:00:00".to_owned(), 2.8, Some("cloudy".to_owned())),
            ("07:00:00".to_owned(), 3.2, Some("cloudy".to_owned())),
            ("17:00:00".to_owned(), 4.1, Some("lightrain".to_owned())),
            ("22:00:00".to_owned(), 3.7, Some("lightrain".to_owned())),
        ]
    );
    // Six-hourly steps at 01, 07, 13 and 19 local: 19:00 is nearest both
    // the afternoon's 17:00 and the evening's 22:00, as upstream's nearest
    // sample is.
    assert_eq!(
        shown(6),
        [
            (
                "01:00:00".to_owned(),
                1.6,
                Some("partlycloudy_night".to_owned())
            ),
            (
                "07:00:00".to_owned(),
                1.6,
                Some("partlycloudy_day".to_owned())
            ),
            ("19:00:00".to_owned(), 2.3, Some("cloudy".to_owned())),
            ("19:00:00".to_owned(), 2.3, Some("cloudy".to_owned())),
        ]
    );
    let night = week.days[0].parts[0].as_ref().expect("a night");
    assert_eq!(night.humidity, Some(98.5));
    assert_eq!(night.wind_speed, Some(1.5));
    assert_eq!(night.wind_from_direction, Some(87.0));
}

#[test]
fn each_part_is_at_upstream_s_hour_with_its_label() {
    let rows = rows(PARTS, 4);
    assert_eq!(rows.len(), PartOfDay::ALL.len());
    for ((line, row), part) in rows.into_iter().zip(PartOfDay::ALL) {
        assert_eq!(
            part.hour(),
            number::<i8>(line, row[2]),
            "line {line} (util.ts:{})",
            row[0]
        );
        assert_eq!(Text::of(part.message()).to_string(), row[3], "line {line}");
    }
}

#[test]
fn today_keeps_only_the_parts_still_ahead() {
    let forecast = oslo();
    let afternoon = utc("2026-12-21T14:30:00Z");
    let week = days(&forecast, afternoon, &oslo_zone());
    let today = &week.days[0];
    assert_eq!(today.date, date("2026-12-21"));
    assert!(
        today.parts[0].is_some(),
        "the steps of the night are still held"
    );
    let later = Forecast {
        steps: forecast.steps.iter().skip(14).cloned().collect(),
        ..forecast
    };
    let week = days(&later, afternoon, &oslo_zone());
    let parts: Vec<bool> = week.days[0].parts.iter().map(Option::is_some).collect();
    assert_eq!(parts, [false, false, true, true]);
}

#[test]
fn days_split_in_the_place_s_zone_not_the_reader_s() {
    let forecast = oslo();
    let oslo_week = days(&forecast, forecast.fetched, &oslo_zone());
    let tokyo = TimeZone::get("Asia/Tokyo").expect("the tz database holds Tokyo");
    let tokyo_week = days(&forecast, forecast.fetched, &tokyo);
    assert_eq!(tokyo_week.days[0].date, date("2026-12-21"));
    assert_ne!(
        tokyo_week
            .days
            .iter()
            .map(|day| day.high)
            .collect::<Vec<_>>(),
        oslo_week
            .days
            .iter()
            .map(|day| day.high)
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_day_without_a_period_over_noon_takes_its_most_severe() {
    // Today from 14:00 UTC: no six-hour period covers noon; the hours ahead
    // are cloudy, then rain at 16:00, then fair.
    let start = utc("2026-12-21T14:00:00Z");
    let hour = |n: i64| instant(start.as_second() + n * 3600);
    let steps = vec![
        step(
            hour(0),
            4.0,
            vec![period(Length::OneHour, "cloudy", Some(0.0))],
        ),
        step(
            hour(1),
            4.0,
            vec![period(Length::OneHour, "cloudy", Some(0.0))],
        ),
        step(
            hour(2),
            3.0,
            vec![period(Length::OneHour, "rain", Some(1.2))],
        ),
        step(
            hour(3),
            3.0,
            vec![period(Length::OneHour, "fair_night", Some(0.0))],
        ),
    ];
    let week = days(&forecast(steps), start, &TimeZone::UTC);
    assert_eq!(week.days.len(), 1);
    assert_eq!(
        week.days[0].symbol.and_then(Symbol::condition),
        Some(Condition::Rain)
    );
    assert!(
        close(week.days[0].precipitation, 1.2),
        "the last step's own hour counts"
    );
}

#[test]
fn a_symbol_met_adds_is_the_least_severe_of_a_day() {
    // Today from 14:00 UTC, no period over noon: a new code, then clear
    // sky, then the new code again.
    let start = utc("2026-12-21T14:00:00Z");
    let hour = |n: i64| instant(start.as_second() + n * 3600);
    let made = |symbols: [&str; 3]| {
        let steps = symbols
            .iter()
            .zip(0..)
            .map(|(symbol, n)| {
                step(
                    hour(n),
                    4.0,
                    vec![period(Length::OneHour, symbol, Some(0.0))],
                )
            })
            .collect();
        days(&forecast(steps), start, &TimeZone::UTC)
    };
    let mixed = made(["sandstorm", "clearsky_night", "sandstorm_night"]);
    assert_eq!(
        mixed.days[0].symbol.map(Symbol::code),
        Some("clearsky_night".to_owned()),
        "any of MET's conditions stands for the day over a new code"
    );
    let unknown = made(["sandstorm", "dust", "sandstorm"]);
    let symbol = unknown.days[0].symbol.expect("a symbol");
    assert_eq!(
        (symbol.condition(), symbol.code(), symbol.icon().small()),
        (None, "sandstorm".to_owned(), "weather-overcast-small"),
        "of symbols as severe, the earliest"
    );
}

#[test]
fn a_day_s_symbol_is_the_period_around_its_noon() {
    let start = utc("2026-12-21T00:00:00Z");
    let at = |hours: i64| instant(start.as_second() + hours * 3600);
    let six = |time, symbol: &str| step(time, 1.0, vec![period(Length::SixHours, symbol, None)]);
    let steps = vec![
        six(at(0), "heavysnow"),
        six(at(6), "fair_day"),
        six(at(9), "cloudy"),
        six(at(12), "rain"),
        six(at(18), "clearsky_night"),
    ];
    let week = days(&forecast(steps), start, &TimeZone::UTC);
    assert_eq!(
        week.days[0].symbol.map(Symbol::code),
        Some("cloudy".to_owned()),
        "09:00 to 15:00 is centred on noon"
    );
    assert_eq!(week.days[0].precipitation, None, "MET said no amount");
}

#[test]
fn the_days_end_at_a_gap() {
    // Hourly days, the 23rd missing: the days end on the 22nd.
    let start = utc("2026-12-21T00:00:00Z").as_second();
    let steps: Vec<_> = (0..96)
        .filter(|hour| !(48..72).contains(hour))
        .map(|hour| {
            step(
                instant(start + hour * 3600),
                1.0,
                vec![period(Length::OneHour, "cloudy", None)],
            )
        })
        .collect();
    let week = days(&forecast(steps), instant(start), &TimeZone::UTC);
    let dates: Vec<Date> = week.days.iter().map(|day| day.date).collect();
    assert_eq!(dates, [date("2026-12-21"), date("2026-12-22")]);
}

/// Zones of the tz database: whole hours, half and quarter hours, both
/// hemispheres, with and without daylight saving time, and the date line.
const ZONES: [&str; 17] = [
    "Europe/London",
    "Atlantic/Reykjavik",
    "Europe/Berlin",
    "America/Chicago",
    "America/St_Johns",
    "America/Sao_Paulo",
    "America/Santiago",
    "Asia/Tehran",
    "Asia/Kolkata",
    "Asia/Kathmandu",
    "Asia/Dhaka",
    "Australia/Eucla",
    "Australia/Adelaide",
    "Pacific/Chatham",
    "Pacific/Auckland",
    "Pacific/Kiritimati",
    "Pacific/Pago_Pago",
];

/// Seconds in six hours.
const SIX_HOURS: i64 = 6 * 3600;

/// MET's six-hourly steps, at 00, 06, 12 and 18 UTC, over the `count`
/// local days of `zone` from `first`: from the last step at or before the
/// first day's midnight to the first at or after the midnight after the
/// last day. Each step has a six-hour period.
fn six_hourly(zone: &TimeZone, first: Date, count: i64) -> (Forecast, i64) {
    let midnight = |date: Date| {
        date.at(0, 0, 0, 0)
            .to_zoned_datetime(zone.clone())
            .expect("a midnight jiff places")
            .timestamp()
            .as_second()
    };
    let start = midnight(first);
    let after = first
        .checked_add(jiff::Span::new().days(count))
        .expect("a date");
    let end = midnight(after);
    let from = start.div_euclid(SIX_HOURS) * SIX_HOURS;
    let to = (end + SIX_HOURS - 1).div_euclid(SIX_HOURS) * SIX_HOURS;
    let steps = (from..=to)
        .step_by(usize::try_from(SIX_HOURS).expect("six hours"))
        .map(|time| {
            step(
                instant(time),
                1.0,
                vec![period(Length::SixHours, "cloudy", Some(0.0))],
            )
        })
        .collect();
    (forecast(steps), start)
}

#[test]
fn six_hourly_steps_make_every_day_in_london_and_kolkata() {
    // The review's cases: 22:00 in London and 02:00 in Kolkata lie four
    // hours from every step of their own date.
    for zone in [
        "Europe/London",
        "Asia/Kolkata",
        "Asia/Kathmandu",
        "Asia/Dhaka",
    ] {
        let zone = TimeZone::get(zone).expect("a zone of the tz database");
        let (forecast, start) = six_hourly(&zone, date("2026-12-22"), 8);
        let week = days(&forecast, instant(start), &zone);
        assert_eq!(week.days.len(), 8, "{zone:?}");
        assert!(
            week.days
                .iter()
                .all(|day| day.parts.iter().all(Option::is_some))
        );
    }
}

#[test]
fn a_day_of_23_and_one_of_25_hours_hold_their_hours() {
    let berlin = TimeZone::get("Europe/Berlin").expect("a zone of the tz database");
    // Each hour's temperature is the hours since the first, so a day's low
    // and high are its first and last hour.
    for (first, start, hours) in [
        ("2026-03-29", "2026-03-28T23:00:00Z", 23),
        ("2026-10-25", "2026-10-24T22:00:00Z", 25),
    ] {
        let start = utc(start).as_second();
        let steps: Vec<_> = (0..72)
            .map(|hour: i32| {
                step(
                    instant(start + i64::from(hour) * 3600),
                    f64::from(hour),
                    vec![period(Length::OneHour, "cloudy", Some(0.5))],
                )
            })
            .collect();
        let week = days(&forecast(steps), instant(start), &berlin);
        let day = &week.days[0];
        assert_eq!(day.date, date(first));
        assert_eq!((day.low, day.high), (0.0, f64::from(hours - 1)), "{first}");
        assert!(close(day.precipitation, 0.5 * f64::from(hours)), "{first}");
        assert_eq!(
            week.days[1].low,
            f64::from(hours),
            "{first}: the next day begins"
        );
        assert!(day.parts.iter().all(Option::is_some), "{first}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn six_hourly_steps_make_every_day_in_every_zone(
        zone in 0..ZONES.len(),
        offset in 0..365_i64,
        count in 1..14_i64,
    ) {
        let zone = TimeZone::get(ZONES[zone]).expect("a zone of the tz database");
        let first = date("2026-01-01")
            .checked_add(jiff::Span::new().days(offset))
            .expect("a date");
        let (forecast, start) = six_hourly(&zone, first, count);
        let week = days(&forecast, instant(start), &zone);
        let expected = usize::try_from(count).expect("a count").min(LIMIT);
        prop_assert_eq!(week.days.len(), expected, "{:?} from {}", zone, first);
        let mut date = first;
        for day in &week.days {
            prop_assert_eq!(day.date, date);
            date = date.tomorrow().expect("a date");
        }
    }
}

#[test]
fn no_steps_make_no_days() {
    let week = days(
        &forecast(Vec::new()),
        utc("2026-12-21T00:00:00Z"),
        &TimeZone::UTC,
    );
    assert_eq!(week.days.len(), 0);
    assert_eq!((week.lowest, week.highest), (None, None));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn days_partition_the_steps_from_today(
        gaps in proptest::collection::vec(prop_oneof![Just(1_i64), Just(6)], 1..120),
        offset in -12..=14_i32,
        delay in 0..48_i64,
    ) {
        let start = utc("2026-12-21T00:00:00Z");
        let mut time = start.as_second();
        let steps: Vec<_> = gaps
            .iter()
            .map(|gap| {
                let length = if *gap == 1 { Length::OneHour } else { Length::SixHours };
                let made = step(instant(time), 2.0, vec![period(length, "cloudy", Some(0.5))]);
                time += gap * 3600;
                made
            })
            .collect();
        let zone = TimeZone::fixed(jiff::tz::offset(i8::try_from(offset).expect("an hour")));
        let now = instant(start.as_second() + delay * 3600);
        let forecast = forecast(steps);
        let week = days(&forecast, now, &zone);
        prop_assert!(week.days.len() <= LIMIT);
        let today = now.to_zoned_datetime(zone.clone()).date();
        let mut previous: Option<Date> = None;
        for day in &week.days {
            prop_assert!(day.date >= today);
            prop_assert!(previous.is_none_or(|previous| day.date == previous.tomorrow().expect("a date")));
            prop_assert!(day.low <= day.high);
            previous = Some(day.date);
        }
        // Every step of a day shown is in exactly that day.
        for step in &forecast.steps {
            let local = step.time.to_zoned_datetime(zone.clone()).date();
            let holding = week.days.iter().filter(|day| day.date == local).count();
            prop_assert!(holding <= 1);
        }
    }
}
