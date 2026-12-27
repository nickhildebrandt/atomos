// SPDX-License-Identifier: GPL-3.0-or-later

//! The records of alarms, timers and stopwatches (the porting
//! specification, section 2.4): every alarm, timer and stopwatch written
//! reads back equal, to the nanosecond, and no record, however it was
//! made, panics the reader -- it is untrusted input (rules R18.2), which
//! upstream's `(int32) val` casts aborted on (F36).

use std::time::Duration;

use atomos_clocks_model::Timestamp;
use atomos_clocks_model::alarm::{self, Alarm, DURATIONS};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::{self, Error, Value};
use atomos_clocks_model::sound::Sound;
use atomos_clocks_model::stopwatch::{Kept, LAP_LIMIT, Named, State};
use atomos_clocks_model::timer::{self, MAXIMUM, Timer};
use atomos_clocks_model::weekdays::Weekdays;
use atomos_label_colour::Colour;
use proptest::prelude::*;

/// An hour, the unit the tests move their clocks and spans by.
const HOUR: Duration = Duration::from_hours(1);

/// Any value a record may hold.
fn value() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<String>().prop_map(Value::Text),
        any::<i64>().prop_map(Value::Integer),
        proptest::collection::vec(any::<i64>(), 0..9).prop_map(Value::Integers),
        "[a-z(){}]{0,6}".prop_map(Value::Other),
    ]
}

/// A key of the port's records, or another.
fn key() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("id".to_owned()),
        Just("name".to_owned()),
        Just("hour".to_owned()),
        Just("minute".to_owned()),
        Just("days".to_owned()),
        Just("ring-time".to_owned()),
        Just("snooze-minutes".to_owned()),
        Just("ring-minutes".to_owned()),
        Just("sound".to_owned()),
        Just("colour".to_owned()),
        Just("duration".to_owned()),
        Just("state".to_owned()),
        Just("counted".to_owned()),
        Just("started-boot".to_owned()),
        Just("started".to_owned()),
        Just("started-wall".to_owned()),
        Just("laps".to_owned()),
        Just("remaining".to_owned()),
        Just("ends-boot".to_owned()),
        Just("ends".to_owned()),
        Just("ends-wall".to_owned()),
        "[a-z_-]{0,12}",
    ]
}

/// The moment the timers are written and read at.
fn now() -> Moment {
    Moment {
        boot: "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b".to_owned(),
        since_boot: 24 * HOUR,
        wall: Timestamp::from_second(1_767_225_600).unwrap_or(Timestamp::UNIX_EPOCH),
    }
}

/// No colour, or any colour of the palette.
fn colour() -> impl Strategy<Value = Option<Colour>> {
    proptest::option::of(proptest::sample::select(Colour::ALL.to_vec()))
}

/// Any stopwatch a person keeps.
fn named() -> impl Strategy<Value = Named> {
    (
        "[0-9a-f]{32}",
        "\\PC{0,40}",
        0..State::ALL.len(),
        any::<u64>(),
        "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        any::<u64>(),
        (
            Timestamp::MIN.as_second()..Timestamp::MAX.as_second(),
            0_i32..1_000_000_000,
        ),
        proptest::collection::vec(any::<u64>(), 0..9),
        colour(),
    )
        .prop_map(
            |(id, name, state, counted, boot, since_boot, (second, nanosecond), laps, colour)| {
                let state = State::ALL[state];
                let nanoseconds = |value: u64| Duration::from_nanos(value >> 1);
                let laps: Vec<Duration> =
                    laps.into_iter().map(|lap| nanoseconds(lap >> 8)).collect();
                let total = laps.iter().sum::<Duration>();
                let (counted, laps) = match state {
                    State::Reset => (Duration::ZERO, Vec::new()),
                    State::Running => (nanoseconds(counted), laps),
                    State::Stopped => (total + nanoseconds(counted >> 8), laps),
                };
                let started = (state == State::Running).then(|| Moment {
                    boot,
                    since_boot: nanoseconds(since_boot),
                    wall: Timestamp::new(second, nanosecond).unwrap_or(Timestamp::UNIX_EPOCH),
                });
                Named {
                    id,
                    name,
                    colour,
                    kept: Kept {
                        state,
                        counted,
                        started,
                        laps,
                    },
                }
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_alarm_written_reads_back_equal(
        id in "[0-9a-f]{32}",
        name in "\\PC{0,40}",
        hour in 0_u8..24,
        minute in 0_u8..60,
        bits in 0_u8..128,
        snooze in 0..DURATIONS.len(),
        ring in 0..DURATIONS.len(),
        sound in 0..Sound::ALL.len(),
        ring_time in proptest::option::of(Timestamp::MIN.as_second()..Timestamp::MAX.as_second()),
        state in 0..alarm::State::ALL.len(),
        colour in colour(),
    ) {
        let mut alarm = Alarm::new(id, hour, minute);
        alarm.name = name;
        alarm.colour = colour;
        alarm.days = Weekdays::from_iso_numbers(
            &(1..=7).filter(|day| bits & (1 << (day - 1)) != 0).collect::<Vec<i64>>(),
        ).unwrap_or_default();
        alarm.snooze_minutes = DURATIONS[snooze];
        alarm.ring_minutes = DURATIONS[ring];
        alarm.sound = Sound::ALL[sound];
        alarm.restore(
            ring_time.and_then(|second| Timestamp::from_second(second).ok()),
            alarm::State::ALL[state],
        );
        prop_assert_eq!(record::alarm(&record::alarm_record(&alarm)).ok(), Some(alarm));
    }

    #[test]
    fn every_timer_written_reads_back_equal(
        id in "[0-9a-f]{32}",
        duration in 1..=MAXIMUM,
        name in "\\PC{0,40}",
        state in 0..timer::State::ALL.len(),
        started in 0_u64..172_800_000_000_000,
        ran in any::<u64>(),
        colour in colour(),
    ) {
        let mut written = Timer::new(id, duration, name);
        written.colour = colour;
        let started = Duration::from_nanos(started);
        match timer::State::ALL[state] {
            timer::State::Stopped => {}
            timer::State::Running => written.start(started),
            timer::State::Paused => {
                written.start(started);
                written.pause(started + Duration::from_nanos(ran % 172_800_000_000_000));
            }
        }
        let now = now();
        prop_assert_eq!(
            record::timer(&record::timer_record(&written, &now), &now).ok(),
            Some(written)
        );
    }

    #[test]
    fn every_stopwatch_written_reads_back_equal(named in named()) {
        prop_assert_eq!(record::stopwatch(&record::stopwatch_record(&named)).ok(), Some(named));
    }

    #[test]
    fn every_running_timer_kept_across_a_restart_reads_back_equal(
        duration in 1..=MAXIMUM,
        ends_second in Timestamp::MIN.as_second()..Timestamp::MAX.as_second(),
        ends in any::<i64>(),
    ) {
        // Kept in another boot, its end anywhere on the wall clock: what
        // reads writes back and reads again equal, and what is refused is
        // refused for lying beyond the record's nanoseconds.
        let record = vec![
            ("id".to_owned(), Value::Text("0123456789abcdef0123456789abcdef".to_owned())),
            ("duration".to_owned(), Value::Integer(i64::from(duration))),
            ("name".to_owned(), Value::Text(String::new())),
            ("state".to_owned(), Value::Text("running".to_owned())),
            ("ends-boot".to_owned(), Value::Text("00000000-1111-2222-3333-444444444444".to_owned())),
            ("ends".to_owned(), Value::Integer(ends.saturating_abs())),
            (
                "ends-wall".to_owned(),
                Value::Text(
                    Timestamp::from_second(ends_second)
                        .unwrap_or(Timestamp::UNIX_EPOCH)
                        .to_string(),
                ),
            ),
        ];
        let now = now();
        match record::timer(&record, &now) {
            Ok(timer) => prop_assert_eq!(
                record::timer(&record::timer_record(&timer, &now), &now).ok(),
                Some(timer)
            ),
            Err(error) => prop_assert!(
                matches!(error, Error::Unrepresentable { key: "ends-wall" }),
                "refused for {}",
                atomos_error::said(&error)
            ),
        }
    }

    #[test]
    fn no_record_panics_the_reader(
        record in proptest::collection::vec((key(), value()), 0..14),
    ) {
        if let Ok(alarm) = record::alarm(&record) {
            prop_assert!(alarm.hour < 24 && alarm.minute < 60);
            prop_assert!(DURATIONS.contains(&alarm.snooze_minutes));
            prop_assert_eq!(record::alarm(&record::alarm_record(&alarm)).ok(), Some(alarm));
        }
        let now = now();
        if let Ok(timer) = record::timer(&record, &now) {
            prop_assert!((1..=MAXIMUM).contains(&timer.duration));
            prop_assert_eq!(
                record::timer(&record::timer_record(&timer, &now), &now).ok(),
                Some(timer)
            );
        }
        if let Ok(named) = record::stopwatch(&record) {
            prop_assert!(named.kept.laps.len() <= LAP_LIMIT);
            prop_assert_eq!(named.kept.started.is_some(), named.kept.state == State::Running);
            prop_assert_eq!(record::stopwatch(&record::stopwatch_record(&named)).ok(), Some(named));
        }
    }
}

#[test]
fn a_refused_record_says_which_key() {
    let refused = record::timer(
        &[
            (
                "id".to_owned(),
                Value::Text("0123456789abcdef0123456789abcdef".to_owned()),
            ),
            ("duration".to_owned(), Value::Text("ten".to_owned())),
            ("name".to_owned(), Value::Text(String::new())),
        ],
        &now(),
    );
    assert_eq!(
        refused
            .as_ref()
            .err()
            .map(|error| atomos_error::said(error))
            .as_deref(),
        Some("the duration of the record is of the type s, not x")
    );
    assert!(matches!(
        refused,
        Err(Error::WrongType {
            key: "duration",
            ..
        })
    ));
}
