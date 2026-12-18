// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings' records of alarms and timers (the porting specification,
//! section 2.4): every alarm and timer written reads back equal, and no
//! record, however it was made, panics the reader -- it is untrusted input
//! (rules R18.2), which upstream's `(int32) val` casts aborted on (F36).

use atomos_clocks_model::Timestamp;
use atomos_clocks_model::alarm::{Alarm, DURATIONS};
use atomos_clocks_model::record::{self, Error, Value};
use atomos_clocks_model::sound::Sound;
use atomos_clocks_model::timer::{MAXIMUM, Timer};
use atomos_clocks_model::weekdays::Weekdays;
use proptest::prelude::*;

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
        Just("duration".to_owned()),
        "[a-z_-]{0,12}",
    ]
}

proptest! {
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
    ) {
        let mut alarm = Alarm::new(id, hour, minute);
        alarm.name = name;
        alarm.days = Weekdays::from_iso_numbers(
            &(1..=7).filter(|day| bits & (1 << (day - 1)) != 0).collect::<Vec<i64>>(),
        ).unwrap_or_default();
        alarm.snooze_minutes = DURATIONS[snooze];
        alarm.ring_minutes = DURATIONS[ring];
        alarm.sound = Sound::ALL[sound];
        alarm.restore(ring_time.and_then(|second| Timestamp::from_second(second).ok()));
        prop_assert_eq!(record::alarm(&record::alarm_record(&alarm)).ok(), Some(alarm));
    }

    #[test]
    fn every_timer_written_reads_back_equal(duration in 1..=MAXIMUM, name in "\\PC{0,40}") {
        let timer = Timer::new(duration, name);
        prop_assert_eq!(record::timer(&record::timer_record(&timer)).ok(), Some(timer));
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
        if let Ok(timer) = record::timer(&record) {
            prop_assert!((1..=MAXIMUM).contains(&timer.duration));
            prop_assert_eq!(record::timer(&record::timer_record(&timer)).ok(), Some(timer));
        }
    }
}

#[test]
fn a_refused_record_says_which_key() {
    let refused = record::timer(&[
        ("duration".to_owned(), Value::Text("ten".to_owned())),
        ("name".to_owned(), Value::Text(String::new())),
    ]);
    assert_eq!(
        refused
            .as_ref()
            .err()
            .map(|error| atomos_journal::said(error))
            .as_deref(),
        Some("the duration of the record is of the type s, not i")
    );
    assert!(matches!(
        refused,
        Err(Error::WrongType {
            key: "duration",
            ..
        })
    ));
}
