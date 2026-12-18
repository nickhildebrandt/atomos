// SPDX-License-Identifier: GPL-3.0-or-later

//! An alarm over real zones: its next ring time row by row
//! (`src/alarm-item.vala:211-237`, the rows in
//! `tests/fixtures/alarm/next_ring.tsv`) in the gaps and folds of Berlin,
//! New York, Lord Howe Island's half hour and the Chatham Islands' +12:45;
//! its ringing across a change of daylight saving time; its schedule when
//! the zone changes (F6); its conflicts (F17); and, for any zone, instant
//! and days, a next ring time after now on a day it repeats on.

mod common;

use atomos_clocks_model::alarm::{Alarm, State};
use atomos_clocks_model::weekdays::Weekdays;
use atomos_clocks_model::{Timestamp, ZonedDateTime};
use jiff::tz::AmbiguousOffset;
use proptest::prelude::*;

use common::fixtures::{number, rows};
use common::moments::{instant, local, zone};

/// The rows of upstream's next ring time.
const NEXT_RING_ROWS: &str = include_str!("fixtures/alarm/next_ring.tsv");

/// The zones the properties run in.
const ZONES: [&str; 7] = [
    "UTC",
    "Europe/Berlin",
    "America/New_York",
    "Australia/Lord_Howe",
    "Pacific/Chatham",
    "Asia/Kathmandu",
    "America/Santiago",
];

/// An alarm at a time on days.
fn alarm_at(hour: u8, minute: u8, days: Weekdays) -> Alarm {
    let mut alarm = Alarm::new(atomos_clocks_model::alarm::new_id(), hour, minute);
    alarm.days = days;
    alarm
}

#[test]
fn every_row_rings_when_upstream_would() {
    let rows = rows(NEXT_RING_ROWS, 8);
    assert_eq!(rows.len(), 14);
    for (line, row) in rows {
        let days: Vec<i64> = if row[5] == "-" {
            Vec::new()
        } else {
            row[5].split(',').map(|day| number(line, day)).collect()
        };
        let days = Weekdays::from_iso_numbers(&days)
            .unwrap_or_else(|error| panic!("line {line}: {}", atomos_journal::said(&error)));
        let alarm = alarm_at(number(line, row[3]), number(line, row[4]), days);
        let now = local(row[1], row[2]);
        let next = alarm.next_ring_time(&now);
        assert_eq!(
            next.timestamp(),
            instant(row[6]),
            "line {line} (alarm-item.vala:{}): {}",
            row[0],
            row[7]
        );
        assert_eq!(
            next.time_zone(),
            now.time_zone(),
            "line {line}: in now's zone"
        );
    }
}

#[test]
fn an_alarm_rings_through_a_change_to_summer_time() {
    // 02:30 does not exist in Berlin on 2026-03-29: the alarm rings at
    // 03:30 summer time, rings for its five minutes, and is missed.
    let mut alarm = alarm_at(2, 30, Weekdays::NONE);
    alarm.set_active(true, &local("Europe/Berlin", "2026-03-28T22:00"));
    assert!(!alarm.tick(&local("Europe/Berlin", "2026-03-29T01:59")));
    assert!(alarm.tick(&local("Europe/Berlin", "2026-03-29T03:30")));
    assert_eq!(alarm.state(), State::Ringing);
    assert!(!alarm.tick(&local("Europe/Berlin", "2026-03-29T03:34")));
    assert!(alarm.tick(&local("Europe/Berlin", "2026-03-29T03:35")));
    assert_eq!(alarm.state(), State::Missed);
    assert!(!alarm.is_active());
}

#[test]
fn a_repeating_alarm_keeps_its_wall_clock_time_across_the_change() {
    let mut alarm = alarm_at(7, 0, Weekdays::EVERY_DAY);
    let saturday = local("Europe/Berlin", "2026-03-28T07:00");
    alarm.reset(&local("Europe/Berlin", "2026-03-28T06:00"));
    assert!(alarm.tick(&saturday));
    alarm.stop(&saturday, false);
    assert_eq!(
        alarm.ring_time(),
        Some(instant("2026-03-29T05:00:00Z")),
        "07:00 summer time on Sunday"
    );
}

#[test]
fn a_change_of_zone_moves_a_waiting_alarm_to_its_wall_clock_time() {
    // F6, issue 375: upstream rang at the old zone's 07:00.
    let mut alarm = alarm_at(7, 0, Weekdays::NONE);
    let berlin = local("Europe/Berlin", "2026-12-18T05:00");
    alarm.reset(&berlin);
    assert_eq!(alarm.ring_time(), Some(instant("2026-12-18T06:00:00Z")));
    let new_york = berlin.with_time_zone(zone("America/New_York"));
    alarm.rezoned(&new_york);
    assert_eq!(alarm.ring_time(), Some(instant("2026-12-18T12:00:00Z")));
    alarm.stop(&new_york, true);
    alarm.reset(&new_york);
    alarm.stop(&new_york, true);
    alarm.rezoned(&berlin);
    assert!(!alarm.is_active(), "an alarm that is off stays off");
    let mut ringing = alarm_at(7, 0, Weekdays::NONE);
    ringing.reset(&berlin);
    assert!(ringing.tick(&local("Europe/Berlin", "2026-12-18T07:00")));
    ringing.rezoned(&new_york);
    assert_eq!(
        ringing.ring_time(),
        Some(instant("2026-12-18T06:00:00Z")),
        "a ringing alarm keeps its instant"
    );
    let mut missed = alarm_at(7, 0, Weekdays::EVERY_DAY);
    missed.reset(&berlin);
    missed.tick(&local("Europe/Berlin", "2026-12-18T08:00"));
    assert_eq!(missed.state(), State::Missed);
    missed.rezoned(&new_york.with_time_zone(zone("Asia/Kathmandu")));
    assert_eq!(
        missed.ring_time(),
        Some(instant("2026-12-19T01:15:00Z")),
        "a missed alarm waits for its next day's time in the new zone"
    );
}

#[test]
fn only_alarms_of_one_minute_on_a_shared_day_conflict() {
    // F17, issue 367.
    let now = local("Europe/Berlin", "2026-12-18T05:00");
    let on = |hour, minute, days| {
        let mut alarm = alarm_at(hour, minute, days);
        alarm.reset(&now);
        alarm
    };
    let monday = Weekdays::NONE.with(jiff::civil::Weekday::Monday, true);
    assert!(on(7, 0, monday).conflicts(&on(7, 0, Weekdays::WORKDAYS)));
    assert!(!on(7, 0, monday).conflicts(&on(7, 0, Weekdays::WEEKEND)));
    assert!(on(7, 0, Weekdays::NONE).conflicts(&on(7, 0, Weekdays::WEEKEND)));
    assert!(!on(7, 0, Weekdays::NONE).conflicts(&on(7, 1, Weekdays::NONE)));
    let mut off = on(7, 0, Weekdays::NONE);
    off.set_active(false, &now);
    assert!(!off.conflicts(&on(7, 0, Weekdays::NONE)));
}

/// A zone of [`ZONES`] and an instant of 2026 or 2027 in it.
fn moment(zone_index: usize, second: i64) -> ZonedDateTime {
    Timestamp::from_second(second)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(zone(ZONES[zone_index]))
}

proptest! {
    #[test]
    fn the_next_ring_is_after_now_on_one_of_its_days(
        zone_index in 0..ZONES.len(),
        second in 1_767_225_600_i64..1_830_297_600,
        hour in 0_u8..24,
        minute in 0_u8..60,
        bits in 0_u8..128,
    ) {
        let days = Weekdays::from_iso_numbers(
            &(1..=7).filter(|day| bits & (1 << (day - 1)) != 0).collect::<Vec<i64>>(),
        ).unwrap_or_default();
        let alarm = alarm_at(hour, minute, days);
        let now = moment(zone_index, second);
        let next = alarm.next_ring_time(&now);
        prop_assert!(next.timestamp() > now.timestamp());
        prop_assert!(next.timestamp().duration_since(now.timestamp()).as_hours() <= 8 * 24 + 1);
        prop_assert!(days.is_empty() || days.contains(next.weekday()));
        if next.time() != alarm.time() {
            let wall = next.date().to_datetime(alarm.time());
            let ambiguous = next.time_zone().to_ambiguous_zoned_datetime(wall);
            prop_assert!(
                matches!(ambiguous.offset(), AmbiguousOffset::Gap { .. }),
                "{} at {} is no gap", wall, next.time_zone().iana_name().unwrap_or_default()
            );
        }
    }

    #[test]
    fn an_alarm_s_state_follows_its_ticks(
        zone_index in 0..ZONES.len(),
        second in 1_767_225_600_i64..1_830_297_600,
        steps in proptest::collection::vec((0_i64..4_000, 0_u8..4), 0..40),
    ) {
        let mut alarm = alarm_at(7, 0, Weekdays::WORKDAYS);
        let mut now = moment(zone_index, second);
        alarm.reset(&now);
        let mut at = second;
        for (forward, act) in steps {
            at += forward;
            now = moment(zone_index, at);
            match act {
                0 => alarm.snooze(),
                1 => alarm.stop(&now, false),
                2 => alarm.rezoned(&now),
                _ => {
                    let _ = alarm.tick(&now);
                }
            }
            prop_assert!(alarm.is_active(), "a repeating alarm stays on");
            if alarm.state() == State::Ringing {
                prop_assert!(alarm.ring_time().is_some_and(|ring| ring <= now.timestamp()));
            }
        }
    }
}
