// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarm service's schedule over real zones and a clock that moves
//! (decision 0138): a model of the service's loop, which reads the clocks
//! whenever the schedule says something happens next and hands every
//! reading back. Over a year in zones with daylight saving time -- whole
//! hours, Lord Howe Island's half hour, Santiago's change at midnight -- an
//! alarm rings once on every day it repeats on, at its wall-clock time or,
//! in a gap, the gap later; when the zone changes, the next ring is at the
//! alarm's time in the new zone; when the clock is set back, the next
//! occurrence of its time rings, and set forward past it, the alarm rings
//! late or is missed; the machine is woken at the lead before the earliest
//! ring or end, and never for what is due already.

mod common;

use std::time::Duration;

use atomos_clocks_model::alarm::{Alarm, State};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::schedule::{
    ALARM_LIMIT, Error, Event, Reading, Schedule, TIMER_LIMIT, WAKE_LEAD,
};
use atomos_clocks_model::timer::Timer;
use atomos_clocks_model::weekdays::Weekdays;
use atomos_clocks_model::{Timestamp, ZonedDateTime};
use atomos_label_colour::Colour;
use jiff::SignedDuration;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use proptest::prelude::*;

use common::alarms::alarm_at;
use common::identifiers::new_id;
use common::moments::{instant, zone};

/// An hour, the unit the tests move their clocks and spans by.
const HOUR: Duration = Duration::from_hours(1);

/// A second, the unit the tests move their clocks and spans by.
const SECOND: Duration = Duration::from_secs(1);

/// The boot the readings are of.
const BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

/// The zones the year runs in.
const ZONES: [&str; 7] = [
    "UTC",
    "Europe/Berlin",
    "America/New_York",
    "Australia/Lord_Howe",
    "Pacific/Chatham",
    "America/Santiago",
    "Asia/Tehran",
];

/// The service's view of time: a wall clock that may be set, a boot
/// clock that only goes forward, a zone that may change.
#[derive(Debug, Clone)]
struct Clocks {
    /// The wall clock's instant.
    wall: Timestamp,
    /// The time since boot.
    since_boot: Duration,
    /// The zone.
    zone: TimeZone,
}

impl Clocks {
    /// The clocks at an instant in a zone, some hours after boot.
    fn at(wall: Timestamp, zone_name: &str) -> Self {
        Self {
            wall,
            since_boot: 3_600 * SECOND,
            zone: zone(zone_name),
        }
    }

    /// The reading of them.
    fn reading(&self) -> Reading {
        Reading {
            moment: Moment {
                boot: BOOT.to_owned(),
                since_boot: self.since_boot,
                wall: self.wall,
            },
            zone: self.zone.clone(),
        }
    }

    /// Time passes: both clocks go on.
    fn pass(&mut self, span: Duration) {
        self.since_boot = self.since_boot.saturating_add(span);
        self.wall = self
            .wall
            .checked_add(SignedDuration::try_from(span).unwrap_or(SignedDuration::MAX))
            .unwrap_or(Timestamp::MAX);
    }

    /// The wall clock is set, by a signed span; the boot clock stays.
    fn set(&mut self, by: SignedDuration) {
        self.wall = self.wall.checked_add(by).unwrap_or(self.wall);
    }

    /// The wall clock's time in the zone.
    fn zoned(&self) -> ZonedDateTime {
        self.wall.to_zoned_datetime(self.zone.clone())
    }
}

/// The service's loop until `end`: it sleeps until the next instant the
/// schedule names on either clock, reads, and answers every ring at once;
/// every ring, with the wall-clock time it rang at.
fn run_until(schedule: &mut Schedule, clocks: &mut Clocks, end: Timestamp) -> Vec<ZonedDateTime> {
    let mut rang = Vec::new();
    loop {
        let reading = clocks.reading();
        let by_wall = schedule
            .next_wall()
            .and_then(|next| Duration::try_from(next.duration_since(clocks.wall)).ok());
        let by_boot = schedule
            .next_boot()
            .map(|next| next.saturating_sub(reading.moment.since_boot));
        let Some(sleep) = by_wall.into_iter().chain(by_boot).min() else {
            return rang;
        };
        if clocks
            .wall
            .checked_add(SignedDuration::try_from(sleep).unwrap_or(SignedDuration::MAX))
            .unwrap_or(Timestamp::MAX)
            > end
        {
            return rang;
        }
        clocks.pass(sleep);
        let reading = clocks.reading();
        for event in schedule.advance(&reading) {
            if let Event::Rings(id) = event {
                rang.push(clocks.zoned());
                schedule
                    .stop_alarm(&id, &reading)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
        }
    }
}

/// The instant a wall-clock time on a date rings at in a zone: the time,
/// or in a gap the gap later, in a fold its first occurrence.
fn expected(zone: &TimeZone, date: Date, hour: u8, minute: u8) -> Timestamp {
    let time = jiff::civil::time(
        i8::try_from(hour).unwrap_or_default(),
        i8::try_from(minute).unwrap_or_default(),
        0,
        0,
    );
    zone.to_ambiguous_zoned_datetime(date.to_datetime(time))
        .compatible()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .timestamp()
}

/// The weekdays of a mask's bits, Monday the lowest.
fn days_of(bits: u8) -> Weekdays {
    let numbers: Vec<i64> = (1..=7).filter(|day| bits & (1 << (day - 1)) != 0).collect();
    Weekdays::from_iso_numbers(&numbers).unwrap_or_default()
}

#[test]
fn a_daily_alarm_rings_once_a_day_through_a_year_of_daylight_saving_changes() {
    for zone_name in ZONES {
        for (hour, minute) in [(2, 30), (0, 0), (1, 59), (7, 0), (23, 45)] {
            let mut clocks = Clocks::at(instant("2026-01-01T12:00:00Z"), zone_name);
            let mut schedule = Schedule::default();
            schedule
                .set_alarm(
                    alarm_at(hour, minute, Weekdays::EVERY_DAY),
                    &clocks.reading(),
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let end = instant("2027-01-01T12:00:00Z");
            let rang = run_until(&mut schedule, &mut clocks, end);
            let start = instant("2026-01-01T12:00:00Z")
                .to_zoned_datetime(zone(zone_name))
                .date();
            let mut date = start;
            let mut wanted = Vec::new();
            while date <= end.to_zoned_datetime(zone(zone_name)).date() {
                let at = expected(&zone(zone_name), date, hour, minute);
                if at > instant("2026-01-01T12:00:00Z") && at <= end {
                    wanted.push(at);
                }
                date = date.tomorrow().unwrap_or(date);
            }
            wanted.sort();
            wanted.dedup();
            let got: Vec<Timestamp> = rang.iter().map(ZonedDateTime::timestamp).collect();
            assert_eq!(
                got, wanted,
                "{hour:02}:{minute:02} daily in {zone_name}: rang at {rang:?}"
            );
        }
    }
}

#[test]
fn an_alarm_in_the_gap_of_spring_rings_the_gap_later_and_in_the_fold_once() {
    // Berlin: 2026-03-29 02:00 becomes 03:00; 2026-10-25 03:00 becomes 02:00.
    let mut clocks = Clocks::at(instant("2026-03-28T12:00:00Z"), "Europe/Berlin");
    let mut schedule = Schedule::default();
    schedule
        .set_alarm(alarm_at(2, 30, Weekdays::EVERY_DAY), &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let rang = run_until(&mut schedule, &mut clocks, instant("2026-03-30T12:00:00Z"));
    let said: Vec<String> = rang
        .iter()
        .map(|at| at.strftime("%F %T %:z").to_string())
        .collect();
    assert_eq!(
        said,
        ["2026-03-29 03:30:00 +02:00", "2026-03-30 02:30:00 +02:00"]
    );

    let mut clocks = Clocks::at(instant("2026-10-24T12:00:00Z"), "Europe/Berlin");
    let mut schedule = Schedule::default();
    schedule
        .set_alarm(alarm_at(2, 30, Weekdays::EVERY_DAY), &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let rang = run_until(&mut schedule, &mut clocks, instant("2026-10-26T12:00:00Z"));
    let said: Vec<String> = rang
        .iter()
        .map(|at| at.strftime("%F %T %:z").to_string())
        .collect();
    assert_eq!(
        said,
        ["2026-10-25 02:30:00 +02:00", "2026-10-26 02:30:00 +01:00"],
        "the fold's 02:30 rings at its first occurrence, once"
    );
}

#[test]
fn a_change_of_zone_moves_a_waiting_alarm_and_not_a_ringing_one() {
    // 07:00 in Berlin; at 21:00 UTC the machine moves to New York.
    let mut clocks = Clocks::at(instant("2026-06-01T12:00:00Z"), "Europe/Berlin");
    let mut schedule = Schedule::default();
    let alarm = alarm_at(7, 0, Weekdays::EVERY_DAY);
    let id = alarm.id.clone();
    schedule
        .set_alarm(alarm, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-02T05:00:00Z"))
    );
    clocks.pass(9 * HOUR);
    clocks.zone = zone("America/New_York");
    schedule.rezoned(&clocks.reading());
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-02T11:00:00Z")),
        "07:00 in New York"
    );
    // Ringing at 07:00 New York, the zone changes back: it keeps ringing.
    clocks.wall = instant("2026-06-02T11:00:00Z");
    clocks.since_boot += 14 * HOUR;
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Rings(id.clone())]
    );
    clocks.zone = zone("Europe/Berlin");
    schedule.rezoned(&clocks.reading());
    assert_eq!(schedule.alarm(&id).map(Alarm::state), Some(State::Ringing));
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-02T11:00:00Z"))
    );
}

#[test]
fn a_clock_set_back_rings_the_alarm_again_and_set_forward_rings_it_late_or_misses_it() {
    let mut clocks = Clocks::at(instant("2026-06-01T04:00:00Z"), "UTC");
    let mut schedule = Schedule::default();
    let alarm = alarm_at(7, 0, Weekdays::EVERY_DAY);
    let id = alarm.id.clone();
    schedule
        .set_alarm(alarm, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Rang at 07:00 and answered; then the clock is set back to 06:00.
    let rang = run_until(&mut schedule, &mut clocks, instant("2026-06-01T08:00:00Z"));
    assert_eq!(rang.len(), 1);
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-02T07:00:00Z"))
    );
    clocks.set(SignedDuration::from_hours(-1));
    schedule.wall_set(&clocks.reading());
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-01T07:00:00Z")),
        "the wall clock says 07:00 comes again"
    );
    // Set forward a little past it: it rings, late.
    clocks.wall = instant("2026-06-01T06:59:50Z");
    schedule.wall_set(&clocks.reading());
    clocks.set(SignedDuration::try_from(20 * SECOND).unwrap_or_default());
    schedule.wall_set(&clocks.reading());
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-01T07:00:00Z")),
        "a clock set past the ring time leaves it"
    );
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Rings(id.clone())]
    );
    schedule
        .stop_alarm(&id, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Set forward a day and an hour, past its next ringing: it is missed,
    // and waits for the day after.
    clocks.set(SignedDuration::try_from(25 * HOUR).unwrap_or_default());
    schedule.wall_set(&clocks.reading());
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Missed(id.clone())]
    );
    assert_eq!(schedule.alarm(&id).map(Alarm::state), Some(State::Missed));
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-03T07:00:00Z"))
    );
    // Missed, it still wakes the machine for the day after.
    let reading = clocks.reading();
    let until =
        Duration::try_from(instant("2026-06-03T07:00:00Z").duration_since(reading.moment.wall))
            .unwrap_or_default();
    assert_eq!(
        schedule.wake(&reading),
        Some((reading.moment.since_boot + until).saturating_sub(WAKE_LEAD))
    );
    // A day asleep past it: missed again, said again, and set for the day
    // after that.
    clocks.pass(24 * HOUR);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Missed(id.clone())]
    );
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-04T07:00:00Z"))
    );
}

#[test]
fn only_a_ringing_alarm_is_stopped_or_snoozed() {
    let mut clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "UTC");
    let mut schedule = Schedule::default();
    let alarm = alarm_at(7, 0, Weekdays::NONE);
    let id = alarm.id.clone();
    schedule
        .set_alarm(alarm, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let not_ringing = Error::NotRinging { id: id.clone() };
    assert_eq!(
        not_ringing.to_string(),
        format!("the alarm {id:?} is not ringing")
    );
    let waiting = schedule.clone();
    assert_eq!(
        schedule.stop_alarm(&id, &clocks.reading()),
        Err(not_ringing.clone()),
        "a late Stop does not switch a waiting alarm off"
    );
    assert_eq!(schedule.snooze_alarm(&id), Err(not_ringing.clone()));
    assert_eq!(schedule, waiting, "nothing refused changed anything");
    clocks.pass(3_600 * SECOND);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Rings(id.clone())]
    );
    schedule
        .snooze_alarm(&id)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let snoozed = schedule.clone();
    assert_eq!(
        schedule.snooze_alarm(&id),
        Err(not_ringing),
        "a snoozed alarm is not snoozed further"
    );
    assert_eq!(schedule, snoozed);
}

#[test]
fn an_alarm_rings_until_its_minutes_pass_and_then_is_missed() {
    let mut clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "UTC");
    let mut schedule = Schedule::default();
    let mut alarm = alarm_at(7, 0, Weekdays::NONE);
    alarm.ring_minutes = 5;
    let id = alarm.id.clone();
    schedule
        .set_alarm(alarm, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(schedule.next_wall(), Some(instant("2026-06-01T07:00:00Z")));
    clocks.pass(3_600 * SECOND);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Rings(id.clone())]
    );
    assert_eq!(
        schedule.next_wall(),
        Some(instant("2026-06-01T07:05:00Z")),
        "its ringing ends"
    );
    assert_eq!(schedule.advance(&clocks.reading()), [], "it rings once");
    clocks.pass(300 * SECOND);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Missed(id.clone())]
    );
    assert!(schedule.is_idle(), "a one-time alarm missed is off");
    assert_eq!(schedule.next_wall(), None);
}

#[test]
fn a_snoozed_alarm_rings_again_after_its_snooze() {
    let mut clocks = Clocks::at(instant("2026-06-01T07:00:00Z"), "UTC");
    let mut schedule = Schedule::default();
    let mut alarm = alarm_at(7, 1, Weekdays::NONE);
    alarm.snooze_minutes = 10;
    let id = alarm.id.clone();
    schedule
        .set_alarm(alarm, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    clocks.pass(60 * SECOND);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Rings(id.clone())]
    );
    schedule
        .snooze_alarm(&id)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(schedule.next_wall(), Some(instant("2026-06-01T07:11:00Z")));
    assert_eq!(
        schedule.wake(&clocks.reading()),
        Some((clocks.since_boot + 600 * SECOND).saturating_sub(WAKE_LEAD))
    );
    clocks.pass(600 * SECOND);
    assert_eq!(schedule.advance(&clocks.reading()), [Event::Rings(id)]);
}

#[test]
fn the_machine_wakes_at_the_lead_before_the_earliest_ring_or_end() {
    let mut clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "UTC");
    let mut schedule = Schedule::default();
    assert_eq!(schedule.wake(&clocks.reading()), None, "nothing waits");
    let alarm = alarm_at(7, 0, Weekdays::NONE);
    schedule
        .set_alarm(alarm, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let hour = clocks.since_boot + 3_600 * SECOND;
    assert_eq!(
        schedule.wake(&clocks.reading()),
        Some(hour.saturating_sub(WAKE_LEAD))
    );
    // A timer ending sooner is woken for instead.
    let timer = Timer::new(new_id(), 600, String::new());
    let timer_id = timer.id.clone();
    schedule
        .set_timer(timer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    schedule
        .start_timer(&timer_id, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        schedule.wake(&clocks.reading()),
        Some((clocks.since_boot + 600 * SECOND).saturating_sub(WAKE_LEAD))
    );
    // Within the lead, the end itself.
    clocks.pass(590 * SECOND);
    assert_eq!(
        schedule.wake(&clocks.reading()),
        Some(clocks.since_boot + 10 * SECOND)
    );
    // The clock set an hour back: the alarm's ring is an hour further away
    // on the boot clock, which is what the wake is asked on.
    clocks.pass(10 * SECOND);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Ended(timer_id)]
    );
    let before = schedule.wake(&clocks.reading());
    clocks.set(SignedDuration::from_hours(-1));
    let after = schedule.wake(&clocks.reading());
    assert_eq!(
        after
            .zip(before)
            .map(|(after, before)| after.saturating_sub(before)),
        Some(3_600 * SECOND)
    );
}

#[test]
fn a_timer_ends_once_at_its_deadline_and_counts_the_time_slept() {
    let mut clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "UTC");
    let mut schedule = Schedule::default();
    let timer = Timer::new(new_id(), 90, "Tea".to_owned());
    let id = timer.id.clone();
    schedule
        .set_timer(timer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(schedule.is_idle(), "a stopped timer waits for nothing");
    schedule
        .start_timer(&id, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!schedule.is_idle());
    assert_eq!(schedule.next_boot(), Some(clocks.since_boot + 90 * SECOND));
    // The machine slept through it: the boot clock counted the sleep.
    clocks.pass(4_000 * SECOND);
    assert_eq!(
        schedule.advance(&clocks.reading()),
        [Event::Ended(id.clone())]
    );
    assert_eq!(schedule.advance(&clocks.reading()), [], "it ends once");
    assert_eq!(schedule.next_boot(), None);
    // Paused, it waits; edited, it keeps its countdown.
    schedule
        .start_timer(&id, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    clocks.pass(30 * SECOND);
    schedule
        .pause_timer(&id, &clocks.reading())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut edited = Timer::new(new_id(), 300, "Green tea".to_owned());
    edited.id = id.clone();
    edited.colour = Some(Colour::Green);
    schedule
        .set_timer(edited)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = schedule.timer(&id).cloned();
    assert_eq!(
        kept.as_ref().map(|timer| timer.name.as_str()),
        Some("Green tea")
    );
    assert_eq!(
        kept.as_ref().and_then(|timer| timer.colour),
        Some(Colour::Green)
    );
    assert_eq!(
        kept.map(|timer| timer.remaining(Duration::ZERO)),
        Some(60 * SECOND)
    );
    schedule
        .reset_timer(&id)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        schedule
            .timer(&id)
            .map(|timer| timer.remaining(Duration::ZERO)),
        Some(300 * SECOND)
    );
    assert!(schedule.remove_timer(&id).is_ok());
    assert_eq!(schedule.timers(), []);
}

#[test]
fn a_command_for_an_unknown_item_is_refused_and_the_schedule_is_bounded() {
    let clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "UTC");
    let reading = clocks.reading();
    let mut schedule = Schedule::default();
    let unknown = Error::Unknown {
        id: "nobody".to_owned(),
    };
    assert_eq!(schedule.remove_alarm("nobody").err(), Some(unknown.clone()));
    assert_eq!(
        schedule.set_alarm_active("nobody", true, &reading),
        Err(unknown.clone())
    );
    assert_eq!(
        schedule.stop_alarm("nobody", &reading),
        Err(unknown.clone())
    );
    assert_eq!(schedule.snooze_alarm("nobody"), Err(unknown.clone()));
    assert_eq!(schedule.remove_timer("nobody").err(), Some(unknown.clone()));
    assert_eq!(
        schedule.start_timer("nobody", &reading),
        Err(unknown.clone())
    );
    assert_eq!(
        schedule.pause_timer("nobody", &reading),
        Err(unknown.clone())
    );
    assert_eq!(schedule.reset_timer("nobody"), Err(unknown));
    let long = "x".repeat(500);
    assert_eq!(
        schedule.remove_alarm(&long).err(),
        Some(Error::Unknown { id: "x".repeat(64) }),
        "an identifier is repeated by its first characters"
    );
    for _ in 0..ALARM_LIMIT {
        assert!(
            schedule
                .set_alarm(alarm_at(7, 0, Weekdays::NONE), &reading)
                .is_ok()
        );
    }
    assert_eq!(
        schedule.set_alarm(alarm_at(7, 0, Weekdays::NONE), &reading),
        Err(Error::Full {
            kind: "alarms",
            limit: ALARM_LIMIT
        })
    );
    for _ in 0..TIMER_LIMIT {
        assert!(
            schedule
                .set_timer(Timer::new(new_id(), 60, String::new()))
                .is_ok()
        );
    }
    assert_eq!(
        schedule.set_timer(Timer::new(new_id(), 60, String::new())),
        Err(Error::Full {
            kind: "timers",
            limit: TIMER_LIMIT
        })
    );
    assert_eq!(
        atomos_error::said(&Error::Full {
            kind: "timers",
            limit: TIMER_LIMIT
        }),
        "timers are kept at most 256"
    );
    // Made from more than it keeps, and from two of one identifier.
    let alarms: Vec<Alarm> = schedule.alarms().to_vec();
    let mut doubled = alarms.clone();
    doubled.insert(1, alarms[0].clone());
    let timers: Vec<Timer> = schedule.timers().to_vec();
    let mut more = timers.clone();
    more.insert(1, timers[0].clone());
    more.push(Timer::new(new_id(), 60, String::new()));
    let made = Schedule::new(doubled, more);
    assert_eq!(made.alarms(), alarms.as_slice());
    assert_eq!(
        made.timers(),
        timers.as_slice(),
        "the first of one identifier, and no more than the limit"
    );
}

#[test]
fn an_alarm_switched_off_and_on_and_removed_is_said_in_the_schedule() {
    let clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "UTC");
    let reading = clocks.reading();
    let mut schedule = Schedule::default();
    let alarm = alarm_at(7, 0, Weekdays::NONE);
    let id = alarm.id.clone();
    schedule
        .set_alarm(alarm, &reading)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!schedule.is_idle());
    schedule
        .set_alarm_active(&id, false, &reading)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(schedule.is_idle());
    assert_eq!(schedule.wake(&reading), None);
    // Edited while off: on again, at its new time, in its place.
    let mut edited = alarm_at(8, 15, Weekdays::NONE);
    edited.id = id.clone();
    schedule
        .set_alarm(edited, &reading)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        schedule.alarm(&id).and_then(Alarm::ring_time),
        Some(instant("2026-06-01T08:15:00Z"))
    );
    assert_eq!(schedule.remove_alarm(&id).map(|alarm| alarm.hour), Ok(8));
    assert_eq!(schedule.alarms(), []);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_alarm_rings_on_its_days_at_its_time_in_any_zone(
        zone_at in 0..ZONES.len(),
        hour in 0_u8..24,
        minute in 0_u8..60,
        bits in 1_u8..128,
        start in 1_700_000_000_i64..1_900_000_000,
    ) {
        let zone_name = ZONES[zone_at];
        let begin = Timestamp::from_second(start).unwrap_or(Timestamp::UNIX_EPOCH);
        let mut clocks = Clocks::at(begin, zone_name);
        let mut schedule = Schedule::default();
        let days = days_of(bits);
        schedule
            .set_alarm(alarm_at(hour, minute, days), &clocks.reading())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let end = begin.checked_add(15 * 24 * HOUR).unwrap_or(begin);
        let rang = run_until(&mut schedule, &mut clocks, end);
        let zone = zone(zone_name);
        let mut wanted = Vec::new();
        let mut date = begin.to_zoned_datetime(zone.clone()).date();
        while date <= end.to_zoned_datetime(zone.clone()).date() {
            let at = expected(&zone, date, hour, minute);
            if days.contains(date.weekday()) && at > begin && at <= end {
                wanted.push(at);
            }
            date = date.tomorrow().unwrap_or(date);
        }
        wanted.sort();
        wanted.dedup();
        let got: Vec<Timestamp> = rang.iter().map(ZonedDateTime::timestamp).collect();
        prop_assert_eq!(got, wanted);
    }

    #[test]
    fn after_any_change_of_zone_the_next_ring_is_the_alarm_s_time_there(
        from in 0..ZONES.len(),
        to in 0..ZONES.len(),
        hour in 0_u8..24,
        minute in 0_u8..60,
        start in 1_700_000_000_i64..1_900_000_000,
        after in 0_u64..(48 * 3_600),
    ) {
        let begin = Timestamp::from_second(start).unwrap_or(Timestamp::UNIX_EPOCH);
        let mut clocks = Clocks::at(begin, ZONES[from]);
        let mut schedule = Schedule::default();
        let alarm = alarm_at(hour, minute, Weekdays::EVERY_DAY);
        let id = alarm.id.clone();
        schedule
            .set_alarm(alarm, &clocks.reading())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = run_until(
            &mut schedule,
            &mut clocks,
            begin.checked_add(jiff::SignedDuration::from_secs(i64::try_from(after).unwrap_or(0)))
                .unwrap_or(begin),
        );
        clocks.zone = zone(ZONES[to]);
        schedule.rezoned(&clocks.reading());
        let ring = schedule.alarm(&id).and_then(Alarm::ring_time);
        let zoned = clocks.zoned();
        let today = expected(&clocks.zone, zoned.date(), hour, minute);
        let tomorrow = expected(
            &clocks.zone,
            zoned.date().tomorrow().unwrap_or(zoned.date()),
            hour,
            minute,
        );
        let next = if today > clocks.wall { today } else { tomorrow };
        prop_assert_eq!(ring, Some(next));
    }

    #[test]
    fn after_the_clock_is_set_back_the_next_ring_is_the_first_of_its_time_after_it(
        hour in 0_u8..24,
        minute in 0_u8..60,
        start in 1_700_000_000_i64..1_900_000_000,
        back in 1_i64..(72 * 3_600),
        zone_at in 0..ZONES.len(),
    ) {
        let begin = Timestamp::from_second(start).unwrap_or(Timestamp::UNIX_EPOCH);
        let mut clocks = Clocks::at(begin, ZONES[zone_at]);
        let mut schedule = Schedule::default();
        let alarm = alarm_at(hour, minute, Weekdays::EVERY_DAY);
        let id = alarm.id.clone();
        schedule
            .set_alarm(alarm, &clocks.reading())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let before = schedule.alarm(&id).and_then(Alarm::ring_time);
        clocks.set(SignedDuration::from_secs(-back));
        schedule.wall_set(&clocks.reading());
        let ring = schedule.alarm(&id).and_then(Alarm::ring_time);
        let zoned = clocks.zoned();
        let today = expected(&clocks.zone, zoned.date(), hour, minute);
        let tomorrow = expected(
            &clocks.zone,
            zoned.date().tomorrow().unwrap_or(zoned.date()),
            hour,
            minute,
        );
        let next = if today > clocks.wall { today } else { tomorrow };
        prop_assert_eq!(ring, Some(next).min(before));
        prop_assert!(ring.is_some_and(|ring| ring > clocks.wall));
    }

    #[test]
    fn the_wake_is_never_after_what_it_is_for_nor_before_now(
        hour in 0_u8..24,
        minute in 0_u8..60,
        seconds in 1_u32..100_000,
        start in 1_700_000_000_i64..1_900_000_000,
        running in any::<bool>(),
    ) {
        let begin = Timestamp::from_second(start).unwrap_or(Timestamp::UNIX_EPOCH);
        let clocks = Clocks::at(begin, "Europe/Berlin");
        let reading = clocks.reading();
        let mut schedule = Schedule::default();
        let alarm = alarm_at(hour, minute, Weekdays::EVERY_DAY);
        let id = alarm.id.clone();
        schedule
            .set_alarm(alarm, &reading)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let timer = Timer::new(new_id(), seconds, String::new());
        let timer_id = timer.id.clone();
        schedule
            .set_timer(timer)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if running {
            schedule
                .start_timer(&timer_id, &reading)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let ring = schedule
            .alarm(&id)
            .and_then(Alarm::ring_time)
            .and_then(|ring| Duration::try_from(ring.duration_since(begin)).ok())
            .map(|until| reading.moment.since_boot + until);
        let end = schedule.next_boot();
        let due = ring.into_iter().chain(end).min();
        let wake = schedule.wake(&reading);
        prop_assert!(wake.is_some());
        prop_assert!(wake <= due);
        prop_assert!(wake.is_some_and(|wake| wake > reading.moment.since_boot));
        prop_assert!(due.zip(wake).is_some_and(|(due, wake)| wake <= due && due.saturating_sub(wake) <= WAKE_LEAD));
        prop_assert!(ring.is_some_and(|ring| ring.saturating_sub(reading.moment.since_boot) <= (7 * 24 + 1) * HOUR));
    }
}

#[test]
fn a_reading_says_the_wall_clock_in_its_zone() {
    let clocks = Clocks::at(instant("2026-06-01T06:00:00Z"), "Europe/Berlin");
    assert_eq!(
        clocks.reading().zoned().strftime("%F %T").to_string(),
        "2026-06-01 08:00:00"
    );
}
