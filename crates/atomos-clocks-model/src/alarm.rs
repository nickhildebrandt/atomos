// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-item.vala`, `src/alarm-row.vala`,
//! `src/alarm-setup-dialog.vala`; ported to Rust without GLib, due at its ring time, set again
//! when the zone changes, a conflict only for the same minute.
//!
//! An alarm and its state machine: `Alarm.Item` of
//! `src/alarm-item.vala:45-383`, the title its row shows
//! (`Alarm.Row.update`, `src/alarm-row.vala:76-118`) and the durations its
//! dialog offers (`src/alarm-setup-dialog.vala:41-46`).
//!
//! An alarm is a wall-clock time, the days it repeats on and its settings;
//! while it is on, its [`Schedule`] holds the instant it rings next and the
//! state it is in: ready, ringing, snoozing, or missed when it rang
//! unanswered. The program hands every change the wall clock, the current
//! instant in the current zone, and the alarm says what follows.
//!
//! Where it departs from upstream (the porting specification, section 9):
//!
//! - an alarm is due at its ring time, not only after it (F14: upstream's
//!   `now > ring_time` at the minute's tick rang a minute late), and its
//!   ringing ends once its minutes have passed, not a tick later;
//! - when the zone changes, an alarm that waits for its time is set again
//!   from its wall-clock time ([`Alarm::rezoned`], F6, issue 375);
//! - a second alarm conflicts only with one that would ring at the same
//!   minute on some day ([`Alarm::conflicts`], F17, issue 367);
//! - an alarm named "Alarm" is not taken for an unnamed one, upstream's
//!   compatibility with releases before 3.36: there is no compatibility
//!   before atomos 1.0.

use std::sync::atomic::{AtomicU64, Ordering};

use atomos_gettext::Message;
use atomos_palette::Accent;
use jiff::civil::{Date, Time};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

use crate::sound::Sound;
use crate::text::{
    FIFTEEN_MINUTES, FIVE_MINUTES, MISSED, MISSED_NAMED, ONE_MINUTE, SNOOZED, SNOOZED_NAMED,
    TEN_MINUTES, THIRTY_MINUTES, TWENTY_MINUTES, Text,
};
use crate::weekdays::Weekdays;

/// The minutes an alarm may ring for, or snooze for, as its dialog offers
/// them.
pub const DURATIONS: [u8; 6] = [1, 5, 10, 15, 20, 30];

/// A new alarm's snooze, in minutes (`snooze_minutes`'s default).
pub(crate) const SNOOZE_MINUTES: u8 = 10;

/// A new alarm's ringing, in minutes (`ring_minutes`'s default).
pub(crate) const RING_MINUTES: u8 = 5;

/// The label of one of [`DURATIONS`]; `None` for another number.
#[must_use]
pub fn duration_label(minutes: u8) -> Option<Message> {
    match minutes {
        1 => Some(ONE_MINUTE),
        5 => Some(FIVE_MINUTES),
        10 => Some(TEN_MINUTES),
        15 => Some(FIFTEEN_MINUTES),
        20 => Some(TWENTY_MINUTES),
        30 => Some(THIRTY_MINUTES),
        _ => None,
    }
}

/// Where an alarm is in its ringing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    /// It waits for its ring time, or is off.
    #[default]
    Ready,
    /// It rings now.
    Ringing,
    /// It was snoozed, and rings again at its ring time.
    Snoozing,
    /// It rang unanswered until its ringing ended.
    Missed,
}

impl State {
    /// Every state, in the order an alarm goes through them.
    pub const ALL: [Self; 4] = [Self::Ready, Self::Ringing, Self::Snoozing, Self::Missed];

    /// The word a record keeps the state by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Ringing => "ringing",
            Self::Snoozing => "snoozing",
            Self::Missed => "missed",
        }
    }

    /// The state of a word; none for a word no state has.
    #[must_use]
    pub(crate) fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// When an alarm rings next, and where it is in its ringing: kept by the
/// alarm's methods alone, so that an alarm that is off is always ready.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Schedule {
    /// The instant it rings next; `None` while it is off.
    ring_time: Option<Timestamp>,
    /// Where it is in its ringing.
    state: State,
}

/// An alarm: its settings, all public, and its schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    /// The identifier that tells it from every other alarm, 32 hexadecimal
    /// digits ([`Identifiers`]).
    pub id: String,
    /// Its name, possibly empty.
    pub name: String,
    /// The hour of the day it rings at, 0 to 23.
    pub hour: u8,
    /// The minute of the hour it rings at, 0 to 59.
    pub minute: u8,
    /// The days it repeats on; none for an alarm that rings once.
    pub days: Weekdays,
    /// How long a snooze lasts, in minutes, one of [`DURATIONS`].
    pub snooze_minutes: u8,
    /// How long it rings before it counts as missed, in minutes, one of
    /// [`DURATIONS`].
    pub ring_minutes: u8,
    /// What it rings with.
    pub sound: Sound,
    /// The colour of its name, if a person gave it one.
    pub colour: Option<Accent>,
    /// When it rings next, and its state.
    pub schedule: Schedule,
}

impl Alarm {
    /// An alarm at a time -- an hour beyond 23 or a minute beyond 59 taken
    /// as the last -- unnamed, ringing once, off, with upstream's defaults:
    /// a snooze of ten minutes, five of ringing, and the sound `toys`.
    #[must_use]
    pub fn new(id: String, hour: u8, minute: u8) -> Self {
        Self {
            id,
            name: String::new(),
            hour: hour.min(23),
            minute: minute.min(59),
            days: Weekdays::NONE,
            snooze_minutes: SNOOZE_MINUTES,
            ring_minutes: RING_MINUTES,
            sound: Sound::default(),
            colour: None,
            schedule: Schedule::default(),
        }
    }

    /// The wall-clock time it rings at.
    #[must_use]
    pub fn time(&self) -> Time {
        let part = |value: u8, last: u8| i8::try_from(value.min(last)).unwrap_or_default();
        jiff::civil::time(part(self.hour, 23), part(self.minute, 59), 0, 0)
    }

    /// The instant it rings next; `None` while it is off.
    #[must_use]
    pub fn ring_time(&self) -> Option<Timestamp> {
        self.schedule.ring_time
    }

    /// Where it is in its ringing.
    #[must_use]
    pub fn state(&self) -> State {
        self.schedule.state
    }

    /// Whether it is on.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.schedule.ring_time.is_some()
    }

    /// The first moment after `now` at its wall-clock time, in `now`'s
    /// zone, on a day it repeats on, or on any day for an alarm without
    /// days. A wall-clock time a change to daylight saving time skips is
    /// moved forward by the gap, and one a change back repeats is its
    /// first occurrence (jiff's `Disambiguation::Compatible`, as GLib's
    /// `GDateTime` resolves them). At the end of the time jiff counts, where
    /// no such moment exists, `now`.
    #[must_use]
    pub fn next_ring_time(&self, now: &ZonedDateTime) -> ZonedDateTime {
        let time = self.time();
        let mut date = now.date();
        // A week and a day: the day after today's time has passed, and
        // every weekday after it.
        for _ in 0..=8 {
            if let Some(candidate) = wall(date, time, now.time_zone())
                && candidate.timestamp() > now.timestamp()
                && (self.days.is_empty() || self.days.contains(date.weekday()))
            {
                return candidate;
            }
            match date.tomorrow() {
                Ok(next) => date = next,
                Err(_) => break,
            }
        }
        now.clone()
    }

    /// Switches it on, ready for its next ring time, or off; an alarm
    /// already so is left as it is (`active`'s setter).
    pub fn set_active(&mut self, active: bool, now: &ZonedDateTime) {
        if active {
            self.switch_on(now);
        } else if self.is_active() {
            self.schedule = Schedule {
                ring_time: None,
                state: State::Ready,
            };
        }
    }

    /// Switches it on, ready for its next ring time, and says when it
    /// rings; an alarm already on is left as it is.
    pub fn switch_on(&mut self, now: &ZonedDateTime) -> Timestamp {
        if let Some(ring_time) = self.schedule.ring_time {
            return ring_time;
        }
        let ring_time = self.next_ring_time(now).timestamp();
        self.schedule = Schedule {
            ring_time: Some(ring_time),
            state: State::Ready,
        };
        ring_time
    }

    /// After an edit: on, its ring time worked out anew, ready (`reset`);
    /// says when it rings.
    pub fn reset(&mut self, now: &ZonedDateTime) -> Timestamp {
        let ring_time = self.next_ring_time(now).timestamp();
        self.schedule = Schedule {
            ring_time: Some(ring_time),
            state: State::Ready,
        };
        ring_time
    }

    /// Snoozed: it rings again its snooze minutes after its ring time, which
    /// it says. An alarm that is off stays off, and says none.
    pub fn snooze(&mut self) -> Option<Timestamp> {
        let ring_time = later(self.schedule.ring_time?, self.snooze_minutes);
        self.schedule = Schedule {
            ring_time: Some(ring_time),
            state: State::Snoozing,
        };
        Some(ring_time)
    }

    /// Stopped, answered or `missed`: an alarm that rings once is switched
    /// off, a repeating one set for its next day; ready, or missed.
    pub fn stop(&mut self, now: &ZonedDateTime, missed: bool) {
        self.schedule = Schedule {
            ring_time: (!self.days.is_empty()).then(|| self.next_ring_time(now).timestamp()),
            state: if missed { State::Missed } else { State::Ready },
        };
    }

    /// The state at `now`: an alarm that is on rings from its ring time
    /// on, and counts as missed once its ring minutes have passed. Whether
    /// its state or its ring time changed: a repeating alarm missed again
    /// stays missed, set for its next day.
    pub fn tick(&mut self, now: &ZonedDateTime) -> bool {
        let Some(ring_time) = self.schedule.ring_time else {
            return false;
        };
        let before = self.schedule.clone();
        let at = now.timestamp();
        if at >= later(ring_time, self.ring_minutes) {
            self.stop(now, true);
        } else if before.state != State::Ringing && at >= ring_time {
            self.schedule.state = State::Ringing;
        }
        self.schedule != before
    }

    /// The zone changed: an alarm that waits for its ring time, ready or
    /// missed, is set for its wall-clock time in the new zone, `now`'s; one
    /// that rings or snoozes keeps its instant (F6).
    pub fn rezoned(&mut self, now: &ZonedDateTime) {
        if self.is_active() && matches!(self.schedule.state, State::Ready | State::Missed) {
            self.schedule.ring_time = Some(self.next_ring_time(now).timestamp());
        }
    }

    /// The clock was set: an alarm that waits for its ring time, ready or
    /// missed, takes the next occurrence of its wall-clock time after
    /// `now` where that is sooner than its ring time -- the clock was set
    /// back across it; a ring time the clock was set past stays, for
    /// [`Alarm::tick`] to ring or miss.
    pub(crate) fn reached_sooner(&mut self, now: &ZonedDateTime) {
        if let Some(ring_time) = self.schedule.ring_time
            && matches!(self.schedule.state, State::Ready | State::Missed)
        {
            let sooner = self.next_ring_time(now).timestamp();
            if sooner < ring_time {
                self.schedule.ring_time = Some(sooner);
            }
        }
    }

    /// The next instant its state changes at, while it is on: it begins to
    /// ring at its ring time, and ringing, it is missed once its ring
    /// minutes passed.
    #[must_use]
    pub(crate) fn next_change(&self) -> Option<Timestamp> {
        let ring_time = self.schedule.ring_time?;
        Some(match self.schedule.state {
            State::Ringing => later(ring_time, self.ring_minutes),
            State::Ready | State::Snoozing | State::Missed => ring_time,
        })
    }

    /// Whether the two would ring at the same minute on some day: both on,
    /// at one time, on days that overlap, an alarm without days counting as
    /// one of every day (F17).
    #[must_use]
    pub fn conflicts(&self, other: &Alarm) -> bool {
        let days = |alarm: &Alarm| {
            if alarm.days.is_empty() {
                Weekdays::EVERY_DAY
            } else {
                alarm.days
            }
        };
        self.is_active()
            && other.is_active()
            && self.time() == other.time()
            && days(self).overlaps(days(other))
    }

    /// The ring time and state a record holds: on with a ring time, off
    /// without. An alarm that is off is ready, or missed -- a one-time alarm
    /// switched off as it rang unanswered ([`Alarm::stop`]); one that rings
    /// or is snoozed has a ring time, and without one is taken as ready.
    pub fn restore(&mut self, ring_time: Option<Timestamp>, state: State) {
        self.schedule = Schedule {
            ring_time,
            state: match (ring_time, state) {
                (None, State::Ringing | State::Snoozing) => State::Ready,
                (_, state) => state,
            },
        };
    }
}

/// The instant a wall-clock time on a date is in a zone, a time in a gap
/// or a fold resolved as `Compatible`; `None` beyond the times jiff counts.
fn wall(date: Date, time: Time, zone: &TimeZone) -> Option<ZonedDateTime> {
    zone.to_ambiguous_zoned_datetime(date.to_datetime(time))
        .compatible()
        .ok()
}

/// An instant some minutes later, the last instant jiff counts at most.
fn later(at: Timestamp, minutes: u8) -> Timestamp {
    at.saturating_add(SignedDuration::from_mins(i64::from(minutes)))
        .unwrap_or(Timestamp::MAX)
}

/// The title of an alarm's row, as `Alarm.Row.update` writes it: its name,
/// with the time it is snoozed until (`ring_time_text`, written by the
/// program in the desktop's clock format) or that it was missed; `None`
/// where there is nothing to show -- an unnamed alarm that is neither.
#[must_use]
pub fn row_title(alarm: &Alarm, ring_time_text: &str) -> Option<Text> {
    let name = (!alarm.name.is_empty()).then(|| Text::Literal(alarm.name.clone()));
    let time = Text::Literal(ring_time_text.to_owned());
    match (alarm.state(), name) {
        (State::Snoozing, Some(name)) => Some(Text::with(SNOOZED_NAMED, vec![name, time])),
        (State::Snoozing, None) => Some(Text::with(SNOOZED, vec![time])),
        (State::Missed, Some(name)) => Some(Text::with(MISSED_NAMED, vec![name])),
        (State::Missed, None) => Some(Text::of(MISSED)),
        (State::Ready | State::Ringing, name) => name,
    }
}

/// The identifiers a program gives the alarms, timers and stopwatches it
/// makes: 128 bits as 32 lowercase hexadecimal digits, as upstream's
/// `GLib.DBus.generate_guid` gave them.
///
/// A key of 128 bits is drawn once from the kernel's randomness
/// (`atomos_syscall_process::random`), and each identifier is the key with
/// the count of those made before it added: the count makes every
/// identifier of the program its own, and the key makes two programs'
/// unlikely to meet. An identifier tells one item from another and guards
/// nothing, so it need not be unpredictable, only unique among a person's
/// -- the reason no cryptographic generator is asked (decision 0074) --
/// and the kernel is asked once, where the program starts, so that making
/// an item never fails.
#[derive(Debug)]
pub struct Identifiers {
    /// The key drawn.
    key: u128,
    /// How many identifiers were made of it so far.
    made: AtomicU64,
}

/// The kernel's randomness, which the identifiers' key is drawn from,
/// could not be drawn.
#[derive(Debug, thiserror::Error)]
#[error("the kernel's randomness could not be drawn for the identifiers")]
pub struct Error(#[source] atomos_syscall_process::Errno);

impl Identifiers {
    /// Identifiers of a key drawn from the kernel's randomness.
    ///
    /// # Errors
    ///
    /// [`Error`], with what the kernel answered.
    pub fn drawn() -> Result<Self, Error> {
        let mut key = [0_u8; 16];
        atomos_syscall_process::random::fill(&mut key).map_err(Error)?;
        Ok(Self {
            key: u128::from_ne_bytes(key),
            made: AtomicU64::new(0),
        })
    }

    /// A new identifier, never made before by these identifiers.
    #[must_use]
    pub fn new_id(&self) -> String {
        // Ordering: Relaxed -- a count that only makes each identifier of the key its own; the
        // read-modify-write alone yields distinct values, and nothing is published through it.
        let made = self.made.fetch_add(1, Ordering::Relaxed);
        format!("{:032x}", self.key.wrapping_add(u128::from(made)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use jiff::civil::{Weekday, time};
    use jiff::tz::TimeZone;
    use jiff::{Timestamp, ZonedDateTime};

    use super::{Alarm, DURATIONS, Error, Identifiers, State, duration_label, later, row_title};
    use crate::weekdays::Weekdays;

    /// A new identifier for the crate's tests, of identifiers drawn once.
    pub(crate) fn new_id() -> String {
        static IDENTIFIERS: std::sync::LazyLock<Identifiers> =
            std::sync::LazyLock::new(|| Identifiers::drawn().expect("the kernel's randomness"));
        IDENTIFIERS.new_id()
    }

    /// A moment in UTC, from its RFC 3339 text.
    fn utc(text: &str) -> ZonedDateTime {
        let instant: Timestamp = text
            .parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)));
        instant.to_zoned_datetime(TimeZone::UTC)
    }

    #[test]
    fn every_duration_has_its_label() {
        for minutes in DURATIONS {
            let label = duration_label(minutes).map(|message| message.identifier);
            assert!(
                label.is_some_and(|label| label.starts_with(&minutes.to_string())),
                "{minutes}: {label:?}"
            );
        }
        assert_eq!(duration_label(2), None);
    }

    #[test]
    fn a_new_alarm_is_off_and_ready() {
        let alarm = Alarm::new("a".to_owned(), 30, 70);
        assert_eq!((alarm.hour, alarm.minute), (23, 59));
        assert_eq!(alarm.time(), time(23, 59, 0, 0));
        assert!(!alarm.is_active());
        assert_eq!(alarm.state(), State::Ready);
        assert_eq!(alarm.ring_time(), None);
    }

    #[test]
    fn an_hour_set_out_of_range_reads_as_the_last() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        alarm.hour = 99;
        alarm.minute = 99;
        assert_eq!(alarm.time(), time(23, 59, 0, 0));
    }

    #[test]
    fn a_one_time_alarm_rings_today_or_tomorrow() {
        let alarm = Alarm::new("a".to_owned(), 7, 0);
        let now = utc("2026-12-18T06:00:00Z");
        assert_eq!(
            alarm.next_ring_time(&now).timestamp().to_string(),
            "2026-12-18T07:00:00Z"
        );
        let now = utc("2026-12-18T07:00:00Z");
        assert_eq!(
            alarm.next_ring_time(&now).timestamp().to_string(),
            "2026-12-19T07:00:00Z",
            "the very minute has passed"
        );
    }

    #[test]
    fn a_repeating_alarm_rings_on_its_next_day() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        alarm.days = Weekdays::NONE.with(Weekday::Monday, true);
        let now = utc("2026-12-18T06:00:00Z");
        assert_eq!(
            alarm.next_ring_time(&now).timestamp().to_string(),
            "2026-12-21T07:00:00Z"
        );
    }

    #[test]
    fn at_the_end_of_time_the_next_ring_is_now() {
        let alarm = Alarm::new("a".to_owned(), 23, 0);
        let now = utc("9999-12-30T21:00:00Z");
        assert_eq!(alarm.next_ring_time(&now), now);
        assert_eq!(later(Timestamp::MAX, 5), Timestamp::MAX);
    }

    #[test]
    fn an_alarm_rings_snoozes_and_is_missed() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        let evening = utc("2026-12-17T20:00:00Z");
        assert!(!alarm.tick(&evening), "an alarm that is off does nothing");
        alarm.set_active(true, &evening);
        let ring_time = alarm.ring_time();
        alarm.set_active(true, &evening);
        assert_eq!(alarm.ring_time(), ring_time, "an alarm on is left as it is");
        assert_eq!(
            Some(alarm.switch_on(&utc("2026-12-18T09:00:00Z"))),
            ring_time,
            "switched on again, it says the ring time it has"
        );
        assert!(alarm.is_active());
        assert!(!alarm.tick(&utc("2026-12-18T06:59:59Z")));
        assert!(alarm.tick(&utc("2026-12-18T07:00:00Z")), "due at its time");
        assert_eq!(alarm.state(), State::Ringing);
        assert!(!alarm.tick(&utc("2026-12-18T07:01:00Z")));
        let snoozed = alarm.snooze();
        assert_eq!(alarm.state(), State::Snoozing);
        assert_eq!(
            snoozed.map(|instant| instant.to_string()),
            Some("2026-12-18T07:10:00Z".to_owned())
        );
        assert_eq!(alarm.ring_time(), snoozed);
        assert!(alarm.tick(&utc("2026-12-18T07:10:00Z")));
        assert!(
            alarm.tick(&utc("2026-12-18T07:15:00Z")),
            "its five minutes passed"
        );
        assert_eq!(alarm.state(), State::Missed);
        assert!(!alarm.is_active(), "an alarm that rings once is off");
        assert_eq!(alarm.snooze(), None);
        assert!(!alarm.is_active(), "an alarm that is off is not snoozed");
    }

    #[test]
    fn a_stopped_repeating_alarm_waits_for_its_next_day() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        alarm.days = Weekdays::EVERY_DAY;
        let morning = utc("2026-12-18T07:00:30Z");
        assert_eq!(
            alarm.reset(&utc("2026-12-18T06:00:00Z")).to_string(),
            "2026-12-18T07:00:00Z"
        );
        assert!(alarm.tick(&morning));
        alarm.stop(&morning, false);
        assert_eq!(alarm.state(), State::Ready);
        assert_eq!(
            alarm.ring_time().map(|instant| instant.to_string()),
            Some("2026-12-19T07:00:00Z".to_owned())
        );
        alarm.set_active(false, &morning);
        assert!(!alarm.is_active());
        alarm.set_active(false, &morning);
        assert!(!alarm.is_active(), "an alarm off is left as it is");
    }

    #[test]
    fn a_repeating_alarm_missed_again_is_set_for_its_next_day() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        alarm.days = Weekdays::EVERY_DAY;
        alarm.reset(&utc("2026-12-18T06:00:00Z"));
        assert!(alarm.tick(&utc("2026-12-18T08:00:00Z")), "missed");
        assert_eq!(alarm.state(), State::Missed);
        assert!(
            alarm.tick(&utc("2026-12-19T08:00:00Z")),
            "missed again, its ring time moved"
        );
        assert_eq!(alarm.state(), State::Missed);
        assert_eq!(
            alarm.ring_time().map(|instant| instant.to_string()),
            Some("2026-12-20T07:00:00Z".to_owned())
        );
        assert!(!alarm.tick(&utc("2026-12-19T09:00:00Z")), "nothing to move");
    }

    #[test]
    fn a_change_of_zone_moves_a_waiting_alarm_alone() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        let now = utc("2026-12-18T06:00:00Z");
        alarm.reset(&now);
        let elsewhere = now.with_time_zone(TimeZone::fixed(jiff::tz::offset(-5)));
        alarm.rezoned(&elsewhere);
        assert_eq!(
            alarm.ring_time().map(|instant| instant.to_string()),
            Some("2026-12-18T12:00:00Z".to_owned())
        );
        alarm.snooze();
        alarm.rezoned(&now);
        assert_eq!(
            alarm.ring_time().map(|instant| instant.to_string()),
            Some("2026-12-18T12:10:00Z".to_owned()),
            "a snoozed alarm keeps its instant"
        );
    }

    #[test]
    fn alarms_conflict_at_one_minute_on_a_shared_day() {
        let now = utc("2026-12-18T06:00:00Z");
        let mut monday = Alarm::new("a".to_owned(), 7, 0);
        monday.days = Weekdays::NONE.with(Weekday::Monday, true);
        let mut weekend = Alarm::new("b".to_owned(), 7, 0);
        weekend.days = Weekdays::WEEKEND;
        let mut once = Alarm::new("c".to_owned(), 7, 0);
        assert!(!monday.conflicts(&once), "both off");
        monday.reset(&now);
        weekend.reset(&now);
        once.reset(&now);
        assert!(!monday.conflicts(&weekend));
        assert!(monday.conflicts(&once), "once counts as every day");
        assert!(once.conflicts(&weekend));
        let later_one = Alarm::new("d".to_owned(), 7, 1);
        assert!(!once.conflicts(&later_one));
    }

    #[test]
    fn a_restored_alarm_keeps_its_state_and_one_that_is_off_is_ready() {
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        let instant: Timestamp = Timestamp::from_second(0).unwrap_or(Timestamp::UNIX_EPOCH);
        for state in State::ALL {
            alarm.restore(Some(instant), state);
            assert_eq!(alarm.ring_time(), Some(instant));
            assert_eq!(alarm.state(), state);
            alarm.restore(None, state);
            let off = if state == State::Missed {
                State::Missed
            } else {
                State::Ready
            };
            assert_eq!(alarm.state(), off, "an alarm that is off");
            assert!(!alarm.is_active());
        }
    }

    #[test]
    fn every_state_is_read_back_from_its_word_and_no_other_word_is() {
        for state in State::ALL {
            assert_eq!(State::of_word(state.word()), Some(state));
        }
        assert_eq!(State::of_word("rang"), None);
        assert_eq!(State::of_word("Ready"), None);
    }

    #[test]
    fn a_row_shows_the_name_the_snooze_and_the_miss() {
        let now = utc("2026-12-18T06:00:00Z");
        let mut alarm = Alarm::new("a".to_owned(), 7, 0);
        let title = |alarm: &Alarm| row_title(alarm, "07:10").map(|text| text.to_string());
        assert_eq!(title(&alarm), None);
        alarm.name = "Work".to_owned();
        assert_eq!(title(&alarm).as_deref(), Some("Work"));
        alarm.reset(&now);
        alarm.snooze();
        assert_eq!(title(&alarm).as_deref(), Some("Work: Snoozed until 07:10"));
        alarm.name.clear();
        assert_eq!(title(&alarm).as_deref(), Some("Snoozed until 07:10"));
        alarm.stop(&now, true);
        assert_eq!(title(&alarm).as_deref(), Some("Alarm was missed"));
        alarm.name = "Work".to_owned();
        assert_eq!(title(&alarm).as_deref(), Some("Alarm Work was missed"));
    }

    /// An identifier is 32 lowercase hexadecimal digits; every one these
    /// identifiers make is new, and two programs' identifiers are drawn
    /// apart; a refused draw is said with the kernel's answer beneath.
    #[test]
    fn identifiers_are_32_hexadecimal_digits_and_unique() {
        let identifiers = Identifiers::drawn().expect("the kernel's randomness");
        let made: Vec<String> = (0..64).map(|_| identifiers.new_id()).collect();
        for identifier in &made {
            assert_eq!(identifier.len(), 32);
            assert!(
                identifier
                    .chars()
                    .all(|digit| digit.is_ascii_digit() || ('a'..='f').contains(&digit))
            );
        }
        let unique: std::collections::BTreeSet<&String> = made.iter().collect();
        assert_eq!(unique.len(), made.len());
        let other = Identifiers::drawn().expect("the kernel's randomness");
        assert_ne!(other.new_id(), made[0]);
        assert_eq!(
            atomos_error::said(&Error(atomos_syscall_process::Errno::NOSYS)),
            format!(
                "the kernel's randomness could not be drawn for the identifiers: {}",
                std::io::Error::from(atomos_syscall_process::Errno::NOSYS)
            )
        );
    }
}
