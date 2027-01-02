// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarm service's schedule (decision 0138): every alarm and timer of a
//! person, what follows a reading of the clocks, and when to look again.
//!
//! The service (`atomos-clocks-alarms`) holds one [`Schedule`] and hands it
//! every command and every reading of the clocks; the schedule says what
//! happened -- an alarm began to ring, one was missed, a timer ended -- and
//! when anything happens next, on each clock:
//!
//! - an alarm's ring time is an instant of the wall clock: the next moment
//!   its wall-clock time comes in the zone, on a day it repeats on
//!   ([`Alarm::next_ring_time`]). The service watches it with a timer on
//!   `CLOCK_REALTIME` ([`Schedule::next_wall`]);
//! - a timer's end is an instant of the boot clock, which counts sleep and
//!   which no setting of the time moves ([`Schedule::next_boot`]);
//! - the machine is woken from sleep for the earliest of both, turned into
//!   the boot clock at the reading, a little early ([`Schedule::wake`]).
//!
//! Three things move what the wall clock means, and each is said to the
//! schedule as it happens:
//!
//! - **time passing**, while the machine runs or sleeps: [`Schedule::advance`].
//!   An alarm whose ring time passed rings, and one whose ringing would
//!   already have ended -- the machine slept through it unwoken -- is
//!   missed;
//! - **the zone changing**: [`Schedule::rezoned`]. An alarm waiting for its
//!   time is set for its wall-clock time in the new zone; one ringing or
//!   snoozed keeps its instant (F6);
//! - **the clock being set**: [`Schedule::wall_set`]. Its instants do not
//!   change -- seven tomorrow is the same instant whatever the clock says
//!   now -- but a clock set back brings an earlier occurrence of an alarm's
//!   time: a waiting alarm takes it. A clock set forward past an alarm's
//!   time is time passing for that alarm: it rings, or is missed.
//!
//! Daylight saving time needs nothing of its own: a wall-clock time in the
//! gap of a change forward rings the gap later, and one in the fold of a
//! change back at its first occurrence, once (jiff's `Compatible`, decision
//! 0107).

use std::time::Duration;

use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

use crate::alarm::{Alarm, State};
use crate::moment::Moment;
use crate::timer::{self, Timer};

/// The alarms a schedule holds at most: a bound on what a caller of the
/// service can make it keep (rules R4.6).
pub const ALARM_LIMIT: usize = 256;

/// The timers a schedule holds at most.
pub const TIMER_LIMIT: usize = 256;

/// How much earlier than a ring the machine is woken, so that it has
/// resumed when the ring is due (measurement 0127).
pub const WAKE_LEAD: Duration = Duration::from_secs(30);

/// A reading of the clocks: the moment on both, and the zone.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The moment.
    pub moment: Moment,
    /// The machine's zone.
    pub zone: TimeZone,
}

impl Reading {
    /// The wall clock's time in the zone.
    #[must_use]
    pub fn zoned(&self) -> ZonedDateTime {
        self.moment.wall.to_zoned_datetime(self.zone.clone())
    }
}

/// What a reading brought about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The alarm of this identifier began to ring.
    Rings(String),
    /// The alarm of this identifier was missed: it rang until its ringing
    /// ended, or its ringing ended while the machine slept.
    Missed(String),
    /// The timer of this identifier reached its end.
    Ended(String),
}

atomos_error::error! {
    /// A command the schedule refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No alarm or timer has the identifier.
        #[error("no alarm or timer is {id:?}")]
        Unknown {
            /// The identifier asked for, its first characters.
            id: String,
        },
        /// The alarm is not ringing: only a ringing alarm is stopped or
        /// snoozed, so a late answer -- a button pressed as its ringing
        /// ended -- moves no ring time.
        #[error("the alarm {id:?} is not ringing")]
        NotRinging {
            /// The alarm's identifier.
            id: String,
        },
        /// The schedule holds as many as it may.
        #[error("{kind} are kept at most {limit}")]
        Full {
            /// What is full: `alarms` or `timers`.
            kind: &'static str,
            /// How many it keeps.
            limit: usize,
        },
    }
}

/// Every alarm and timer of a person.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Schedule {
    /// The alarms, in the order they were added.
    alarms: Vec<Alarm>,
    /// The timers, in the order they were added.
    timers: Vec<Timer>,
}

impl Schedule {
    /// A schedule of these alarms and timers, the first [`ALARM_LIMIT`]
    /// and [`TIMER_LIMIT`] of each kept, and of several with one
    /// identifier the first.
    #[must_use]
    pub fn new(alarms: Vec<Alarm>, timers: Vec<Timer>) -> Self {
        let mut schedule = Self::default();
        for alarm in alarms {
            if schedule.alarms.len() < ALARM_LIMIT && schedule.alarm(&alarm.id).is_none() {
                schedule.alarms.push(alarm);
            }
        }
        for timer in timers {
            if schedule.timers.len() < TIMER_LIMIT && schedule.timer(&timer.id).is_none() {
                schedule.timers.push(timer);
            }
        }
        schedule
    }

    /// The alarms, in the order they were added.
    #[must_use]
    pub fn alarms(&self) -> &[Alarm] {
        &self.alarms
    }

    /// The timers, in the order they were added.
    #[must_use]
    pub fn timers(&self) -> &[Timer] {
        &self.timers
    }

    /// The alarm of an identifier.
    #[must_use]
    pub fn alarm(&self, id: &str) -> Option<&Alarm> {
        self.alarms.iter().find(|alarm| alarm.id == id)
    }

    /// The timer of an identifier.
    #[must_use]
    pub fn timer(&self, id: &str) -> Option<&Timer> {
        self.timers.iter().find(|timer| timer.id == id)
    }

    /// Whether nothing waits: no alarm is on and no timer runs. A service
    /// with such a schedule has nothing to ring and may end.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        !self.alarms.iter().any(Alarm::is_active)
            && !self
                .timers
                .iter()
                .any(|timer| timer.state() == timer::State::Running)
    }

    /// Sets an alarm, new or edited, from its settings: on, its ring time
    /// worked out anew at `now`, ready (`reset`). An edited alarm keeps its
    /// place.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] for a new alarm beyond [`ALARM_LIMIT`].
    pub fn set_alarm(&mut self, mut alarm: Alarm, now: &Reading) -> Result<(), Error> {
        alarm.reset(&now.zoned());
        if let Some(kept) = self.alarms.iter_mut().find(|kept| kept.id == alarm.id) {
            *kept = alarm;
            return Ok(());
        }
        if self.alarms.len() >= ALARM_LIMIT {
            return Err(Error::Full {
                kind: "alarms",
                limit: ALARM_LIMIT,
            });
        }
        self.alarms.push(alarm);
        Ok(())
    }

    /// Removes an alarm.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier.
    pub fn remove_alarm(&mut self, id: &str) -> Result<Alarm, Error> {
        let place = self
            .alarms
            .iter()
            .position(|alarm| alarm.id == id)
            .ok_or_else(|| unknown(id))?;
        Ok(self.alarms.remove(place))
    }

    /// Switches an alarm on or off at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier.
    pub fn set_alarm_active(&mut self, id: &str, active: bool, now: &Reading) -> Result<(), Error> {
        self.alarm_mut(id)?.set_active(active, &now.zoned());
        Ok(())
    }

    /// Stops a ringing alarm, answered: one that rings once is switched
    /// off, a repeating one set for its next day.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier,
    /// [`Error::NotRinging`] where it does not ring.
    pub fn stop_alarm(&mut self, id: &str, now: &Reading) -> Result<(), Error> {
        self.ringing_mut(id)?.stop(&now.zoned(), false);
        Ok(())
    }

    /// Snoozes a ringing alarm: it rings again its snooze minutes after
    /// its ring time.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier,
    /// [`Error::NotRinging`] where it does not ring.
    pub fn snooze_alarm(&mut self, id: &str) -> Result<(), Error> {
        self.ringing_mut(id)?.snooze();
        Ok(())
    }

    /// Sets a timer, new or edited: an edited one takes the new duration,
    /// title and colour, and keeps its place and its countdown.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] for a new timer beyond [`TIMER_LIMIT`].
    pub fn set_timer(&mut self, timer: Timer) -> Result<(), Error> {
        if let Some(kept) = self.timers.iter_mut().find(|kept| kept.id == timer.id) {
            kept.duration = timer.duration;
            kept.name = timer.name;
            kept.colour = timer.colour;
            return Ok(());
        }
        if self.timers.len() >= TIMER_LIMIT {
            return Err(Error::Full {
                kind: "timers",
                limit: TIMER_LIMIT,
            });
        }
        self.timers.push(timer);
        Ok(())
    }

    /// Removes a timer.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier.
    pub fn remove_timer(&mut self, id: &str) -> Result<Timer, Error> {
        let place = self
            .timers
            .iter()
            .position(|timer| timer.id == id)
            .ok_or_else(|| unknown(id))?;
        Ok(self.timers.remove(place))
    }

    /// Starts a timer at `now`, from its whole duration or where it was
    /// paused.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier.
    pub fn start_timer(&mut self, id: &str, now: &Reading) -> Result<(), Error> {
        self.timer_mut(id)?.start(now.moment.since_boot);
        Ok(())
    }

    /// Pauses a timer at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier.
    pub fn pause_timer(&mut self, id: &str, now: &Reading) -> Result<(), Error> {
        self.timer_mut(id)?.pause(now.moment.since_boot);
        Ok(())
    }

    /// Stops a timer, set to its whole duration again.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where none has the identifier.
    pub fn reset_timer(&mut self, id: &str) -> Result<(), Error> {
        self.timer_mut(id)?.reset();
        Ok(())
    }

    /// Time passed to `now`: every alarm whose ring time came rings, every
    /// one whose ringing ended is missed, every timer that reached its end
    /// ends; what happened, alarms first, each in the schedule's order.
    pub fn advance(&mut self, now: &Reading) -> Vec<Event> {
        let zoned = now.zoned();
        let mut events = Vec::new();
        for alarm in &mut self.alarms {
            // A tick rings an alarm or misses it -- a repeating one again, its
            // next day: nothing else.
            if alarm.tick(&zoned) {
                let id = alarm.id.clone();
                events.push(if alarm.state() == State::Ringing {
                    Event::Rings(id)
                } else {
                    Event::Missed(id)
                });
            }
        }
        for timer in &mut self.timers {
            if timer.ended(now.moment.since_boot) {
                timer.finish();
                events.push(Event::Ended(timer.id.clone()));
            }
        }
        events
    }

    /// The zone changed: every alarm waiting for its ring time is set for
    /// its wall-clock time in the new zone, `now`'s; one ringing or snoozed
    /// keeps its instant.
    pub fn rezoned(&mut self, now: &Reading) {
        let zoned = now.zoned();
        for alarm in &mut self.alarms {
            alarm.rezoned(&zoned);
        }
    }

    /// The clock was set: every alarm waiting for its ring time takes the
    /// next occurrence of its wall-clock time after `now` where that comes
    /// sooner than the ring time it had -- the clock was set back across
    /// it. One whose ring time the clock was set past is left for
    /// [`Schedule::advance`].
    pub fn wall_set(&mut self, now: &Reading) {
        let zoned = now.zoned();
        for alarm in &mut self.alarms {
            alarm.reached_sooner(&zoned);
        }
    }

    /// The next instant of the wall clock an alarm's state changes at: an
    /// alarm on begins to ring at its ring time, and a ringing one is
    /// missed once its ring minutes passed.
    #[must_use]
    pub fn next_wall(&self) -> Option<Timestamp> {
        self.alarms.iter().filter_map(Alarm::next_change).min()
    }

    /// The next instant of the boot clock a timer ends at.
    #[must_use]
    pub fn next_boot(&self) -> Option<Duration> {
        self.timers.iter().filter_map(Timer::deadline).min()
    }

    /// The instant of the boot clock to wake the machine at, read at
    /// `now`: the earliest ring still to come of an alarm -- waiting,
    /// snoozed, or a repeating one missed and set for its next day; its wall
    /// instant turned into the boot clock now -- or end of a timer,
    /// [`WAKE_LEAD`] before it, or the instant itself where that lead has
    /// begun; none where nothing waits, or what waits is due already.
    #[must_use]
    pub fn wake(&self, now: &Reading) -> Option<Duration> {
        let rings = self
            .alarms
            .iter()
            .filter(|alarm| alarm.state() != State::Ringing)
            .filter_map(Alarm::ring_time)
            .filter_map(|ring| {
                let until = Duration::try_from(ring.duration_since(now.moment.wall)).ok()?;
                Some(now.moment.since_boot.saturating_add(until))
            });
        let ends = self.timers.iter().filter_map(Timer::deadline);
        let due = rings
            .chain(ends)
            .filter(|due| *due > now.moment.since_boot)
            .min()?;
        let early = due.saturating_sub(WAKE_LEAD);
        Some(if early > now.moment.since_boot {
            early
        } else {
            due
        })
    }

    /// The alarm of an identifier, to change.
    fn alarm_mut(&mut self, id: &str) -> Result<&mut Alarm, Error> {
        self.alarms
            .iter_mut()
            .find(|alarm| alarm.id == id)
            .ok_or_else(|| unknown(id))
    }

    /// The alarm of an identifier, to stop or snooze: a ringing one.
    fn ringing_mut(&mut self, id: &str) -> Result<&mut Alarm, Error> {
        let alarm = self.alarm_mut(id)?;
        if alarm.state() == State::Ringing {
            Ok(alarm)
        } else {
            Err(Error::NotRinging {
                id: alarm.id.clone(),
            })
        }
    }

    /// The timer of an identifier, to change.
    fn timer_mut(&mut self, id: &str) -> Result<&mut Timer, Error> {
        self.timers
            .iter_mut()
            .find(|timer| timer.id == id)
            .ok_or_else(|| unknown(id))
    }
}

/// The error of an identifier no alarm or timer has.
fn unknown(id: &str) -> Error {
    Error::Unknown {
        id: id.chars().take(64).collect(),
    }
}
