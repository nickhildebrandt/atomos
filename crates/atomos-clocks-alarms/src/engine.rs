// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-item.vala`, `src/timer-item.vala`; ported to Rust, the
//! notifications and the ringing taken out of the app, the schedule, the file and the wake
//! around them atomos's own.
//!
//! What the service does, apart from the bus it does it on: it holds a
//! person's schedule, keeps it in its file, arms the clocks for the next
//! instant anything changes, asks the broker for the wake the schedule
//! needs, rings the bell and says what rang in a notification (decision
//! 0138).
//!
//! Everything starts from one of three places: the start, on what the file
//! kept; the clocks firing -- an instant came, the time was set, the zone
//! changed -- or a command of the interface. Each ends in `settled`: what
//! came is rung and said, the schedule is kept and said to its clients
//! whole where it changed, the clocks and the wake are set again, and the
//! service is held while anything is pending or rings or a paused timer
//! stands in the shell's top bar, so that it exits only when idle.
//!
//! What lies outside -- the notifications, the signal to the clients, the
//! hold on the application -- is reached through [`Outside`], so that a
//! test drives the engine on fixed clocks and a silent bell and reads what
//! it did.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use atomos_clocks_interface::interface::{Call, Refusal};
use atomos_clocks_interface::messages::{ALARM, SNOOZE, STOP, TIME_IS_UP, TIMER_FINISHED};
use atomos_clocks_interface::records;
use atomos_clocks_model::alarm::State;
use atomos_clocks_model::record::{self, Record};
use atomos_clocks_model::schedule::{self, Event, Reading, Schedule};
use atomos_clocks_model::sound::TIMER_SOUND;
use atomos_error::said;
use atomos_journal::message::clocks_alarms::{
    ALARMS_BELL_SILENT, ALARMS_CLOCKS_REFUSED, ALARMS_KEPT_LEFT_OUT, ALARMS_SCHEDULE_NOT_WRITTEN,
    ALARMS_ZONE_CHANGED,
};
use atomos_journal::{Journal, Priority};

use crate::bell::{self, Bell};
use crate::clocks::{Clocks, Fired};
use crate::live;
use crate::wake::Waker;
use crate::{messages, store};

/// The identifier of the notification of a timer that ended, one for all
/// timers, as Clocks had it.
pub const TIMER_NOTIFICATION: &str = "timer-is-up";

/// The application's action that stops an alarm, by its identifier.
pub const STOP_ACTION: &str = "stop-alarm";

/// The application's action that snoozes an alarm, by its identifier.
pub const SNOOZE_ACTION: &str = "snooze-alarm";

/// How long after the clocks could not be read as they fired they are read
/// again: a reading that failed -- the boot's identity, say, unread for want
/// of a descriptor -- is no reason for an alarm to wait for the next
/// command.
pub const REREAD: Duration = Duration::from_secs(5);

/// The identifier of an alarm's notification.
#[must_use]
pub fn alarm_notification(id: &str) -> String {
    format!("alarm-{id}")
}

/// What lies outside the engine.
pub trait Outside {
    /// Shows `notification` as `id`, in place of the one shown as `id`.
    fn notify(&self, id: &str, notification: &gio::Notification);
    /// Shows the notification of an alarm that rings as `id`, in place of
    /// the one shown as `id`: one the person answers, with Stop or Snooze.
    fn rings(&self, id: &str, notification: &gio::Notification);
    /// Withdraws the notification shown as `id`.
    fn withdraw(&self, id: &str);
    /// Says every alarm and every timer to the clients, whole.
    fn changed(&self, alarms: &glib::Variant, timers: &glib::Variant);
    /// Whether the service is to be held: something pending or ringing.
    fn hold(&self, held: bool);
}

/// What the bell rings for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Rung {
    /// An alarm, by its identifier.
    Alarm(String),
    /// A timer that ended.
    Timer,
}

impl Rung {
    /// How long its ring fades in: an alarm's [`ALARM_FADE`], a timer's
    /// not at all -- a timer's end is heard at once.
    fn fade(&self) -> Option<Duration> {
        match self {
            Self::Alarm(_) => Some(ALARM_FADE),
            Self::Timer => None,
        }
    }
}

/// How long an alarm's sound takes to rise from its floor to full: the
/// owner asked for a gently fading-in alarm (2026-12-22), as Android's
/// clock offers its "gradually increase volume" up to a minute and iOS's
/// does not at all; half a minute wakes gently and is full within the five
/// minutes an alarm rings by default, so that one who sleeps deeply is not
/// left to a quiet bell.
pub const ALARM_FADE: Duration = Duration::from_secs(30);

/// A person's alarms and timers, kept and rung.
pub struct Engine {
    /// The alarms and timers.
    schedule: RefCell<Schedule>,
    /// The clocks.
    clocks: Clocks,
    /// The bell.
    bell: Rc<Bell>,
    /// The wake's broker, where the machine has one.
    waker: Option<Rc<Waker>>,
    /// The file the schedule is kept in; none keeps it nowhere.
    file: Option<PathBuf>,
    /// What lies outside.
    outside: Box<dyn Outside>,
    /// What the bell rings for, while it rings.
    rung: RefCell<Option<Rung>>,
    /// The alarms whose notification is shown, by their identifiers.
    shown: RefCell<std::collections::BTreeSet<String>>,
    /// Whether the service is held.
    held: Cell<bool>,
    /// Whether the clocks are to be read again, [`REREAD`] after a reading
    /// failed.
    rereading: Cell<bool>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Engine")
            .field("schedule", &self.schedule)
            .field("clocks", &self.clocks)
            .field("file", &self.file)
            .field("rung", &self.rung)
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// The engine of the schedule kept in `file` -- an empty one where
    /// there is none, or it is not in its normal form, and is written anew
    /// -- on `clocks`, ringing `bell`, asking `waker` for the wake, reaching
    /// `outside`; started on what the file kept.
    ///
    /// # Errors
    ///
    /// [`Error::Kept`] where the file is there but cannot be read, and
    /// [`Error::Clocks`] where the clocks cannot be read to read it at: the
    /// engine does not start, rather than write an empty schedule over the
    /// one kept.
    pub fn started(
        clocks: Clocks,
        bell: Rc<Bell>,
        waker: Option<Rc<Waker>>,
        file: Option<PathBuf>,
        outside: Box<dyn Outside>,
    ) -> Result<Rc<Self>, Error> {
        let schedule = match file.as_deref() {
            Some(path) => kept(path, &clocks)?,
            None => Schedule::default(),
        };
        let engine = Rc::new(Self {
            schedule: RefCell::new(schedule),
            clocks,
            bell,
            waker,
            file,
            outside,
            rung: RefCell::new(None),
            shown: RefCell::new(std::collections::BTreeSet::new()),
            held: Cell::new(false),
            rereading: Cell::new(false),
        });
        engine.clocks.connect(glib::clone!(
            #[weak]
            engine,
            move |fired| engine.fired(fired)
        ));
        engine.bell.connect_silenced(glib::clone!(
            #[weak]
            engine,
            move || {
                engine.rung.replace(None);
                engine.hold();
            }
        ));
        engine.resumed();
        Ok(engine)
    }

    /// Started on what the file kept: what came while the service did not
    /// run is rung or missed by the instants kept; then every alarm still
    /// waiting is set for its wall-clock time in the zone and on the clock
    /// of now, which may have changed meanwhile; and an alarm the file says
    /// rings -- the service ended while it rang -- is said again, with its
    /// buttons, and rung.
    fn resumed(self: &Rc<Self>) {
        let Some(now) = self.reading() else {
            self.reread();
            return;
        };
        let (events, changed) = {
            let mut schedule = self.schedule.borrow_mut();
            let before = schedule.clone();
            let mut events = schedule.advance(&now);
            schedule.rezoned(&now);
            schedule.wall_set(&now);
            // One ringing and not shown yet -- after a start, all of them.
            for alarm in schedule.alarms() {
                let rings = Event::Rings(alarm.id.clone());
                if alarm.state() == State::Ringing
                    && !events.contains(&rings)
                    && !self.shown.borrow().contains(&alarm.id)
                {
                    events.push(rings);
                }
            }
            let changed = *schedule != before;
            (events, changed)
        };
        self.settled(&now, &events, changed);
    }

    /// The schedule as it is.
    #[must_use]
    pub fn schedule(&self) -> Schedule {
        self.schedule.borrow().clone()
    }

    /// Whether the bell rings.
    #[must_use]
    pub fn is_ringing(&self) -> bool {
        self.bell.is_ringing()
    }

    /// The clocks the engine reads.
    #[must_use]
    pub fn clocks(&self) -> &Clocks {
        &self.clocks
    }

    /// Carries out a command of the interface: what it answers, or why it
    /// was refused. `Get` answers the alarms' records and the timers' and
    /// changes nothing; every other command that is carried out settles the
    /// engine.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] and what it says: a record that is not an alarm or
    /// a timer, an identifier no alarm or timer has, an alarm to stop or
    /// snooze that is not ringing, a schedule that is full -- or clocks
    /// that cannot be read, which every command needs, said as an unknown
    /// failure.
    pub fn call(&self, call: Call) -> Result<Option<glib::Variant>, (Refusal, String)> {
        let now = self
            .reading()
            .ok_or_else(|| (Refusal::Failed, "the clocks could not be read".to_owned()))?;
        let refused = |error: schedule::Error| {
            let refusal = match error {
                schedule::Error::Unknown { .. } => Refusal::Unknown,
                schedule::Error::NotRinging { .. } => Refusal::NotRinging,
                schedule::Error::Full { .. } => Refusal::Full,
            };
            (refusal, error.to_string())
        };
        let malformed = |error: record::Error| (Refusal::Malformed, atomos_error::said(&error));
        {
            let mut schedule = self.schedule.borrow_mut();
            match call {
                Call::Get => {
                    let (alarms, timers) = records(&schedule, &now);
                    return Ok(Some(glib::Variant::tuple_from_iter([alarms, timers])));
                }
                Call::SetAlarm(kept) => {
                    let alarm = record::alarm(&kept).map_err(malformed)?;
                    schedule.set_alarm(alarm, &now).map_err(refused)?;
                }
                Call::RemoveAlarm(id) => {
                    schedule.remove_alarm(&id).map(drop).map_err(refused)?;
                }
                Call::SetAlarmActive(id, active) => {
                    schedule
                        .set_alarm_active(&id, active, &now)
                        .map_err(refused)?;
                }
                Call::StopAlarm(id) => schedule.stop_alarm(&id, &now).map_err(refused)?,
                Call::SnoozeAlarm(id) => schedule.snooze_alarm(&id).map_err(refused)?,
                Call::SetTimer(kept) => {
                    let timer = record::timer(&kept, &now.moment).map_err(malformed)?;
                    schedule.set_timer(timer).map_err(refused)?;
                }
                Call::RemoveTimer(id) => {
                    schedule.remove_timer(&id).map(drop).map_err(refused)?;
                }
                Call::StartTimer(id) => schedule.start_timer(&id, &now).map_err(refused)?,
                Call::PauseTimer(id) => schedule.pause_timer(&id, &now).map_err(refused)?,
                Call::ResetTimer(id) => schedule.reset_timer(&id).map_err(refused)?,
            }
        }
        self.settled(&now, &[], true);
        Ok(None)
    }

    /// The clocks fired: time passed, the time was set or the zone
    /// changed.
    fn fired(self: &Rc<Self>, fired: Fired) {
        let Some(now) = self.reading() else {
            self.reread();
            return;
        };
        let events = {
            let mut schedule = self.schedule.borrow_mut();
            match fired {
                Fired::Time => {}
                Fired::WallSet => schedule.wall_set(&now),
                Fired::Zone => {
                    atomos_journal::say(
                        Priority::Info,
                        &ALARMS_ZONE_CHANGED,
                        atomos_system_clock::zone_change_said(&now.zone),
                    );
                    schedule.rezoned(&now);
                }
            }
            schedule.advance(&now)
        };
        // A setting of the time or a change of zone moves ring times.
        let changed = fired != Fired::Time || !events.is_empty();
        self.settled(&now, &events, changed);
    }

    /// The clocks could not be read as they fired: they are read again
    /// [`REREAD`] later, and whatever came meanwhile -- the time passed, set
    /// or rezoned -- is caught up with as after a start.
    fn reread(self: &Rc<Self>) {
        if self.rereading.replace(true) {
            return;
        }
        let engine = self;
        glib::timeout_add_local_once(
            REREAD,
            glib::clone!(
                #[weak]
                engine,
                move || {
                    engine.rereading.set(false);
                    engine.resumed();
                }
            ),
        );
    }

    /// The clocks read; none, and the journal told, where they cannot be.
    fn reading(&self) -> Option<Reading> {
        self.clocks
            .reading()
            .map_err(|error| {
                atomos_journal::say(
                    Priority::Error,
                    &ALARMS_CLOCKS_REFUSED,
                    format_args!("the clocks could not be read: {}", said(&error)),
                );
            })
            .ok()
    }

    /// After anything: what came is rung and said, the schedule kept and
    /// said where it `changed`, and the clocks, the wake and the hold set
    /// again.
    fn settled(&self, now: &Reading, events: &[Event], changed: bool) {
        for event in events {
            self.said(event);
        }
        self.sounded(events);
        self.withdrawn();
        if changed {
            self.kept(now);
            let (alarms, timers) = records(&self.schedule.borrow(), now);
            self.outside.changed(&alarms, &timers);
        }
        let schedule = self.schedule.borrow();
        self.clocks.arm(schedule.next_wall(), schedule.next_boot());
        if let Some(waker) = &self.waker {
            waker.ask(schedule.wake(now));
        }
        drop(schedule);
        self.hold();
    }

    /// Shows the notification of what came: an alarm that rings, with its
    /// buttons; a timer that ended.
    fn said(&self, event: &Event) {
        match event {
            Event::Rings(id) => {
                // The alarm's name, where it has one: the event is of an
                // alarm of the schedule.
                let name = self
                    .schedule
                    .borrow()
                    .alarm(id)
                    .map_or_default(|alarm| alarm.name.clone());
                let note = gio::Notification::new(&messages::translated(ALARM));
                if !name.is_empty() {
                    note.set_body(Some(&name));
                }
                note.set_priority(gio::NotificationPriority::Urgent);
                let target = glib::Variant::from(id.as_str());
                note.add_button_with_target_value(
                    &messages::translated(STOP),
                    &format!("app.{STOP_ACTION}"),
                    Some(&target),
                );
                note.add_button_with_target_value(
                    &messages::translated(SNOOZE),
                    &format!("app.{SNOOZE_ACTION}"),
                    Some(&target),
                );
                self.outside.rings(&alarm_notification(id), &note);
                self.shown.borrow_mut().insert(id.clone());
            }
            Event::Ended(_) => {
                let note = gio::Notification::new(&messages::translated(TIME_IS_UP));
                note.set_body(Some(&messages::translated(TIMER_FINISHED)));
                note.set_priority(gio::NotificationPriority::Urgent);
                self.outside.notify(TIMER_NOTIFICATION, &note);
            }
            Event::Missed(_) => {}
        }
    }

    /// Withdraws the notification of every alarm shown that no longer
    /// rings, or is gone.
    fn withdrawn(&self) {
        let schedule = self.schedule.borrow();
        let ended: Vec<String> = self
            .shown
            .borrow()
            .iter()
            .filter(|id| {
                schedule
                    .alarm(id)
                    .is_none_or(|alarm| alarm.state() != State::Ringing)
            })
            .cloned()
            .collect();
        for id in ended {
            self.outside.withdraw(&alarm_notification(&id));
            self.shown.borrow_mut().remove(&id);
        }
    }

    /// The bell rings for the alarm that rings with a sound -- the last to
    /// begin where several do -- again and again, or once for a timer that
    /// ended where no such alarm rings, and is silent once nothing it rang
    /// for rings. An alarm whose sound is silence never takes the bell.
    fn sounded(&self, events: &[Event]) {
        let schedule = self.schedule.borrow();
        let audible = |id: &str| {
            schedule
                .alarm(id)
                .filter(|alarm| alarm.state() == State::Ringing)
                .and_then(|alarm| alarm.sound.file())
        };
        let began = events.iter().rev().find_map(|event| match event {
            Event::Rings(id) => audible(id).map(|file| (Rung::Alarm(id.clone()), file)),
            Event::Missed(_) | Event::Ended(_) => None,
        });
        let still = match &*self.rung.borrow() {
            Some(Rung::Alarm(id)) => audible(id).is_some(),
            Some(Rung::Timer) | None => false,
        };
        let other = || {
            schedule.alarms().iter().find_map(|alarm| {
                audible(&alarm.id).map(|file| (Rung::Alarm(alarm.id.clone()), file))
            })
        };
        let ended = events.iter().any(|event| matches!(event, Event::Ended(_)));
        let next = match (began, still) {
            (Some(next), _) => Some(next),
            (None, true) => return,
            (None, false) => match other() {
                Some(next) => Some(next),
                None if ended => Some((Rung::Timer, TIMER_SOUND)),
                None if *self.rung.borrow() == Some(Rung::Timer) => return,
                None => None,
            },
        };
        drop(schedule);
        let rung = next.as_ref().map(|(rung, _)| rung.clone());
        if rung == *self.rung.borrow() && self.bell.is_ringing() {
            return;
        }
        match next {
            Some((rung, file)) => silent(
                &mut atomos_journal::Process,
                self.bell.ring(file, rung != Rung::Timer, rung.fade()),
            ),
            None => self.bell.stop(),
        }
        let rings = self.bell.is_ringing();
        self.rung.replace(rung.filter(|_| rings));
    }

    /// Keeps the schedule in its file, read `now`.
    fn kept(&self, now: &Reading) {
        let Some(path) = &self.file else {
            return;
        };
        let value = store::schedule_value(&self.schedule.borrow(), &now.moment);
        if let Err(error) = store::write(path, &value) {
            atomos_journal::say(
                Priority::Error,
                &ALARMS_SCHEDULE_NOT_WRITTEN,
                format_args!("the alarms and timers could not be kept: {}", said(&error)),
            );
        }
    }

    /// Holds the service while anything is pending or rings, or a paused
    /// timer stands in the shell's top bar -- a provider with a live item
    /// keeps itself on the bus while the item lives (decision 0262) --, and
    /// lets it go once nothing is.
    fn hold(&self) {
        let schedule = self.schedule.borrow();
        let held =
            !schedule.is_idle() || self.bell.is_ringing() || !live::items(&schedule).is_empty();
        drop(schedule);
        if self.held.replace(held) != held {
            self.outside.hold(held);
        }
    }
}

/// The alarms' records and the timers' of `schedule` read `now`, as the
/// interface says them.
fn records(schedule: &Schedule, now: &Reading) -> (glib::Variant, glib::Variant) {
    let alarms: Vec<Record> = schedule.alarms().iter().map(record::alarm_record).collect();
    let timers: Vec<Record> = schedule
        .timers()
        .iter()
        .map(|timer| record::timer_record(timer, &now.moment))
        .collect();
    (records::written(&alarms), records::written(&timers))
}

/// Why the engine did not start.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file of the schedule is there but cannot be read.
    #[error("the alarms and timers kept could not be read")]
    Kept(#[source] store::Error),
    /// The clocks could not be read to read the file at.
    #[error("the clocks could not be read")]
    Clocks(#[source] crate::clocks::Error),
}

/// The schedule kept in `path`, read at the clocks' moment: an empty one
/// where there is none, or the file is not in its normal form; the journal
/// told of such a file and of every record refused.
fn kept(path: &std::path::Path, clocks: &Clocks) -> Result<Schedule, Error> {
    let value = match store::read(path) {
        Ok(Some(value)) => value,
        Ok(None) => return Ok(Schedule::default()),
        Err(error @ store::Error::NotNormal { .. }) => {
            atomos_journal::say(
                Priority::Error,
                &ALARMS_KEPT_LEFT_OUT,
                format_args!(
                    "the alarms and timers kept are written anew: {}",
                    said(&error)
                ),
            );
            return Ok(Schedule::default());
        }
        Err(error) => return Err(Error::Kept(error)),
    };
    let now = clocks.reading().map_err(Error::Clocks)?;
    let (schedule, refused) = store::schedule(&value, &now.moment);
    for error in &refused {
        atomos_journal::say(
            Priority::Warning,
            &ALARMS_KEPT_LEFT_OUT,
            format_args!("a kept alarm or timer was left out: {}", said(error)),
        );
    }
    Ok(schedule)
}

/// Says in `journal` that the bell could not ring, where `rung` failed: a
/// failure the engine only reports, which no test's silent sink makes.
#[track_caller]
fn silent(journal: &mut dyn Journal, rung: Result<(), bell::Error>) {
    if let Err(error) = rung {
        journal.say(
            Priority::Warning,
            &ALARMS_BELL_SILENT,
            format_args!("the bell could not ring: {}", said(&error)),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Recording;
    use atomos_journal::message::clocks_alarms::ALARMS_BELL_SILENT;

    use super::silent;
    use crate::bell;

    /// Equivalence: a bell that rang says nothing; one that could not ring
    /// says why, as an instance of its message.
    #[test]
    fn a_bell_that_could_not_ring_is_said() {
        let mut journal = Recording::default();
        silent(&mut journal, Ok(()));
        assert_eq!(journal.said(), Vec::<&str>::new());
        let error = bell::Error::Incomplete { part: "bus" };
        let cause = atomos_error::said(&error);
        silent(&mut journal, Err(error));
        assert_eq!(journal.said(), [ALARMS_BELL_SILENT.name]);
        assert!(
            journal.entries[0].text.ends_with(&cause),
            "{}",
            journal.entries[0].text
        );
    }
}
