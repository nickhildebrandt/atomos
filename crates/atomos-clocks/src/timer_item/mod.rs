// SPDX-License-Identifier: GPL-3.0-or-later

//! A timer as the window shows it (GNOME Clocks 51.0's `Timer.Item`,
//! `src/timer-item.vala`, whose state machine is the model's [`Timer`]):
//! its title, its countdown, whether it runs, is paused or stopped, and the
//! bell that rings once when it ends.
//!
//! Upstream counted with `GLib.Timer`, which stops while the machine
//! sleeps (F7), and polled it every 100 ms, also with the window hidden
//! (F8). Here a running timer counts the time since boot and wakes twice
//! at most: at its end, by a timer on `CLOCK_BOOTTIME` that fires on
//! resume, and -- only while its row is shown -- when its countdown's text
//! next changes. At its end it is stopped before it rings, so that it
//! cannot ring twice, and its bell stops when it is started again, reset
//! or removed (F23).

mod imp;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use atomos_clocks_model::record::{self, Record};
use atomos_clocks_model::sound::TIMER_SOUND;
use atomos_clocks_model::timer::{self, State, Timer};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::clock::{Clock, Error, Schedule};

glib::wrapper! {
    /// A timer as the window shows it.
    pub struct TimerItem(ObjectSubclass<imp::TimerItem>);
}

/// The number of timers this process made so far.
static IDENTIFIERS: AtomicU64 = AtomicU64::new(0);

impl TimerItem {
    /// The item of `timer`, counting by `clock`.
    #[must_use]
    pub fn new(timer: Timer, clock: &Clock) -> Self {
        let item: Self = glib::Object::builder().property("clock", clock).build();
        let imp = item.imp();
        let number = IDENTIFIERS.fetch_add(1, Ordering::Relaxed);
        imp.identifier.replace(format!("timer-{number}"));
        imp.name.replace(timer.name.clone());
        imp.timer.replace(timer);
        item.refresh();
        item
    }

    /// The timer.
    #[must_use]
    pub fn timer(&self) -> Timer {
        self.imp().timer.borrow().clone()
    }

    /// The timer's record, as the settings keep it.
    #[must_use]
    pub fn record(&self) -> Record {
        record::timer_record(&self.imp().timer.borrow())
    }

    /// Where the timer is.
    #[must_use]
    pub fn state(&self) -> State {
        self.imp().timer.borrow().state()
    }

    /// The time since boot, by the clock; none where the kernel would not
    /// say it ([`Clock::boot`]).
    fn now(&self) -> Option<Duration> {
        self.clock().boot()
    }

    /// Starts it, from its whole duration or where it was paused.
    pub fn start(&self) {
        let Some(now) = self.now() else { return };
        self.imp().bell.stop();
        self.imp().timer.borrow_mut().start(now);
        self.changed_state();
    }

    /// Pauses it.
    pub fn pause(&self) {
        let Some(now) = self.now() else { return };
        self.imp().timer.borrow_mut().pause(now);
        self.changed_state();
    }

    /// Stops it, set to its whole duration again.
    pub fn reset(&self) {
        self.imp().bell.stop();
        self.imp().timer.borrow_mut().reset();
        self.changed_state();
    }

    /// Silences it for good, as when it is removed: no wake-up, no bell.
    pub fn silence(&self) {
        let imp = self.imp();
        imp.end.take();
        imp.change.take();
        imp.bell.stop();
    }

    /// Whether its bell rings.
    #[must_use]
    pub fn is_belling(&self) -> bool {
        self.imp().bell.is_ringing()
    }

    /// Whether it waits for its end, and for its countdown's next change.
    #[must_use]
    pub fn wakes(&self) -> (bool, bool) {
        let imp = self.imp();
        (imp.end.borrow().is_some(), imp.change.borrow().is_some())
    }

    /// After a start, a pause or a reset: the texts, the states and the
    /// wake-ups anew.
    fn changed_state(&self) {
        self.refresh();
        self.wake();
    }

    /// Writes the countdown and the states anew.
    pub fn refresh(&self) {
        let imp = self.imp();
        let Some(now) = self.now() else { return };
        let (countdown, state) = {
            let timer = imp.timer.borrow();
            let (hours, minutes, seconds) = timer.countdown(now);
            (
                timer::countdown_text(hours, minutes, seconds),
                timer.state(),
            )
        };
        if *imp.countdown.borrow() != countdown {
            imp.countdown.replace(countdown);
            self.notify_countdown();
        }
        if set(&imp.running, state == State::Running) {
            self.notify_running();
        }
        if set(&imp.paused, state == State::Paused) {
            self.notify_paused();
        }
        if set(&imp.stopped, state == State::Stopped) {
            self.notify_stopped();
        }
    }

    /// Sets the wake-ups: at the end while it runs, and at the countdown's
    /// next change while it runs and is shown.
    fn wake(&self) {
        let imp = self.imp();
        let deadline = imp.timer.borrow().deadline();
        let end = deadline.and_then(|at| {
            self.scheduled(
                at,
                glib::clone!(
                    #[weak(rename_to = item)]
                    self,
                    move || item.end()
                ),
            )
        });
        imp.end.replace(end);
        self.wake_for_change();
    }

    /// Sets the wake-up at the countdown's next change, where it comes
    /// before the end and the countdown is shown.
    fn wake_for_change(&self) {
        let imp = self.imp();
        let Some(now) = self.now() else { return };
        let next = {
            let timer = imp.timer.borrow();
            change_before_end(timer.next_change(now), timer.deadline())
        };
        let change = next.filter(|_| self.visible()).and_then(|at| {
            self.scheduled(
                at,
                glib::clone!(
                    #[weak(rename_to = item)]
                    self,
                    move || item.tick()
                ),
            )
        });
        imp.change.replace(change);
    }

    /// A wake-up at `at`; none, said to the journal, where the clock cannot
    /// set it.
    fn scheduled(&self, at: Duration, then: impl Fn() + 'static) -> Option<Schedule> {
        scheduled(self.clock().schedule(at, Box::new(then)))
    }

    /// The countdown's text changes.
    fn tick(&self) {
        self.refresh();
        self.wake_for_change();
    }

    /// The end: stopped first, then it rings (F23).
    fn end(&self) {
        let imp = self.imp();
        imp.timer.borrow_mut().finish();
        imp.end.take();
        imp.change.take();
        self.refresh();
        imp.bell.ring(TIMER_SOUND, false);
        self.emit_by_name::<()>("ring", &[]);
    }

    /// Calls `then` when the timer ends and rings.
    pub fn connect_ring<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "ring",
            false,
            glib::closure_local!(move |item: &Self| then(item)),
        )
    }

    /// Calls `then` when the timer's title changes.
    pub fn connect_changed<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "changed",
            false,
            glib::closure_local!(move |item: &Self| then(item)),
        )
    }
}

/// Sets a cell; whether its value changed.
fn set(cell: &std::cell::Cell<bool>, value: bool) -> bool {
    cell.replace(value) != value
}

/// The countdown's next change, where it comes before the end: the end
/// redraws the countdown itself.
fn change_before_end(change: Option<Duration>, end: Option<Duration>) -> Option<Duration> {
    change
        .zip(end)
        .and_then(|(change, end)| (change < end).then_some(change))
}

/// A wake-up the clock set, or none, said to the journal.
fn scheduled(result: Result<Schedule, Error>) -> Option<Schedule> {
    result
        .inspect_err(|error| {
            journal::failed(Priority::Warning, "a timer could not be woken", error);
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Error, change_before_end, scheduled};

    #[test]
    fn a_change_counts_only_before_the_end() {
        let second = Duration::from_secs;
        assert_eq!(
            change_before_end(Some(second(1)), Some(second(2))),
            Some(second(1))
        );
        assert_eq!(change_before_end(Some(second(2)), Some(second(2))), None);
        assert_eq!(change_before_end(None, Some(second(2))), None);
        assert_eq!(change_before_end(Some(second(1)), None), None);
    }

    #[test]
    fn a_wake_up_the_clock_refuses_is_none() {
        let refused = Error::Timer(std::io::Error::other("refused"));
        assert!(scheduled(Err(refused)).is_none());
    }
}
