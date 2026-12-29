// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-item.vala`; ported to Rust, counted on the boot clock,
//! woken only at its end and its next change, every change asked of the alarm service.
//!
//! A timer as the window shows it (GNOME Clocks' `Timer.Item`,
//! `src/timer-item.vala`, whose state machine is the model's [`Timer`]):
//! its title, its countdown, and whether it runs, is paused or stopped.
//!
//! The timer is the alarm service's (decision 0138), which counts it, rings
//! it when it ends and keeps it across a restart: the item shows the record
//! the service last said ([`TimerItem::update`]) and asks the service for
//! every change -- started, paused, reset, named and coloured.
//!
//! Upstream counted with `GLib.Timer`, which stops while the machine
//! sleeps (F7), and polled it every 100 ms, also with the window hidden
//! (F8). Here a running timer counts the time since boot and wakes twice
//! at most: at its end, by a timer on `CLOCK_BOOTTIME` that fires on
//! resume, and -- only while its row is shown -- when its countdown's text
//! next changes. At its end it is shown stopped, as the service stops it,
//! so that it cannot ring twice (F23).

mod imp;

use std::time::Duration;

use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::record;
use atomos_clocks_model::timer::{self, State, Timer};
use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_KERNEL_CLOCK_REFUSED;
use atomos_palette::Accent;
use atomos_system_clock::Error;
use glib::subclass::prelude::*;

use crate::alarm_service::AlarmService;
use crate::clock::{Clock, Schedule};

glib::wrapper! {
    /// A timer as the window shows it.
    pub struct TimerItem(ObjectSubclass<imp::TimerItem>);
}

impl TimerItem {
    /// The item of `timer`, counting by `clock`, whose changes are asked
    /// of `service`.
    #[must_use]
    pub fn new(timer: Timer, clock: &Clock, service: Option<&AlarmService>) -> Self {
        let item: Self = glib::Object::builder().property("clock", clock).build();
        let imp = item.imp();
        imp.identifier.replace(timer.id.clone());
        imp.service.replace(service.cloned());
        item.update(timer);
        item
    }

    /// Shows `timer`, as the service said it.
    pub fn update(&self, timer: Timer) {
        let imp = self.imp();
        let named = *imp.name.borrow() != timer.name;
        if named {
            imp.name.replace(timer.name.clone());
        }
        let colour = timer
            .colour
            .map_or_default(|colour| colour.word().to_owned());
        let coloured = *imp.colour.borrow() != colour;
        if coloured {
            imp.colour.replace(colour);
        }
        let seconds = timer.duration;
        // Each part is below 60, which a u8 holds.
        let part = |value: u32| u8::try_from(value % 60).unwrap_or_default();
        let duration = timer::countdown_text(seconds / 3600, part(seconds / 60), part(seconds));
        let lasting = *imp.duration_label.borrow() != duration;
        if lasting {
            imp.duration_label.replace(duration);
        }
        imp.timer.replace(timer);
        if named {
            self.notify_name();
        }
        if lasting {
            self.notify_duration_label();
        }
        if coloured {
            self.notify_colour();
        }
        self.changed_state();
    }

    /// The timer.
    #[must_use]
    pub fn timer(&self) -> Timer {
        self.imp().timer.borrow().clone()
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

    /// Asks the service `call`.
    fn ask(&self, call: &Call) {
        if let Some(service) = self.imp().service.borrow().as_ref() {
            service.call(call);
        }
    }

    /// Starts it, from its whole duration or where it was paused.
    pub fn start(&self) {
        self.ask(&Call::StartTimer(self.identifier()));
    }

    /// Pauses it.
    pub fn pause(&self) {
        self.ask(&Call::PauseTimer(self.identifier()));
    }

    /// Stops it, set to its whole duration again.
    pub fn reset(&self) {
        self.ask(&Call::ResetTimer(self.identifier()));
    }

    /// Names and colours it anew: asked of the service, which keeps its
    /// countdown, and shown once the service says it.
    pub fn edit(&self, name: &str, colour: Option<Accent>) {
        let service = self.imp().service.borrow().clone();
        if let Some(service) = service
            && let Some(now) = service.moment(&self.clock())
        {
            let mut timer = self.timer();
            name.clone_into(&mut timer.name);
            timer.colour = colour;
            service.call(&Call::SetTimer(record::timer_record(&timer, &now)));
        }
    }

    /// Stops following it, as when it is removed: no wake-up.
    pub fn silence(&self) {
        let imp = self.imp();
        imp.end.take();
        imp.change.take();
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

    /// The end: shown stopped, as the service stops it and rings it
    /// (F23).
    fn end(&self) {
        let imp = self.imp();
        imp.timer.borrow_mut().finish();
        imp.end.take();
        imp.change.take();
        self.refresh();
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
            atomos_journal::say(
                Priority::Warning,
                &CLOCKS_KERNEL_CLOCK_REFUSED,
                format_args!(
                    "a timer's countdown could not be woken: {}",
                    atomos_error::said(error)
                ),
            );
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
