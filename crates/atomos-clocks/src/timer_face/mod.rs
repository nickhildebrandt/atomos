// SPDX-License-Identifier: GPL-3.0-or-later

//! The timers (GNOME Clocks 51.0's `Timer.Face`, `src/timer-face.vala`,
//! `data/ui/timer-face.ui`): the setup of a first timer while there is
//! none, then the list of timers -- running and paused ones first, by what
//! remains, then stopped ones, by their durations -- and the dialog that
//! starts one more.
//!
//! The timers are the alarm service's (decision 0138), which counts them,
//! rings a timer that ends once (F23) and says so in a notification, and
//! keeps them, running ones too, across a restart (D26). The face shows
//! what the service last said ([`AlarmService`]) and asks it for every
//! change. Escape pauses every running timer.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::record;
use atomos_clocks_model::timer::{self, State, Timer};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

use crate::alarm_service::AlarmService;
use crate::binding;
use crate::clock::Clock;
use crate::timer_item::TimerItem;
use crate::timer_row::TimerRow;
use crate::timer_setup_dialog::TimerSetupDialog;

glib::wrapper! {
    /// The timers.
    pub struct TimerFace(ObjectSubclass<imp::TimerFace>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl TimerFace {
    /// Connects the setup (from `constructed`).
    fn wire(&self) {
        let setup = &self.imp().timer_setup;
        setup.connect_duration_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, duration| face.action_set_enabled("timer.start", duration != 0)
        ));
        setup.connect_start_timer(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.start_set_up()
        ));
        self.action_set_enabled("timer.start", setup.duration() != 0);
        self.timers_store().connect_items_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, _, _, _| face.listed()
        ));
    }

    /// Shows the timers `service` holds, counted by `clock`, and follows
    /// them.
    pub fn attach(&self, clock: &Clock, service: &AlarmService) {
        let imp = self.imp();
        let _ = imp.clock.set(clock.clone());
        let _ = imp.service.set(service.clone());
        let model = gtk::SortListModel::new(
            Some(self.timers_store().clone()),
            Some(self.sorter().clone()),
        );
        imp.timers_list
            .bind_model(Some(&model), |item| binding::row_of(item, TimerRow::new));
        service.connect_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[strong]
            clock,
            move |service: &AlarmService| face.read(service, &clock)
        ));
        self.read(service, clock);
    }

    /// Shows the timers as `service` holds them, counted by `clock`: each
    /// kept item shown anew, a new one added, one gone removed. A record
    /// that does not read is left out, said to the journal.
    fn read(&self, service: &AlarmService, clock: &Clock) {
        let Some(now) = service.moment(clock) else {
            return;
        };
        let held: Vec<Timer> = service
            .timers()
            .iter()
            .filter_map(|kept| {
                record::timer(kept, &now)
                    .inspect_err(|error| {
                        journal::failed(Priority::Warning, "a timer is left out", error);
                    })
                    .ok()
            })
            .collect();
        for gone in self
            .timers()
            .into_iter()
            .filter(|item| !held.iter().any(|timer| timer.id == item.identifier()))
        {
            // Out of the list first: its row, as it goes, shows it no more,
            // which would wake it again.
            self.timers_store()
                .retain(|timer| timer != gone.upcast_ref::<glib::Object>());
            gone.silence();
        }
        for timer in held {
            match self.item(&timer.id) {
                Some(item) => item.update(timer),
                None => self.append(timer, clock, service),
            }
        }
    }

    /// Whether the service has said what it holds: the face shows nothing
    /// before, and nothing where no service answers.
    #[must_use]
    pub fn is_read(&self) -> bool {
        self.imp().service.get().is_some_and(AlarmService::is_read)
    }

    /// The order of the list at the clock's time: the timers that count
    /// first, by what remains.
    fn sorter(&self) -> &gtk::CustomSorter {
        self.imp().sorter.get_or_init(|| {
            let face = self.downgrade();
            gtk::CustomSorter::new(move |a, b| {
                let now = face
                    .upgrade()
                    .and_then(|face| face.imp().clock.get().and_then(Clock::boot))
                    .unwrap_or_default();
                order(a, b, now)
            })
        })
    }

    /// The store of the timers.
    fn timers_store(&self) -> &gio::ListStore {
        self.imp()
            .timers
            .get_or_init(gio::ListStore::new::<TimerItem>)
    }

    /// The timers, in the order they were added.
    #[must_use]
    pub fn timers(&self) -> Vec<TimerItem> {
        self.timers_store().iter::<TimerItem>().flatten().collect()
    }

    /// The timer of an identifier.
    #[must_use]
    pub fn item(&self, identifier: &str) -> Option<TimerItem> {
        self.timers()
            .into_iter()
            .find(|item| item.identifier() == identifier)
    }

    /// Adds a timer `service` holds to the list, counted by `clock`, and
    /// follows it.
    fn append(&self, timer: Timer, clock: &Clock, service: &AlarmService) {
        let item = TimerItem::new(timer, clock, Some(service));
        for property in ["running", "paused", "stopped"] {
            item.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = face)]
                    self,
                    move |_, _| face.restate()
                ),
            );
        }
        self.timers_store().append(&item);
    }

    /// Asks the service `call`.
    fn ask(&self, call: &Call) {
        if let Some(service) = self.imp().service.get() {
            service.call(call);
        }
    }

    /// Adds `timer` and starts it.
    pub fn start(&self, timer: &Timer) {
        let imp = self.imp();
        let (Some(service), Some(clock)) = (imp.service.get(), imp.clock.get()) else {
            return;
        };
        let Some(now) = service.moment(clock) else {
            return;
        };
        let mut stopped = timer.clone();
        stopped.reset();
        service.call(&Call::SetTimer(record::timer_record(&stopped, &now)));
        service.call(&Call::StartTimer(timer.id.clone()));
    }

    /// Starts the timer the setup describes (Start, or a quick start).
    fn start_set_up(&self) {
        self.start(&self.imp().timer_setup.timer());
    }

    /// Removes a timer.
    pub fn remove(&self, identifier: &str) {
        self.ask(&Call::RemoveTimer(identifier.to_owned()));
    }

    /// Pauses every running timer; whether there was one
    /// (`escape_pressed`).
    #[must_use]
    pub fn escape(&self) -> bool {
        let running: Vec<TimerItem> = self
            .timers()
            .into_iter()
            .filter(|item| item.state() == State::Running)
            .collect();
        for item in &running {
            item.pause();
        }
        !running.is_empty()
    }

    /// Opens the dialog that starts one more timer (`win.new`); none
    /// before the face is attached to a clock.
    #[must_use]
    pub fn activate_new(&self) -> Option<TimerSetupDialog> {
        self.imp().clock.get()?;
        let dialog = TimerSetupDialog::new();
        dialog.connect_done(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |dialog| {
                face.start(&dialog.timer());
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }

    /// The list changed: the page shown, and whether there are timers and
    /// run.
    fn listed(&self) {
        let imp = self.imp();
        let has_timers = self.timers_store().n_items() != 0;
        imp.stack
            .set_visible_child_name(if has_timers { "timers" } else { "empty" });
        if imp.has_timers.replace(has_timers) != has_timers {
            self.notify_has_timers();
        }
        self.restate();
    }

    /// A timer's state changed: the list sorted anew, and whether a timer
    /// runs.
    fn restate(&self) {
        let imp = self.imp();
        self.sorter().changed(gtk::SorterChange::Different);
        let running = self
            .timers()
            .iter()
            .any(|item| item.state() == State::Running);
        if imp.running.replace(running) != running {
            self.notify_running();
        }
    }
}

/// The order of two of the list's timers at `now`, the time since boot
/// (`Timer.Item.compare`); objects that are not timers are equal.
fn order(a: &glib::Object, b: &glib::Object, now: Duration) -> gtk::Ordering {
    match (a.downcast_ref::<TimerItem>(), b.downcast_ref::<TimerItem>()) {
        (Some(a), Some(b)) => timer::ordering(&a.timer(), &b.timer(), now).into(),
        _ => gtk::Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::order;

    #[test]
    fn objects_that_are_not_timers_are_equal() {
        let object = glib::Object::new::<glib::Object>();
        assert_eq!(
            order(&object, &object, Duration::ZERO),
            gtk::Ordering::Equal
        );
    }
}
