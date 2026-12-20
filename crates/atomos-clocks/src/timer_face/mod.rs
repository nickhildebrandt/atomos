// SPDX-License-Identifier: GPL-3.0-or-later

//! The timers (GNOME Clocks 51.0's `Timer.Face`, `src/timer-face.vala`,
//! `data/ui/timer-face.ui`): the setup of a first timer while there is
//! none, then the list of timers -- running and paused ones first, by what
//! remains, then stopped ones, by their durations -- kept in the settings
//! as records of their durations and titles (a running timer is not kept
//! across a restart: D26), and the dialog that starts one more.
//!
//! A timer that ends rings its own bell once (F23), and says so in a
//! notification when the window is not the active one, as upstream.
//! Escape pauses every running timer.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_model::record;
use atomos_clocks_model::timer::{self, State, Timer};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

use crate::binding;
use crate::clock::Clock;
use crate::messages;
use crate::records;
use crate::settings::{self, keys};
use crate::timer_item::TimerItem;
use crate::timer_row::TimerRow;
use crate::timer_setup_dialog::TimerSetupDialog;

/// The identifier of the notification of a timer that ended.
pub const NOTIFICATION: &str = "timer-is-up";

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

    /// Reads the timers from `settings`, counts them by `clock`, and keeps
    /// them in the settings from now on.
    pub fn attach(&self, clock: &Clock, settings: &gio::Settings) {
        let imp = self.imp();
        let _ = imp.clock.set(clock.clone());
        let model = gtk::SortListModel::new(
            Some(self.timers_store().clone()),
            Some(self.sorter().clone()),
        );
        imp.timers_list
            .bind_model(Some(&model), |item| binding::row_of(item, TimerRow::new));
        for record in records::read(&settings.value(keys::TIMERS)) {
            match record::timer(&record) {
                Ok(timer) => {
                    self.append(timer);
                }
                Err(error) => journal::failed(Priority::Warning, "a timer is left out", &error),
            }
        }
        let _ = imp.settings.set(settings.clone());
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

    /// Adds a timer to the list, and follows it; none before the face is
    /// attached to a clock.
    fn append(&self, timer: Timer) -> Option<TimerItem> {
        let clock = self.imp().clock.get()?;
        let item = TimerItem::new(timer, clock);
        item.connect_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.save()
        ));
        item.connect_ring(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.rang()
        ));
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
        Some(item)
    }

    /// Adds `timer` and starts it.
    #[must_use]
    pub fn start(&self, timer: Timer) -> Option<TimerItem> {
        let item = self.append(timer)?;
        item.start();
        Some(item)
    }

    /// Starts the timer the setup describes (Start, or a quick start).
    fn start_set_up(&self) {
        let _ = self.start(self.imp().timer_setup.timer());
    }

    /// Removes a timer, silenced first.
    pub fn remove(&self, identifier: &str) {
        let Some(item) = self.item(identifier) else {
            return;
        };
        item.silence();
        self.timers_store()
            .retain(|timer| timer != item.upcast_ref::<glib::Object>());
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
                let _ = face.start(dialog.timer());
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }

    /// The list changed: the page shown, whether there are timers and run,
    /// and the settings.
    fn listed(&self) {
        let imp = self.imp();
        let has_timers = self.timers_store().n_items() != 0;
        imp.stack
            .set_visible_child_name(if has_timers { "timers" } else { "empty" });
        if imp.has_timers.replace(has_timers) != has_timers {
            self.notify_has_timers();
        }
        self.restate();
        self.save();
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

    /// A timer ended: says so in a notification, unless the face's window
    /// is the active one; a face in no window says nothing.
    fn rang(&self) {
        let application = self
            .root()
            .and_downcast::<gtk::Window>()
            .filter(|window| !window.is_active())
            .and_then(|window| window.application());
        if let Some(application) = application {
            let note = gio::Notification::new(&messages::translated(messages::TIME_IS_UP));
            note.set_body(Some(&messages::translated(messages::TIMER_FINISHED)));
            note.set_priority(gio::NotificationPriority::High);
            application.send_notification(Some(NOTIFICATION), &note);
        }
    }

    /// Keeps the timers in the settings.
    fn save(&self) {
        if let Some(settings) = self.imp().settings.get() {
            let kept: Vec<_> = self.timers().iter().map(TimerItem::record).collect();
            settings::written(settings.set_value(keys::TIMERS, &records::written(&kept)));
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
