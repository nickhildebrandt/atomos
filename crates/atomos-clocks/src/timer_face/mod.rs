// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-face.vala`, `data/ui/timer-face.ui`; ported to Rust, the
//! timers the alarm service's, added by a dialog with the quick starts.
//!
//! The timers (GNOME Clocks' `Timer.Face`, `src/timer-face.vala`,
//! `data/ui/timer-face.ui`), in the one shape of the four lists (decision
//! 0267, [`crate::overview`]): the kit's empty state while there is no
//! timer, then the list of timers -- running and paused ones first, by what
//! remains, then stopped ones, by their durations -- and the dialog that
//! adds one, with the quick starts, which upstream showed in place of the
//! empty list. Activating a row opens the dialog that names and colours its
//! timer; while the face selects, it selects the timer instead.
//!
//! The timers are the alarm service's (decision 0138), which counts them,
//! rings a timer that ends once (F23) and says so in a notification, and
//! keeps them, running ones too, across a restart (D26). The face shows
//! what the service last said ([`AlarmService`]) and asks it for every
//! change. Timers deleted come back by the toast's Undo as they were,
//! still counting. Escape pauses every running timer.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::record;
use atomos_clocks_model::timer::{self, State, Timer};
use atomos_journal::Priority;

use crate::alarm_service::AlarmService;
use crate::clock::Clock;
use crate::selection::Selection;
use crate::timer_item::TimerItem;
use crate::timer_row::TimerRow;
use crate::timer_setup_dialog::TimerSetupDialog;
use crate::{binding, messages, overview};

glib::wrapper! {
    /// The timers.
    pub struct TimerFace(ObjectSubclass<imp::TimerFace>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl TimerFace {
    /// Follows the list (from `constructed`).
    fn wire(&self) {
        let store = self.timers_store();
        store.connect_items_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, _, _, _| face.listed()
        ));
        self.imp().selection.follow(store);
        self.imp().timers_list.connect_row_activated(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, row| {
                if let Some(row) = row.downcast_ref::<TimerRow>() {
                    let item = row.item();
                    face.imp()
                        .selection
                        .activated(&item, || drop(face.edit(&item)));
                }
            }
        ));
        self.listed();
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
        let selection = imp.selection.clone();
        imp.timers_list.bind_model(Some(&model), move |item| {
            binding::row_of(item, |item: &TimerItem| {
                let row = TimerRow::new(item);
                selection.join(item, &row.select_check(), &row.delete_button());
                row
            })
        });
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
                        crate::journal::alarm_record_left_out(
                            &mut atomos_journal::Process,
                            Priority::Warning,
                            format_args!(
                                "a timer is left out: {}",
                                atomos_desktop_kit::journal::said(error)
                            ),
                        );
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

    /// Deletes a timer (its row's delete button).
    pub fn remove(&self, identifier: &str) {
        if let Some(item) = self.item(identifier) {
            drop(self.delete(&[item]));
        }
    }

    /// Deletes `items`, in a toast that offers Undo while it shows, which
    /// sets them again as they were; the toast, where the face is in a
    /// window.
    pub fn delete(&self, items: &[TimerItem]) -> Option<adw::Toast> {
        let imp = self.imp();
        let (Some(service), Some(clock)) = (imp.service.get(), imp.clock.get()) else {
            return None;
        };
        if items.is_empty() {
            return None;
        }
        let kept: Vec<Timer> = items.iter().map(TimerItem::timer).collect();
        for item in items {
            service.call(&Call::RemoveTimer(item.identifier()));
        }
        overview::offer_undo(
            self,
            messages::TIMERS_DELETED,
            kept.len(),
            glib::clone!(
                #[strong]
                service,
                #[strong]
                clock,
                move || restore(&service, &clock, &kept)
            ),
            || {},
        )
    }

    /// The store the face selects in.
    #[must_use]
    pub fn store(&self) -> gio::ListStore {
        self.timers_store().clone()
    }

    /// Deletes the timers selected.
    pub fn delete_selected(&self) {
        drop(self.delete(&overview::selected(self.timers_store())));
    }

    /// Whether it selects, and how many of its items are selected.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.imp().selection.clone()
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

    /// Opens the dialog that adds a timer and starts it (`win.new`); none
    /// before the face is attached to a clock.
    #[must_use]
    pub fn activate_new(&self) -> Option<TimerSetupDialog> {
        let clock = self.imp().clock.get()?.clone();
        let dialog = TimerSetupDialog::new(None);
        dialog.connect_done(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |dialog| {
                face.start(&dialog.timer(clock.new_id()));
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }

    /// Opens the dialog that names and colours `item`'s timer (activating
    /// its row).
    #[must_use]
    pub fn edit(&self, item: &TimerItem) -> Option<TimerSetupDialog> {
        self.imp().clock.get()?;
        let dialog = TimerSetupDialog::new(Some(item));
        dialog.connect_done(glib::clone!(
            #[weak]
            item,
            move |dialog| {
                item.edit(&dialog.name(), dialog.colour());
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }

    /// The list changed: the page shown, and whether a timer runs.
    fn listed(&self) {
        let any = self.timers_store().n_items() != 0;
        self.imp()
            .stack
            .set_visible_child_name(if any { "timers" } else { "empty" });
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

/// Sets `timers` again as they were, as `service` holds them: a running
/// one still counts. Nothing is set while `clock` cannot say the time
/// since boot, as a running timer's end is told by it.
fn restore(service: &AlarmService, clock: &Clock, timers: &[Timer]) {
    let Some(now) = service.moment(clock) else {
        return;
    };
    for timer in timers {
        service.call(&Call::SetTimer(record::timer_record(timer, &now)));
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
