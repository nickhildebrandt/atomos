// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarms (GNOME Clocks 51.0's `Alarm.Face`, `src/alarm-face.vala`): a
//! row for each alarm, sorted by its time, kept in the settings as records
//! (the porting specification's section 2.4), the dialogs that add and
//! edit one, and everything that happens when one rings -- the bell, the
//! notification with Stop and Snooze, the ringing page -- and the toast
//! that says how long until an alarm set by a person rings.
//!
//! The alarms are read at every tick of the clock, which comes at each
//! minute's start, so an alarm rings at its time (F14), and set again from
//! their wall-clock times when the zone changes (F6). Removing an alarm
//! switches it off first, so that its bell stops, its notification is
//! withdrawn and the ringing page leaves (F15, F18).
//!
//! Upstream also toasted when an alarm was set again by itself: after it
//! was missed, or the zone changed. Only a person's change says when it
//! rings next.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_model::alarm::Alarm;
use atomos_clocks_model::record;
use atomos_clocks_model::span;
use atomos_clocks_model::text::Text;
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

use crate::alarm_item::AlarmItem;
use crate::alarm_row::AlarmRow;
use crate::alarm_setup::AlarmSetup;
use crate::binding;
use crate::clock::Clock;
use crate::messages;
use crate::records;
use crate::settings::{self, keys};

glib::wrapper! {
    /// The alarms.
    pub struct AlarmFace(ObjectSubclass<imp::AlarmFace>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl AlarmFace {
    /// Reads the alarms from `settings`, rings them by `clock`, and keeps
    /// them in the settings from now on.
    pub fn attach(&self, clock: &Clock, settings: &gio::Settings) {
        let imp = self.imp();
        let alarms = gio::ListStore::new::<AlarmItem>();
        let _ = imp.clock.set(clock.clone());
        let _ = imp.settings.set(settings.clone());
        // A sorter that compares the items each time: a numeric sorter's
        // keys are kept, and an alarm's new time would not move it.
        let sorter = gtk::CustomSorter::new(|first, second| {
            let minutes =
                |item: &glib::Object| item.downcast_ref::<AlarmItem>().map(AlarmItem::minutes);
            minutes(first).cmp(&minutes(second)).into()
        });
        let _ = imp.sorter.set(sorter.clone());
        let ordered = gtk::SortListModel::new(Some(alarms.clone()), Some(sorter));
        imp.listbox
            .bind_model(Some(&ordered), |item| binding::row_of(item, AlarmRow::new));
        alarms
            .bind_property("n-items", &*imp.stack, "visible-child-name")
            .transform_to(|_, count: u32| Some(if count == 0 { "empty" } else { "alarms" }))
            .sync_create()
            .build();
        let _ = imp.alarms.set(alarms.clone());
        for record in records::read(&settings.value(keys::ALARMS)) {
            match record::alarm(&record) {
                Ok(alarm) => {
                    self.append(alarm);
                }
                Err(error) => journal::failed(Priority::Warning, "an alarm is left out", &error),
            }
        }
        alarms.connect_items_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[strong]
            settings,
            move |_, _, _, _| face.save(&settings)
        ));
        clock.connect_tick(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.tick()
        ));
        clock.connect_zone_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| {
                for item in face.alarms() {
                    item.rezone();
                }
            }
        ));
        clock.connect_twelve_hour_notify(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| {
                for item in face.alarms() {
                    item.refresh();
                }
            }
        ));
        // An alarm whose time passed while Clocks was closed counts as
        // missed, or rings if its minutes have not passed.
        self.tick();
    }

    /// The alarms, in the order they were added.
    #[must_use]
    pub fn alarms(&self) -> Vec<AlarmItem> {
        self.imp()
            .alarms
            .get()
            .map_or_default(|alarms| alarms.iter::<AlarmItem>().flatten().collect())
    }

    /// The alarm of an identifier.
    #[must_use]
    pub fn item(&self, identifier: &str) -> Option<AlarmItem> {
        self.alarms()
            .into_iter()
            .find(|item| item.identifier() == identifier)
    }

    /// Adds an alarm to the list, and follows it.
    fn append(&self, alarm: Alarm) -> Option<AlarmItem> {
        let imp = self.imp();
        let (clock, alarms) = (imp.clock.get()?, imp.alarms.get()?);
        let settings = imp.settings.get()?.clone();
        let sorter = imp.sorter.get()?.clone();
        let item = AlarmItem::new(alarm, clock);
        // An alarm whose time changed takes its place in the list anew.
        item.connect_minutes_notify(move |_| sorter.changed(gtk::SorterChange::Different));
        item.connect_closure(
            "changed",
            false,
            glib::closure_local!(
                #[weak(rename_to = face)]
                self,
                move |item: AlarmItem| face.changed(&item, &settings)
            ),
        );
        item.connect_closure(
            "armed",
            false,
            glib::closure_local!(
                #[weak(rename_to = face)]
                self,
                move |item: AlarmItem| face.toast(&item)
            ),
        );
        item.connect_ringing_notify(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |item| face.rang(item)
        ));
        alarms.append(&item);
        Some(item)
    }

    /// Adds `alarm`, set to ring, and says when it rings.
    pub fn add(&self, alarm: Alarm) {
        if let Some(item) = self.append(alarm) {
            self.toast(&item);
        }
    }

    /// Removes an alarm: switched off first, so that it stops ringing.
    pub fn remove(&self, identifier: &str) {
        let Some(alarms) = self.imp().alarms.get() else {
            return;
        };
        let Some(item) = self.item(identifier) else {
            return;
        };
        item.set_active(false);
        item.silence();
        alarms.retain(|object| object != item.upcast_ref::<glib::Object>());
    }

    /// Stops an alarm, answered (`app.stop-alarm`).
    pub fn stop(&self, identifier: &str) {
        if let Some(item) = self.item(identifier) {
            item.stop();
        }
    }

    /// Snoozes an alarm (`app.snooze-alarm`).
    pub fn snooze(&self, identifier: &str) {
        if let Some(item) = self.item(identifier) {
            item.snooze();
        }
    }

    /// Reads every alarm at the clock's time.
    fn tick(&self) {
        for item in self.alarms() {
            item.tick();
        }
    }

    /// An alarm changed: it is kept, and the toast of an alarm switched off
    /// is dismissed.
    fn changed(&self, item: &AlarmItem, settings: &gio::Settings) {
        self.save(settings);
        if !item.active() {
            self.dismiss(Some(item));
        }
    }

    /// An alarm started or stopped ringing: says so in a notification and
    /// to the window, or withdraws the notification.
    fn rang(&self, item: &AlarmItem) {
        // The application of the face's window: a face outside one has
        // none to notify through.
        let application = self
            .root()
            .and_downcast::<gtk::Window>()
            .and_then(|window| window.application());
        let identifier = notification(&item.identifier());
        if !item.ringing() {
            if let Some(application) = application {
                application.withdraw_notification(&identifier);
            }
            return;
        }
        if let Some(application) = application {
            let note = gio::Notification::new(&messages::translated(messages::ALARM));
            let name = item.name();
            if !name.is_empty() {
                note.set_body(Some(&name));
            }
            note.set_priority(gio::NotificationPriority::High);
            let target = item.identifier().to_variant();
            note.add_button_with_target_value(
                &messages::translated(messages::STOP),
                "app.stop-alarm",
                Some(&target),
            );
            note.add_button_with_target_value(
                &messages::translated(messages::SNOOZE),
                "app.snooze-alarm",
                Some(&target),
            );
            application.send_notification(Some(&identifier), &note);
        }
        self.emit_by_name::<()>("ring", &[item]);
    }

    /// Says how long until `item` rings, in a toast that replaces the last.
    fn toast(&self, item: &AlarmItem) {
        let (Some(clock), Some(at)) = (self.imp().clock.get(), item.alarm().ring_time()) else {
            return;
        };
        let Some(overlay) = self
            .ancestor(adw::ToastOverlay::static_type())
            .and_downcast::<adw::ToastOverlay>()
        else {
            return;
        };
        self.dismiss(None);
        let until = span::until(at.duration_since(clock.timestamp()));
        let toast = adw::Toast::new(&messages::text(&Text::with(
            messages::ALARM_SET,
            vec![until],
        )));
        overlay.add_toast(toast.clone());
        self.imp().toast.replace(Some((toast, item.clone())));
    }

    /// Dismisses the toast, or only the toast of `item`.
    fn dismiss(&self, item: Option<&AlarmItem>) {
        let imp = self.imp();
        let current = imp.toast.take();
        match (current, item) {
            (Some((toast, of)), Some(item)) if of != *item => {
                imp.toast.replace(Some((toast, of)));
            }
            (Some((toast, _)), _) => toast.dismiss(),
            (None, _) => {}
        }
    }

    /// The text of the current toast, if any.
    #[must_use]
    pub fn toast_title(&self) -> Option<String> {
        self.imp()
            .toast
            .borrow()
            .as_ref()
            .and_then(|(toast, _)| toast.title())
            .map(String::from)
    }

    /// Keeps the alarms in `settings`, the face's.
    fn save(&self, settings: &gio::Settings) {
        let kept: Vec<_> = self
            .alarms()
            .iter()
            .map(|item| record::alarm_record(&item.alarm()))
            .collect();
        settings::written(settings.set_value(keys::ALARMS, &records::written(&kept)));
    }

    /// Opens the dialog that edits an alarm (activating its row).
    #[must_use]
    pub fn edit(&self, identifier: &str) -> Option<AlarmSetup> {
        let item = self.item(identifier)?;
        let clock = self.imp().clock.get()?;
        let others = self
            .alarms()
            .iter()
            .filter(|other| *other != &item)
            .map(AlarmItem::alarm)
            .collect();
        let dialog = AlarmSetup::new(Some(&item), others, clock);
        let identifier = identifier.to_owned();
        dialog.connect_done(glib::clone!(
            #[weak]
            item,
            move |dialog| {
                item.edit(&dialog.alarm());
                dialog.close();
            }
        ));
        dialog.connect_removed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[strong]
            identifier,
            move |dialog| {
                face.remove(&identifier);
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }

    /// Opens the dialog that adds an alarm (`win.new`).
    #[must_use]
    pub fn activate_new(&self) -> Option<AlarmSetup> {
        let clock = self.imp().clock.get()?;
        let others = self.alarms().iter().map(AlarmItem::alarm).collect();
        let dialog = AlarmSetup::new(None, others, clock);
        dialog.connect_done(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |dialog| {
                face.add(dialog.alarm());
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }
}

/// The identifier of an alarm's notification: one per alarm, so that two
/// alarms ringing at once keep both, and one stopped withdraws its own.
#[must_use]
pub fn notification(alarm: &str) -> String {
    format!("alarm-clock-elapsed-{alarm}")
}

#[cfg(test)]
mod tests {
    use super::notification;

    #[test]
    fn each_alarm_has_its_own_notification() {
        assert_eq!(notification("ab12"), "alarm-clock-elapsed-ab12");
    }
}
