// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-face.vala`, `data/ui/alarm-face.ui`; ported to Rust, the
//! alarms the alarm service's and the list in the one shape of the four.
//!
//! The alarms (GNOME Clocks' `Alarm.Face`, `src/alarm-face.vala`): a
//! row for each alarm, sorted by its time, the dialogs that add and edit
//! one, the page shown while one rings, and the toast that says how long
//! until an alarm set by a person rings.
//!
//! The alarms are the alarm service's (decision 0138), which keeps them,
//! rings them -- the bell, the notification with Stop and Snooze -- and
//! sets them again when the time is set or the zone changes, also while
//! Clocks is closed. The face shows what the service last said
//! ([`AlarmService`]) and asks it for every change a person makes; an
//! alarm the service says rings brings the ringing page.
//!
//! The list has the one shape of the four (decision 0267,
//! [`crate::overview`]): activating a row edits its alarm, or selects it
//! while the face selects, and alarms deleted come back by the toast's
//! Undo as they were.
//!
//! Upstream also toasted when an alarm was set again by itself: after it
//! was missed, or the zone changed. Only a person's change says when it
//! rings next.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::alarm::{Alarm, State};
use atomos_clocks_model::record;
use atomos_clocks_model::span;
use atomos_clocks_model::text::Text;
use atomos_journal::Priority;
use jiff::Timestamp;

use crate::alarm_item::AlarmItem;
use crate::alarm_row::AlarmRow;
use crate::alarm_service::AlarmService;
use crate::alarm_setup::AlarmSetup;
use crate::clock::Clock;
use crate::selection::Selection;
use crate::{binding, messages, overview};

glib::wrapper! {
    /// The alarms.
    pub struct AlarmFace(ObjectSubclass<imp::AlarmFace>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl AlarmFace {
    /// Shows the alarms `service` holds by `clock`, and follows them.
    pub fn attach(&self, clock: &Clock, service: &AlarmService) {
        let imp = self.imp();
        let _ = imp.clock.set(clock.clone());
        let _ = imp.service.set(service.clone());
        let alarms = self.alarms_store();
        let ordered = gtk::SortListModel::new(Some(alarms.clone()), Some(self.sorter().clone()));
        let selection = imp.selection.clone();
        imp.listbox.bind_model(Some(&ordered), move |item| {
            binding::row_of(item, |item: &AlarmItem| {
                let row = AlarmRow::new(item);
                selection.join(item, &row.select_check(), &row.delete_button());
                row
            })
        });
        imp.listbox.connect_row_activated(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, row| {
                if let Some(item) = row.downcast_ref::<AlarmRow>().and_then(AlarmRow::item) {
                    face.imp()
                        .selection
                        .activated(&item, || drop(face.edit(&item.identifier())));
                }
            }
        ));
        self.imp().selection.follow(alarms);
        alarms
            .bind_property("n-items", &*imp.stack, "visible-child-name")
            .transform_to(|_, count: u32| Some(if count == 0 { "empty" } else { "alarms" }))
            .sync_create()
            .build();
        service.connect_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[strong]
            clock,
            move |service: &AlarmService| face.read(service, &clock)
        ));
        clock.connect_twelve_hour_notify(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.refreshed()
        ));
        clock.connect_zone_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.refreshed()
        ));
        self.read(service, clock);
    }

    /// The store of the alarms, in the order the service holds them.
    fn alarms_store(&self) -> &gio::ListStore {
        self.imp()
            .alarms
            .get_or_init(gio::ListStore::new::<AlarmItem>)
    }

    /// The order of the list, by the alarms' times: a sorter that compares
    /// the items each time, as a numeric sorter's keys are kept, and an
    /// alarm's new time would not move it.
    fn sorter(&self) -> &gtk::CustomSorter {
        self.imp().sorter.get_or_init(|| {
            gtk::CustomSorter::new(|first, second| {
                let minutes =
                    |item: &glib::Object| item.downcast_ref::<AlarmItem>().map(AlarmItem::minutes);
                minutes(first).cmp(&minutes(second)).into()
            })
        })
    }

    /// Shows the alarms as `service` holds them, by `clock`: each kept item
    /// shown anew, a new one added, one gone removed. A record that does
    /// not read is left out, said to the journal.
    fn read(&self, service: &AlarmService, clock: &Clock) {
        let held: Vec<Alarm> = service
            .alarms()
            .iter()
            .filter_map(|kept| {
                record::alarm(kept)
                    .inspect_err(|error| {
                        crate::journal::alarm_record_left_out(
                            &mut atomos_journal::Process,
                            Priority::Warning,
                            format_args!(
                                "an alarm is left out: {}",
                                atomos_desktop_kit::journal::said(error)
                            ),
                        );
                    })
                    .ok()
            })
            .collect();
        let kept = |item: &AlarmItem| held.iter().any(|alarm| alarm.id == item.identifier());
        // One gone is shown off first, so that one that rang stops ringing
        // and its page leaves (F15, F18).
        for gone in self.alarms().into_iter().filter(|item| !kept(item)) {
            let mut off = gone.alarm();
            off.restore(None, State::Ready);
            gone.update(off);
        }
        self.alarms_store()
            .retain(|object| object.downcast_ref::<AlarmItem>().is_some_and(kept));
        for alarm in held {
            match self.item(&alarm.id) {
                Some(item) => item.update(alarm),
                None => self.append(alarm, clock, service),
            }
        }
        self.sorter().changed(gtk::SorterChange::Different);
    }

    /// Whether the service has said what it holds: the face shows nothing
    /// before, and nothing where no service answers.
    #[must_use]
    pub fn is_read(&self) -> bool {
        self.imp().service.get().is_some_and(AlarmService::is_read)
    }

    /// Every alarm's texts anew: the clock's format or zone changed.
    fn refreshed(&self) {
        for item in self.alarms() {
            item.refresh();
        }
    }

    /// The alarms, in the order the service holds them.
    #[must_use]
    pub fn alarms(&self) -> Vec<AlarmItem> {
        self.alarms_store().iter::<AlarmItem>().flatten().collect()
    }

    /// The alarm of an identifier.
    #[must_use]
    pub fn item(&self, identifier: &str) -> Option<AlarmItem> {
        self.alarms()
            .into_iter()
            .find(|item| item.identifier() == identifier)
    }

    /// Adds an alarm `service` holds to the list, shown by `clock`, and
    /// follows it.
    fn append(&self, alarm: Alarm, clock: &Clock, service: &AlarmService) {
        let item = AlarmItem::new(alarm, clock, Some(service));
        item.connect_switched(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |item, active| face.switched(item, active)
        ));
        item.connect_ringing_notify(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |item| {
                if item.ringing() {
                    face.emit_by_name::<()>("ring", &[item]);
                }
            }
        ));
        self.alarms_store().append(&item);
        if item.ringing() {
            self.emit_by_name::<()>("ring", &[&item]);
        }
    }

    /// Asks the service `call`.
    fn ask(&self, call: &Call) {
        if let Some(service) = self.imp().service.get() {
            service.call(call);
        }
    }

    /// Sets `alarm`, new or edited, to ring, and says when it rings.
    pub fn add(&self, alarm: Alarm) {
        let Some(clock) = self.imp().clock.get() else {
            return;
        };
        let mut set = alarm;
        let at = set.reset(&clock.now());
        self.ask(&Call::SetAlarm(record::alarm_record(&set)));
        self.toast(at, &set.id, clock);
    }

    /// Removes an alarm (its row's delete button, or its dialog's).
    pub fn remove(&self, identifier: &str) {
        if let Some(item) = self.item(identifier) {
            drop(self.delete(&[item]));
        }
    }

    /// Deletes `items`, in a toast that offers Undo while it shows, which
    /// sets them again as they were; the toast, where the face is in a
    /// window.
    pub fn delete(&self, items: &[AlarmItem]) -> Option<adw::Toast> {
        if items.is_empty() {
            return None;
        }
        let kept: Vec<Alarm> = items.iter().map(AlarmItem::alarm).collect();
        for item in items {
            let identifier = item.identifier();
            self.dismiss(Some(&identifier));
            self.ask(&Call::RemoveAlarm(identifier));
        }
        overview::offer_undo(
            self,
            messages::ALARMS_DELETED,
            kept.len(),
            glib::clone!(
                #[weak(rename_to = face)]
                self,
                move || {
                    for alarm in &kept {
                        face.ask(&Call::SetAlarm(record::alarm_record(alarm)));
                    }
                }
            ),
            || {},
        )
    }

    /// Deletes the alarms selected.
    pub fn delete_selected(&self) {
        drop(self.delete(&overview::selected(self.alarms_store())));
    }

    /// Whether it selects, and how many of its items are selected.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.imp().selection.clone()
    }

    /// The store the face selects in.
    #[must_use]
    pub fn store(&self) -> gio::ListStore {
        self.alarms_store().clone()
    }

    /// Stops an alarm, answered (`app.stop-alarm`).
    pub fn stop(&self, identifier: &str) {
        self.ask(&Call::StopAlarm(identifier.to_owned()));
    }

    /// Snoozes an alarm (`app.snooze-alarm`), and says when it rings
    /// again.
    pub fn snooze(&self, identifier: &str) {
        if let Some(item) = self.item(identifier).filter(AlarmItem::ringing)
            && let Some(at) = item.alarm().snooze()
        {
            self.toast(at, identifier, &item.clock());
        }
        self.ask(&Call::SnoozeAlarm(identifier.to_owned()));
    }

    /// A person switched an alarm: switched on, the toast says when it
    /// rings; off, its toast is dismissed.
    fn switched(&self, item: &AlarmItem, active: bool) {
        if active {
            let clock = item.clock();
            let at = item.alarm().switch_on(&clock.now());
            self.toast(at, &item.identifier(), &clock);
        } else {
            self.dismiss(Some(&item.identifier()));
        }
    }

    /// Says how long until the alarm `identifier` rings `at` by `clock`,
    /// in a toast that replaces the last.
    fn toast(&self, at: Timestamp, identifier: &str, clock: &Clock) {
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
        self.imp()
            .toast
            .replace(Some((toast, identifier.to_owned())));
    }

    /// Dismisses the toast, or only the toast of the alarm `identifier`.
    fn dismiss(&self, identifier: Option<&str>) {
        let imp = self.imp();
        let current = imp.toast.take();
        match (current, identifier) {
            (Some((toast, of)), Some(identifier)) if of != identifier => {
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
        // The dialog's alarm is the item's, its identifier kept.
        dialog.connect_done(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |dialog| {
                face.add(dialog.alarm());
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
