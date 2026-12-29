// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/procproperties.cpp`, `data/procproperties.ui`; ported
//! to Rust, a dialog renewed with each table, with a banner once the process has ended.
//!
//! A process's properties (upstream's `src/procproperties.cpp` and
//! `data/procproperties.ui`): its ID and user, when it started, its
//! priority and state, its use of the processors and of memory, and its
//! security context, command line, waiting channel and control groups.
//!
//! The dialog shows the row of the last table and the files beyond it
//! that the row does not hold (`Source::details`), read on a worker; each
//! table renews both, as upstream's dialog renewed itself every few
//! seconds. Once the process has ended, or where its files cannot be read,
//! the banner says so and the last values stay.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::priority;
use atomos_system_monitor_model::processes::{Column, Process as Value};
use atomos_system_monitor_model::sample::Details;
use atomos_system_monitor_model::signal::Target;
use atomos_system_monitor_model::text;

use crate::messages::{self, Units};
use crate::process;
use crate::process_dialog;
use crate::sampler::Sampler;

glib::wrapper! {
    /// A process's properties.
    pub struct ProcessProperties(ObjectSubclass<imp::ProcessProperties>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl ProcessProperties {
    /// The properties of `value`, its sizes written in `units`, its details
    /// read through `sampler`.
    #[must_use]
    pub fn new(sampler: Sampler, value: &Value, units: Units) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.units.set(units);
        dialog.set_title(&value.name);
        dialog.shown(value);
        dialog.read_details(&sampler, Target::from(value));
        let _ = imp.sampler.set(sampler);
        dialog
    }

    /// Takes the process's row from a new `table`, and reads its details
    /// again; says that it has ended where the table no longer has it.
    pub fn show_table(&self, table: &[Value]) {
        // A dialog made without its process, as GObject lets any be made,
        // has neither.
        let (Some(target), Some(sampler)) = (self.target(), self.imp().sampler.get()) else {
            return;
        };
        if let Some(value) = table
            .iter()
            .find(|row| row.pid == target.pid && row.start_ticks == target.start_ticks)
        {
            self.shown(value);
            self.read_details(sampler, target);
        } else {
            self.imp().ended.set(true);
            self.say(&messages::translated(messages::ENDED));
        }
    }

    /// Whether its details are being read: for the tests.
    #[must_use]
    pub fn is_reading(&self) -> bool {
        self.imp().reading.get()
    }

    /// What the banner says, where it shows: for the tests.
    #[must_use]
    pub fn banner(&self) -> Option<String> {
        let banner = &self.imp().banner;
        banner.is_revealed().then(|| banner.title().to_string())
    }

    /// The process, as a signal or a read is aimed at it.
    fn target(&self) -> Option<Target> {
        self.imp().value.borrow().as_ref().map(Target::from)
    }

    /// Shows `value`'s row.
    fn shown(&self, value: &Value) {
        let imp = self.imp();
        let units = imp.units.get();
        let size = |bytes: u64| messages::size(bytes, units);
        imp.pid_label.set_label(&value.pid.to_string());
        imp.user_label
            .set_label(&format!("{} ({})", value.user, value.uid));
        // Written as the table writes it.
        imp.started_label.set_label(&process::written(
            value,
            Column::Started,
            units,
            glib::DateTime::now_local().ok().as_ref(),
        ));
        imp.priority_label.set_label(&format!(
            "{} ({})",
            messages::translated(priority::level(value.nice)),
            value.nice
        ));
        imp.status_label
            .set_label(&messages::translated(value.state.status()));
        imp.cpu_label.set_label(&messages::percentage(value.cpu));
        imp.memory_label.set_label(&size(value.memory));
        imp.cpu_time_label
            .set_label(&messages::text(&text::duration(value.cpu_time)));
        imp.virtual_memory_label
            .set_label(&size(value.virtual_memory));
        imp.resident_memory_label
            .set_label(&size(value.resident_memory));
        imp.shared_memory_label
            .set_label(&size(value.shared_memory));
        imp.command_line_row.set_subtitle(&value.arguments);
        imp.value.replace(Some(value.clone()));
    }

    /// Shows what `details` read beyond the row; the dash for what the
    /// kernel did not show.
    fn detailed(&self, details: &Details) {
        let imp = self.imp();
        let known =
            |text: Option<&String>| text.map_or_else(|| messages::NONE.to_owned(), Clone::clone);
        let found = &details.found;
        imp.writable_memory_label
            .set_label(&found.writable.map_or_else(
                || messages::NONE.to_owned(),
                |bytes| messages::size(bytes, imp.units.get()),
            ));
        imp.security_context_row
            .set_subtitle(&known(found.security_context.as_ref()));
        imp.waiting_channel_row
            .set_subtitle(&known(found.waiting_channel.as_ref()));
        imp.control_group_row
            .set_subtitle(&known(found.control_group.as_ref()));
        imp.banner.set_revealed(false);
    }

    /// Says `said` in the banner.
    fn say(&self, said: &str) {
        let banner = &self.imp().banner;
        banner.set_title(said);
        banner.set_revealed(true);
    }

    /// Reads the details of `target` through `sampler` on a worker,
    /// unless a read runs; what it reads is passed over where a table said
    /// meanwhile that the process has ended.
    fn read_details(&self, sampler: &Sampler, target: Target) {
        if self.imp().reading.replace(true) {
            return;
        }
        let sampler = sampler.clone();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            async move {
                let details = sampler.details(target).await;
                dialog.imp().reading.set(false);
                if dialog.imp().ended.get() {
                    return;
                }
                match details {
                    Some(Ok(details)) => dialog.detailed(&details),
                    Some(Err(error)) => {
                        process_dialog::say(
                            &dialog.imp().banner,
                            &error,
                            &mut atomos_journal::Process,
                        );
                    }
                    None => {}
                }
            }
        ));
    }
}
