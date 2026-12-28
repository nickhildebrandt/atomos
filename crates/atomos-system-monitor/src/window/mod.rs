// SPDX-License-Identifier: GPL-3.0-or-later

//! The window (upstream's `src/interface.cpp`): the three pages, the
//! readings that feed them, the signals sent to the processes selected,
//! and a process's dialogs.
//!
//! Three readings, each at the interval the preferences set (upstream's
//! `graph-update-interval`, `update-interval` and `disks-interval`, one, three
//! and five seconds at first), whichever page is shown (upstream's issue
//! #372): a look at the machine for the graphs; a look with the processes,
//! for the table -- its interval lengthened while the monitor itself is
//! busy, where the smooth refresh asks (upstream's `SmoothRefresh`); and the
//! file systems. `win.refresh` reads everything at once. A reading runs on a
//! worker thread ([`Sampler`]); a second one is not started while one runs,
//! and what was asked meanwhile is read after it.
//!
//! While the compositor says the window is suspended -- nobody has seen it
//! for a while: it is minimised, on another workspace or covered whole --
//! nothing is read and nothing drawn, and back, everything is read at once
//! and the timers start again, as upstream's `cb_main_window_suspended`
//! freezes and thaws the page shown. Here every reading pauses, since every
//! one runs whichever page is shown; the graphs' first point after the
//! pause is the machine's average over it.
//!
//! A signal is sent only to the person's own processes: the actions are
//! disabled while another user's process is selected, and the model
//! refuses one before any system call too
//! ([`atomos_system_monitor_model::signal::permitted`]). Upstream reached
//! other users' processes through `pkexec` and a helper running as root;
//! the System Monitor has no privileged path at all. Ending, forcing to
//! stop and pausing are confirmed first, as upstream confirms them, unless
//! the preferences turned that off; resuming is not. A process that ended
//! meanwhile is no failure: what was asked of it is done.
//!
//! A process's properties, its memory maps and its open files are each a
//! dialog (the rulebook, R23.8: one deep), for the one process selected;
//! the maps and files only for the person's own, as the kernel shows
//! another's to nobody but its owner.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label;
use atomos_journal::Priority;
use atomos_journal::message::system_monitor::{
    SYSTEM_MONITOR_PROCESSES_OMITTED, SYSTEM_MONITOR_SYSTEM_UNREAD,
};
use atomos_system_monitor_model::processes::Process as Value;
use atomos_system_monitor_model::resources;
use atomos_system_monitor_model::sample::{Sample, Source};
use atomos_system_monitor_model::signal::{self, Action, Target};
use atomos_system_monitor_model::smooth;

use crate::messages;
use crate::process_listing::{Listing, ProcessListing};
use crate::process_properties::ProcessProperties;
use crate::sampler::{Asked, Reading, Sampler};
use crate::settings::{self, keys};

glib::wrapper! {
    /// The System Monitor's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// One of the window's three readings, each at its own interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Schedule {
    /// The graphs': a look at the machine.
    Graphs,
    /// The table's: a look with the processes.
    Table,
    /// The file systems'.
    FileSystems,
}

impl Window {
    /// A window of `application`, keeping its state in `settings`, fed by
    /// `source` where there is one. Nothing is read until [`Window::start`]
    /// or [`Window::refresh`].
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        source: Option<Box<dyn Source>>,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        window.imp().sampler.replace(source.map(Sampler::new));
        window.bind_settings();
        window
    }

    /// Reads everything now, and then each reading at its own interval,
    /// as the preferences set them; a window suspended starts once it is
    /// back.
    pub fn start(&self) {
        let imp = self.imp();
        if imp.suspended.get() {
            imp.paused.set(true);
            return;
        }
        self.refresh();
        for schedule in [Schedule::Graphs, Schedule::Table, Schedule::FileSystems] {
            self.scheduled(schedule);
        }
    }

    /// Reads everything now: the sample, the table and the file systems.
    pub fn refresh(&self) {
        self.read_file_systems();
        self.ask(true);
    }

    /// The compositor said the window is `suspended`, or back: the
    /// readings started pause, or are read at once and start again.
    pub fn suspension_changed(&self, suspended: bool) {
        let imp = self.imp();
        imp.suspended.set(suspended);
        if suspended {
            let timers = imp.timers.take();
            if !timers.is_empty() {
                imp.paused.set(true);
            }
            for (_, timer) in timers {
                timer.remove();
            }
        } else if imp.paused.replace(false) {
            self.start();
        }
    }

    /// Whether the readings wait for the window's return from its
    /// suspension: for the tests.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.imp().paused.get()
    }

    /// Whether a reading -- of the system, or of the file systems -- runs
    /// now: for the tests.
    #[must_use]
    pub fn is_reading(&self) -> bool {
        let imp = self.imp();
        imp.reading.get() || imp.file_systems_reading.get()
    }

    /// Whether signals are being sent now, what refused them not yet said:
    /// for the tests.
    #[must_use]
    pub fn is_sending(&self) -> bool {
        self.imp().sending.get() > 0
    }

    /// The interval of the table's readings now, which the smooth refresh
    /// lengthens while the monitor itself is busy: for the tests.
    #[must_use]
    pub fn table_interval(&self) -> u32 {
        self.imp().smooth.borrow().interval()
    }

    /// The Processes page.
    #[must_use]
    pub fn processes_page(&self) -> crate::processes_page::ProcessesPage {
        self.imp().processes_page.clone()
    }

    /// The Resources page.
    #[must_use]
    pub fn resources_page(&self) -> crate::resources_page::ResourcesPage {
        self.imp().resources_page.clone()
    }

    /// The File Systems page.
    #[must_use]
    pub fn file_systems_page(&self) -> crate::file_systems_page::FileSystemsPage {
        self.imp().file_systems_page.clone()
    }

    /// The page shown: `resources`, `processes` or `disks`.
    #[must_use]
    pub fn page(&self) -> String {
        self.imp()
            .stack
            .visible_child_name()
            .map_or_else(String::new, String::from)
    }

    /// Shows the page named `name` without keeping it as the page to open
    /// at next: the command line's choice (the rulebook, R8.3).
    pub fn show_page_once(&self, name: &str) {
        let imp = self.imp();
        if self.page() != name {
            imp.page_unsaved.set(true);
            imp.stack.set_visible_child_name(name);
        }
    }

    /// The process properties dialog shown, where one is: for the tests.
    #[must_use]
    pub fn properties(&self) -> Option<ProcessProperties> {
        self.imp().properties.upgrade()
    }

    /// Wires what the template cannot: the search's key capture and the
    /// actions' enabled state, both following the page and the selection,
    /// and the readings, following the window's suspension.
    fn build(&self) {
        let imp = self.imp();
        self.connect_suspended_notify(|window| {
            window.suspension_changed(window.is_suspended());
        });
        imp.stack.connect_visible_child_name_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.page_changed()
        ));
        for notified in ["signallable", "single", "single-own"] {
            imp.processes_page.connect_notify_local(
                Some(notified),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| window.selection_changed()
                ),
            );
        }
        self.selection_changed();
        self.page_changed();
    }

    /// Binds the window to its settings: the page shown, whose processes,
    /// the tree, the units, the columns kept, the readings' intervals; the
    /// Resources page binds its own.
    fn bind_settings(&self) {
        let imp = self.imp();
        let settings = self.settings();
        settings
            .bind(keys::CURRENT_TAB, &*imp.stack, "visible-child-name")
            .get()
            .build();
        imp.stack.connect_visible_child_name_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.page_kept()
        ));
        settings
            .bind(keys::SHOW_WHOSE_PROCESSES, &*imp.processes_page, "whose")
            .get()
            .build();
        settings
            .bind(
                keys::SHOW_DEPENDENCIES,
                &*imp.processes_page,
                "dependencies",
            )
            .get()
            .build();
        settings
            .bind(
                keys::PROCESS_MEMORY_IN_IEC,
                &*imp.processes_page,
                "memory-in-iec",
            )
            .get()
            .build();
        for key in [
            keys::SHOW_WHOSE_PROCESSES,
            keys::SHOW_DEPENDENCIES,
            keys::SHOW_ALL_FS,
            keys::CPU_SMOOTH_GRAPH,
            keys::CPU_STACKED_AREA_CHART,
            keys::LOGARITHMIC_SCALE,
        ] {
            atomos_desktop_kit::settings::action(self, &settings, key);
        }
        let processes = imp.processes_page.keep(settings.child(settings::PROCESSES));
        self.insert_action_group(crate::processes_page::ACTIONS, Some(&processes.actions()));
        label::append_submenu(
            &imp.view_menu,
            messages::INFORMATION_FIELDS,
            &processes.menu(),
            messages::translated,
        );
        let file_systems = imp
            .file_systems_page
            .keep(settings.child(settings::FILE_SYSTEMS));
        self.insert_action_group(
            crate::file_systems_page::ACTIONS,
            Some(&file_systems.actions()),
        );
        label::append_submenu(
            &imp.file_systems_menu,
            messages::INFORMATION_FIELDS,
            &file_systems.menu(),
            messages::translated,
        );
        imp.kept.replace(vec![processes, file_systems]);
        imp.resources_page.bind_settings(&settings);
        self.bind_intervals(&settings);
        settings.connect_changed(
            Some(keys::GRAPH_DATA_POINTS),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |settings, key| window.points_changed(settings, key)
            ),
        );
        settings.connect_changed(
            Some(keys::SHOW_ALL_FS),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.read_file_systems()
            ),
        );
        self.points_changed(&settings, keys::GRAPH_DATA_POINTS);
    }

    /// Starts the table's smooth refresh at the interval a person chose,
    /// and follows each interval's setting, and the smooth refresh's.
    fn bind_intervals(&self, settings: &gio::Settings) {
        self.imp().smooth.replace(smooth::Refresh::new(milliseconds(
            settings,
            keys::UPDATE_INTERVAL,
        )));
        for (key, schedule) in [
            (keys::GRAPH_UPDATE_INTERVAL, Schedule::Graphs),
            (keys::UPDATE_INTERVAL, Schedule::Table),
            (keys::DISKS_INTERVAL, Schedule::FileSystems),
        ] {
            settings.connect_changed(
                Some(key),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |settings, key| window.interval_changed(settings, key, schedule)
                ),
            );
        }
        // Smooth refresh turned on or off starts again from the interval a
        // person chose: turned off, a table lengthened while the monitor was
        // busy is read at that interval again, not at the longer one.
        settings.connect_changed(
            Some(keys::SMOOTH_REFRESH),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |settings, _| {
                    window.interval_changed(settings, keys::UPDATE_INTERVAL, Schedule::Table);
                }
            ),
        );
    }

    /// Keeps the page a person turned to as the page to open at next, but
    /// the one the command line chose (R4.5: a write that depends on where
    /// the change came from).
    fn page_kept(&self) {
        let imp = self.imp();
        if imp.page_unsaved.replace(false) {
            return;
        }
        let page = self.page();
        let settings = self.settings();
        if settings.string(keys::CURRENT_TAB) != page {
            settings::kept(
                settings.set_string(keys::CURRENT_TAB, &page),
                &mut atomos_journal::Process,
            );
        }
    }

    /// Takes the reading `schedule` at its new interval, the setting `key`
    /// of `settings`.
    fn interval_changed(&self, settings: &gio::Settings, key: &str, schedule: Schedule) {
        if schedule == Schedule::Table {
            self.imp()
                .smooth
                .replace(smooth::Refresh::new(milliseconds(settings, key)));
        }
        self.rescheduled(schedule);
    }

    /// Restarts the timer of `schedule` at its interval now, where it runs:
    /// a window not started, or paused, has none; a paused one starts at
    /// the intervals as they are then.
    fn rescheduled(&self, schedule: Schedule) {
        if self
            .imp()
            .timers
            .borrow()
            .iter()
            .any(|(own, _)| *own == schedule)
        {
            self.scheduled(schedule);
        }
    }

    /// Gives the graphs the points the setting `key` of `settings` says,
    /// keeping the newest.
    fn points_changed(&self, settings: &gio::Settings, key: &str) {
        let imp = self.imp();
        let points = usize::try_from(settings.int(key)).unwrap_or(0);
        imp.resources.borrow_mut().resize(points);
        imp.resources_page.show(&imp.resources.borrow());
    }

    /// (Re)starts the timer of `schedule`, at its interval now.
    fn scheduled(&self, schedule: Schedule) {
        let imp = self.imp();
        let settings = self.settings();
        let interval = match schedule {
            Schedule::Graphs => milliseconds(&settings, keys::GRAPH_UPDATE_INTERVAL),
            Schedule::Table => imp.smooth.borrow().interval(),
            Schedule::FileSystems => milliseconds(&settings, keys::DISKS_INTERVAL),
        };
        let timer = glib::timeout_add_local(
            Duration::from_millis(u64::from(interval)),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    match schedule {
                        Schedule::Graphs => window.ask(false),
                        Schedule::Table => window.ask(true),
                        Schedule::FileSystems => window.read_file_systems(),
                    }
                    glib::ControlFlow::Continue
                }
            ),
        );
        let mut timers = imp.timers.borrow_mut();
        if let Some(at) = timers.iter().position(|(own, _)| *own == schedule) {
            let (_, earlier) = timers.remove(at);
            earlier.remove();
        }
        timers.push((schedule, timer));
    }

    /// Captures typing into the search on the Processes page alone: a
    /// mirror, since a key capture widget is a call (R4.5).
    fn page_changed(&self) {
        let imp = self.imp();
        let searched = self.page() == "processes";
        imp.processes_page
            .set_key_capture(searched.then_some(self.upcast_ref::<gtk::Widget>()));
        if !searched {
            imp.processes_page.set_search_mode(false);
        }
    }

    /// Enables the signals while the selection is the person's own, a
    /// process's properties while one process is selected, and its memory
    /// maps and open files while it is the person's own.
    fn selection_changed(&self) {
        let page = &self.imp().processes_page;
        self.action_set_enabled("win.send-signal", page.signallable());
        self.action_set_enabled("win.process-properties", page.single());
        self.action_set_enabled("win.memory-maps", page.single_own());
        self.action_set_enabled("win.open-files", page.single_own());
    }

    /// Shows the Processes page with its search open.
    fn search(&self) {
        let imp = self.imp();
        imp.stack.set_visible_child_name("processes");
        imp.processes_page.set_search_mode(true);
    }

    /// Shows the page named `name`.
    fn show_page(&self, name: &str) {
        self.imp().stack.set_visible_child_name(name);
    }

    /// One reading of the system, with the table where `table` asks; one
    /// asked while one runs is made after it, what both asked for merged.
    fn ask(&self, table: bool) {
        let imp = self.imp();
        let Some(sampler) = imp.sampler.borrow().clone() else {
            return;
        };
        if imp.reading.get() {
            imp.asked.set(true);
            imp.table_asked.set(imp.table_asked.get() || table);
            return;
        }
        let settings = self.settings();
        let asked = Asked {
            table: table.then(|| imp.table_base.borrow().clone()),
            extras: imp.processes_page.extras(),
            divided: settings.boolean(keys::SOLARIS_MODE),
        };
        imp.reading.set(true);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let reading = sampler.read(asked).await;
                window.read(reading, sampler.own_uid());
            }
        ));
    }

    /// Reads the file systems -- every one where `show-all-fs` asks -- in a
    /// task of their own: a file system that does not answer holds up only
    /// this reading, and the next is not asked for while it runs.
    fn read_file_systems(&self) {
        let imp = self.imp();
        let Some(sampler) = imp.sampler.borrow().clone() else {
            return;
        };
        if imp.file_systems_reading.replace(true) {
            return;
        }
        let all = self.settings().boolean(keys::SHOW_ALL_FS);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let file_systems = sampler.file_systems(all).await;
                window.imp().file_systems_reading.set(false);
                match file_systems {
                    Some(Ok(file_systems)) => window.imp().file_systems_page.show(&file_systems),
                    Some(Err(error)) => window.failed(&error),
                    None => {}
                }
            }
        ));
    }

    /// Hands what `reading` brought to the pages, for the person of
    /// `own_uid`; then makes the reading asked meanwhile.
    fn read(&self, reading: Option<Reading>, own_uid: u32) {
        let imp = self.imp();
        imp.reading.set(false);
        if let Some(reading) = reading {
            self.take(reading, own_uid);
        }
        if imp.asked.replace(false) {
            self.ask(imp.table_asked.replace(false));
        }
    }

    /// Hands `reading` to the pages.
    fn take(&self, reading: Reading, own_uid: u32) {
        let imp = self.imp();
        match reading.sample {
            Ok(sample) => {
                if let Some(table) = reading.table {
                    self.omitted(sample.omitted);
                    self.smoothed(&table, &sample);
                    if let Some(properties) = imp.properties.upgrade() {
                        properties.show_table(&table);
                    }
                    imp.processes_page.show_table(table, own_uid);
                    imp.table_base.replace(Some(sample.clone()));
                }
                // A sample soon after the last one recorded -- a refresh,
                // or the one after a signal -- adds no point: a rate over
                // a few hundredths of a second is a spike or a dip, and
                // the graphs' points are their interval apart.
                let period =
                    centiseconds(milliseconds(&self.settings(), keys::GRAPH_UPDATE_INTERVAL));
                let due = imp
                    .previous
                    .borrow()
                    .as_ref()
                    .map(|previous| resources::is_due(previous, &sample, period));
                if due == Some(false) {
                    return;
                }
                if let Some(previous) = imp.previous.borrow().as_ref() {
                    imp.resources.borrow_mut().record(previous, &sample);
                    imp.resources_page.show(&imp.resources.borrow());
                }
                // The graphs need no process of it.
                imp.previous.replace(Some(Sample {
                    processes: Vec::new(),
                    ..sample
                }));
            }
            Err(error) => self.failed(&error),
        }
    }

    /// Lengthens or shortens the table's interval by the monitor's own
    /// share of the processors in `table`, where `smooth-refresh` asks
    /// (upstream's `SmoothRefresh`).
    fn smoothed(&self, table: &[Value], sample: &Sample) {
        let imp = self.imp();
        let settings = self.settings();
        if !settings.boolean(keys::SMOOTH_REFRESH) {
            return;
        }
        let own = std::process::id();
        let Some(share) = table.iter().find(|row| row.pid == own).map(|row| row.cpu) else {
            return;
        };
        // Upstream measures its own share of the whole machine, whatever
        // the processors' count divides.
        let share = if settings.boolean(keys::SOLARIS_MODE) {
            share
        } else {
            share / f64::from(u32::try_from(sample.cpus.each.len().max(1)).unwrap_or(u32::MAX))
        };
        let before = imp.smooth.borrow().interval();
        let after = imp.smooth.borrow_mut().next(share);
        if after != before {
            self.rescheduled(Schedule::Table);
        }
    }

    /// Says once, while it lasts, that `omitted` processes are not listed:
    /// in the journal and to the person.
    fn omitted(&self, omitted: usize) {
        let imp = self.imp();
        if omitted == 0 {
            imp.omitted_said.set(false);
            return;
        }
        if !imp.omitted_said.replace(true) {
            atomos_journal::say(
                Priority::Warning,
                &SYSTEM_MONITOR_PROCESSES_OMITTED,
                format_args!("{omitted} processes are not listed: more run than the list holds"),
            );
            imp.toasts
                .add_toast(adw::Toast::new(&messages::translated(messages::OMITTED)));
        }
    }

    /// Says that the system could not be read: in the journal each time,
    /// to the person once a window.
    fn failed(&self, error: &dyn std::error::Error) {
        atomos_journal::say(
            Priority::Warning,
            &SYSTEM_MONITOR_SYSTEM_UNREAD,
            format_args!(
                "the system could not be read: {}",
                atomos_error::said(error)
            ),
        );
        let imp = self.imp();
        if !imp.failure_said.replace(true) {
            imp.toasts
                .add_toast(adw::Toast::new(&messages::translated(messages::UNREADABLE)));
        }
    }

    /// Shows the properties of the one process selected.
    fn process_properties(&self) {
        let imp = self.imp();
        if let (Some(sampler), Some(value)) = (
            imp.sampler.borrow().clone(),
            imp.processes_page.selected_process(),
        ) {
            let dialog = ProcessProperties::new(sampler, &value, imp.processes_page.units());
            dialog.present(Some(self));
            imp.properties.set(Some(&dialog));
        }
    }

    /// Shows `listing` of the one process selected: its memory maps or its
    /// open files.
    fn listed(&self, listing: Listing) {
        let imp = self.imp();
        if let (Some(sampler), Some(value)) = (
            imp.sampler.borrow().clone(),
            imp.processes_page.selected_process(),
        ) {
            ProcessListing::new(sampler, &value, listing).present(Some(self));
        }
    }

    /// Asks to send the signal of `word` to the processes selected:
    /// confirmed first where upstream confirms it and `kill-dialog` asks.
    fn send_signal(&self, word: &str) {
        let Ok(action) = word.parse::<Action>() else {
            return;
        };
        let Some(sampler) = self.imp().sampler.borrow().clone() else {
            return;
        };
        let targets = self.imp().processes_page.selected();
        if targets.is_empty() {
            return;
        }
        let confirmation = action
            .confirmation(&targets)
            .filter(|_| self.settings().boolean(keys::KILL_DIALOG));
        let Some((confirmation, sending)) = confirmation.zip(messages::sending(action)) else {
            self.sent(sampler, targets, action);
            return;
        };
        let dialog = adw::AlertDialog::new(
            Some(&messages::text(&confirmation.question)),
            Some(&messages::translated(confirmation.warning)),
        );
        label::add_responses(
            &dialog,
            &[("cancel", messages::CANCEL), ("apply", sending)],
            messages::translated,
        );
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("apply", adw::ResponseAppearance::Destructive);
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, response| {
                    if response == "apply" {
                        window.sent(sampler.clone(), targets.clone(), action);
                    }
                }
            ),
        );
        dialog.present(Some(self));
    }

    /// Sends `action` to `targets` through `sampler`, says what could not
    /// be sent, and reads the processes again.
    fn sent(&self, sampler: Sampler, targets: Vec<Target>, action: Action) {
        let sending = &self.imp().sending;
        sending.set(sending.get().saturating_add(1));
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let refused = sampler.send(targets, action).await;
                window.refused(&refused);
                let sending = &window.imp().sending;
                sending.set(sending.get().saturating_sub(1));
                window.refresh();
            }
        ));
    }

    /// Says which processes refused a signal, and why: an alert, as
    /// upstream's; a process that ended meanwhile is no failure.
    fn refused(&self, refused: &[(Target, signal::Error)]) {
        let said: Vec<String> = refused
            .iter()
            .filter(|(_, error)| !matches!(error, signal::Error::Gone))
            .map(|(target, error)| {
                messages::filled(
                    signal::KILL_FAILED,
                    &[
                        &target.pid.to_string(),
                        &messages::reason(error.errno().raw_os_error()),
                    ],
                )
            })
            .collect();
        if said.is_empty() {
            return;
        }
        let dialog = adw::AlertDialog::new(
            Some(&messages::translated(signal::CANNOT_KILL)),
            Some(&said.join("\n")),
        );
        label::add_responses(&dialog, &[("close", messages::CLOSE)], messages::translated);
        dialog.present(Some(self));
    }

    /// Writes the widths of both tables' columns: when the window closes.
    fn remember_widths(&self) {
        for kept in self.imp().kept.borrow().iter() {
            kept.remember_widths();
        }
    }
}

/// The setting `key` of `settings`, an interval in milliseconds; a negative
/// one, which the schema's range refuses, nought.
fn milliseconds(settings: &gio::Settings, key: &str) -> u32 {
    u32::try_from(settings.int(key)).unwrap_or(0)
}

/// `milliseconds` in centiseconds, the kernel's clock's unit.
fn centiseconds(milliseconds: u32) -> u64 {
    u64::from(milliseconds / 10)
}

#[cfg(test)]
mod tests {
    use super::centiseconds;

    #[test]
    fn an_interval_is_counted_in_the_kernel_s_centiseconds() {
        assert_eq!(centiseconds(1000), 100);
        assert_eq!(centiseconds(55), 5);
    }
}
