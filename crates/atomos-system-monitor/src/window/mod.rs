// SPDX-License-Identifier: GPL-3.0-or-later

//! The window (upstream's `src/interface.cpp`): the three pages, the
//! readings that feed them, and the signals sent to the processes
//! selected.
//!
//! A reading is made each second, as upstream's graphs are, whichever page
//! is shown (upstream's issue #372): its sample feeds the graphs, every
//! third one the table of processes -- upstream's three seconds -- and
//! every fifth the file systems -- upstream's five. `win.refresh` reads
//! everything at once. A reading runs on a worker thread
//! ([`Sampler`]); a second one is not started while one runs.
//!
//! A signal is sent only to the person's own processes: the actions are
//! disabled while another user's process is selected, and the model
//! refuses one before any system call too
//! ([`atomos_system_monitor_model::signal::permitted`]). Upstream reached
//! other users' processes through `pkexec` and a helper running as root;
//! the System Monitor has no privileged path at all. Ending, forcing to
//! stop and pausing are confirmed first, as upstream confirms them;
//! resuming is not. A process that ended meanwhile is no failure: what
//! was asked of it is done.

mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::{journal, window_state};
use atomos_journal::Priority;
use atomos_system_monitor_model::resources;
use atomos_system_monitor_model::sample::{Sample, Source};
use atomos_system_monitor_model::signal::{self, Action, Target};

use crate::messages;
use crate::sampler::{Asked, Reading, Sampler};
use crate::settings::keys;

glib::wrapper! {
    /// The System Monitor's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// How often the system is read: each second, upstream's
/// `graph-update-interval`.
pub const PERIOD: Duration = Duration::from_secs(1);

/// Every how many readings the table of processes is made: upstream's
/// `update-interval` of three seconds.
const TABLE_EVERY: u64 = 3;

/// Every how many readings the file systems are read: upstream's
/// `disks-interval` of five seconds.
const FILE_SYSTEMS_EVERY: u64 = 5;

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

    /// Reads the system now, and then every `period`.
    pub fn start(&self, period: Duration) {
        self.refresh();
        let timer = glib::timeout_add_local(
            period,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    window.tick(false);
                    glib::ControlFlow::Continue
                }
            ),
        );
        if let Some(earlier) = self.imp().timer.replace(Some(timer)) {
            earlier.remove();
        }
    }

    /// Reads everything now: the sample, the table and the file systems.
    pub fn refresh(&self) {
        self.tick(true);
    }

    /// Whether a reading -- of the system, or of the file systems -- runs
    /// now: for the tests.
    #[must_use]
    pub fn is_reading(&self) -> bool {
        let imp = self.imp();
        imp.reading.get() || imp.file_systems_reading.get()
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

    /// Wires what the template cannot: the search's key capture and the
    /// signals' enabled state, both following the page and the selection.
    fn build(&self) {
        let imp = self.imp();
        atomos_desktop_kit::accessible::name_toggle(&imp.menu_button);
        imp.stack.connect_visible_child_name_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.page_changed()
        ));
        imp.processes_page.connect_signallable_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.selection_changed()
        ));
        self.selection_changed();
        self.page_changed();
    }

    /// Binds the page shown to `current-tab`, and whose processes are
    /// shown to `show-whose-processes`, which its stateful action sets.
    fn bind_settings(&self) {
        let imp = self.imp();
        let settings = self.settings();
        settings
            .bind(keys::CURRENT_TAB, &*imp.stack, "visible-child-name")
            .build();
        settings
            .bind(keys::SHOW_WHOSE_PROCESSES, &*imp.processes_page, "whose")
            .get()
            .build();
        self.add_action(&settings.create_action(keys::SHOW_WHOSE_PROCESSES));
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

    /// Enables the signals while the selection is the person's own.
    fn selection_changed(&self) {
        let signallable = self.imp().processes_page.signallable();
        self.action_set_enabled("win.send-signal", signallable);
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

    /// One reading; everything where `everything`, else what this reading's
    /// number asks. A reading asked while one runs is made after it, where
    /// it asked for everything.
    fn tick(&self, everything: bool) {
        let imp = self.imp();
        let Some(sampler) = imp.sampler.borrow().clone() else {
            return;
        };
        if imp.reading.get() {
            imp.refresh_asked.set(imp.refresh_asked.get() || everything);
            return;
        }
        let number = imp.readings.get();
        imp.readings.set(number + 1);
        if (everything || number.is_multiple_of(FILE_SYSTEMS_EVERY))
            && !imp.file_systems_reading.get()
        {
            self.read_file_systems(sampler.clone());
        }
        let asked = Asked {
            table: (everything || number.is_multiple_of(TABLE_EVERY))
                .then(|| imp.table_base.borrow().clone()),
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

    /// Reads the file systems through `sampler`, in a task of their own: a
    /// file system that does not answer holds up only this reading, and
    /// the next is not asked for while it runs.
    fn read_file_systems(&self, sampler: Sampler) {
        self.imp().file_systems_reading.set(true);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let file_systems = sampler.file_systems().await;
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
        if imp.refresh_asked.replace(false) {
            self.refresh();
        }
    }

    /// Hands `reading` to the pages.
    fn take(&self, reading: Reading, own_uid: u32) {
        let imp = self.imp();
        match reading.sample {
            Ok(sample) => {
                if let Some(table) = reading.table {
                    self.omitted(sample.omitted);
                    imp.processes_page.show_table(table, own_uid);
                    imp.table_base.replace(Some(sample.clone()));
                }
                // A sample soon after the last one recorded -- a refresh,
                // or the one after a signal -- adds no point: a rate over
                // a few hundredths of a second is a spike or a dip, and
                // the graphs' sixty points are a minute.
                let due = imp
                    .previous
                    .borrow()
                    .as_ref()
                    .map(|previous| resources::is_due(previous, &sample));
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

    /// Says once, while it lasts, that `omitted` processes are not listed:
    /// in the journal and to the person.
    fn omitted(&self, omitted: usize) {
        let imp = self.imp();
        if omitted == 0 {
            imp.omitted_said.set(false);
            return;
        }
        if !imp.omitted_said.replace(true) {
            journal::say(
                Priority::Warning,
                &format!("{omitted} processes are not listed: more run than the list holds"),
            );
            imp.toasts
                .add_toast(adw::Toast::new(&messages::translated(messages::OMITTED)));
        }
    }

    /// Says that the system could not be read: in the journal each time,
    /// to the person once a window.
    fn failed(&self, error: &dyn std::error::Error) {
        journal::failed(Priority::Warning, "the system could not be read", error);
        let imp = self.imp();
        if !imp.failure_said.replace(true) {
            imp.toasts
                .add_toast(adw::Toast::new(&messages::translated(messages::UNREADABLE)));
        }
    }

    /// Asks to send the signal of `word` to the processes selected:
    /// confirmed first where upstream confirms it.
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
        let Some(confirmation) = action.confirmation(&targets) else {
            self.sent(sampler, targets, action);
            return;
        };
        let dialog = adw::AlertDialog::new(
            Some(&messages::text(&confirmation.question)),
            Some(&messages::translated(confirmation.warning)),
        );
        dialog.add_responses(&[
            ("cancel", &messages::translated(messages::CANCEL)),
            ("apply", &messages::translated(confirmation.button)),
        ]);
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
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let refused = sampler.send(targets, action).await;
                window.refused(&refused);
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
        dialog.add_response("close", &messages::translated(messages::CLOSE));
        dialog.present(Some(self));
    }
}

/// Gives `window` the size it last closed in, as the kit keeps it; says
/// in the journal where the schema lacks the keys.
pub fn remembered(window: &Window, settings: &gio::Settings) {
    said(window_state::remember(window, settings));
}

/// Says in the journal a window's size that is not remembered.
fn said(result: Result<(), window_state::Error>) {
    if let Err(error) = result {
        journal::failed(
            Priority::Warning,
            "the window's size is not remembered",
            &error,
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::window_state;

    use super::said;

    #[test]
    fn a_window_s_size_not_remembered_is_said() {
        said(Err(window_state::Error {
            schema: crate::settings::SCHEMA.to_owned(),
            key: window_state::WIDTH,
        }));
        said(Ok(()));
    }
}
