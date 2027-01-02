// SPDX-License-Identifier: GPL-3.0-or-later

//! The state's subclass.

use std::cell::{Cell, RefCell};

use atomos_shell_model::desktop::Desktop;
use atomos_shell_model::launcher::Launchers;
use gio::prelude::*;
use glib::subclass::prelude::*;

use super::{Installed, Sink};
use crate::app_item::AppItem;
use crate::caption_item::CaptionItem;
use crate::launcher_entry::Listening;
use crate::provided::Provided;
use crate::quick_settings::QuickSettings;
use crate::workspace_item::WorkspaceItem;

/// The state's subclass.
#[derive(glib::Properties)]
#[properties(wrapper_type = super::State)]
pub struct State {
    /// Whether the overview is shown.
    #[property(get)]
    pub(super) overview: Cell<bool>,
    /// How many times the overview was left ([`super::State::closings`]).
    pub(super) closings: Cell<u64>,
    /// The index of the switcher's chosen entry; `u32::MAX`, GTK's invalid
    /// position, where none is chosen.
    #[property(get)]
    pub(super) chosen: Cell<u32>,
    /// The chosen entry's name, which the switcher shows under its row.
    #[property(get)]
    pub(super) chosen_name: RefCell<String>,
    /// Whether the search found nothing for a text, every provider
    /// answered.
    #[property(get)]
    pub(super) no_results: Cell<bool>,
    /// Whether the search found nothing yet for a text, and a provider
    /// still owes its answer: what the overview shows it waits for.
    #[property(get)]
    pub(super) answers_awaited: Cell<bool>,
    /// Whether a search is shown in place of the windows.
    #[property(get)]
    pub(super) searching: Cell<bool>,
    /// Whether the overview shows its workspace strip: for more than two
    /// workspaces ([`atomos_shell_model::workspaces::strip_shown`]) or a
    /// window dragged in it, and no search.
    #[property(get)]
    pub(super) strip_shown: Cell<bool>,
    /// The dock's items.
    #[property(get)]
    pub(super) dock: gio::ListStore,
    /// The switcher's entries.
    #[property(get)]
    pub(super) switcher: gio::ListStore,
    /// The overview's captions.
    #[property(get)]
    pub(super) captions: gio::ListStore,
    /// The search's results.
    #[property(get)]
    pub(super) results: gio::ListStore,
    /// The workspaces.
    #[property(get)]
    pub(super) workspaces: gio::ListStore,
    /// Where the desktop is along the workspaces, as the compositor says
    /// at every frame it moves: the active one's index at rest.
    #[property(get)]
    pub(super) workspace_position: Cell<f64>,
    /// What the providers give the shell (decision 0262).
    #[property(get)]
    pub(super) provided: Provided,
    /// The quick settings' sources and commands.
    #[property(get)]
    pub(super) quick_settings: QuickSettings,
    /// Whether the close dialog is shown: over a window whose client does
    /// not answer.
    #[property(get)]
    pub(super) close_dialog_shown: Cell<bool>,
    /// The close dialog's title, the app it is shown for by its name.
    #[property(get)]
    pub(super) close_dialog_title: RefCell<String>,
    /// The window the close dialog is shown over, 0 none: the one a choice
    /// in it names.
    pub(super) close_dialog: Cell<u32>,
    /// The desktop as the compositor last told it.
    pub(super) desktop: RefCell<Desktop>,
    /// The apps installed, with their icons.
    pub(super) installed: RefCell<Vec<Installed>>,
    /// The table of the applications installed, which the apps' list and
    /// search read.
    pub(super) table: RefCell<std::rc::Rc<atomos_desktop_entry::installed::Installed>>,
    /// The follow of that table, while the state reads it again as it
    /// changes.
    pub(super) followed: RefCell<Option<atomos_desktop_kit::installed::Followed>>,
    /// The launcher entries.
    pub(super) launchers: RefCell<Launchers>,
    /// Where requests to the compositor go.
    pub(super) sink: RefCell<Option<Sink>>,
    /// The launcher entries' subscriptions on the session bus, while it
    /// listens.
    pub(super) listening: RefCell<Option<Listening>>,
    /// The session bus, once reached: apps are started over it.
    pub(super) bus: RefCell<Option<gio::DBusConnection>>,
    /// Where the processes' files are read, a launcher entry's sender's
    /// among them: `/proc`, or a test's own.
    pub(super) processes: RefCell<std::path::PathBuf>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            overview: Cell::new(false),
            closings: Cell::new(0),
            chosen: Cell::new(gtk::INVALID_LIST_POSITION),
            chosen_name: RefCell::default(),
            no_results: Cell::new(false),
            answers_awaited: Cell::new(false),
            searching: Cell::new(false),
            strip_shown: Cell::new(false),
            dock: gio::ListStore::new::<AppItem>(),
            switcher: gio::ListStore::new::<AppItem>(),
            captions: gio::ListStore::new::<CaptionItem>(),
            results: gio::ListStore::new::<AppItem>(),
            workspaces: gio::ListStore::new::<WorkspaceItem>(),
            workspace_position: Cell::new(0.0),
            provided: Provided::new(),
            quick_settings: QuickSettings::new(),
            close_dialog_shown: Cell::new(false),
            close_dialog_title: RefCell::default(),
            close_dialog: Cell::new(0),
            desktop: RefCell::default(),
            installed: RefCell::default(),
            table: RefCell::default(),
            followed: RefCell::default(),
            launchers: RefCell::default(),
            sink: RefCell::default(),
            listening: RefCell::default(),
            bus: RefCell::default(),
            processes: RefCell::new(std::path::PathBuf::from("/proc")),
        }
    }
}

impl std::fmt::Debug for State {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("State")
            .field("overview", &self.overview.get())
            .field("desktop", &self.desktop.borrow())
            .finish_non_exhaustive()
    }
}

#[glib::object_subclass]
impl ObjectSubclass for State {
    const NAME: &'static str = "AtomosShellState";
    type Type = super::State;
}

#[glib::derived_properties]
impl ObjectImpl for State {
    fn constructed(&self) {
        self.parent_constructed();
        // The providers' sections come as they answer: whether the search
        // found nothing is decided again with each.
        self.provided.sections().connect_items_changed(glib::clone!(
            #[weak(rename_to = state)]
            self.obj(),
            move |_, _, _, _| state.found_again()
        ));
        // And with the last provider's answer.
        self.provided.connect_answering_notify(glib::clone!(
            #[weak(rename_to = state)]
            self.obj(),
            move |_| state.found_again()
        ));
    }
}
