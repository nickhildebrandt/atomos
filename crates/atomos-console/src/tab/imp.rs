// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-tab.c`, `src/kgx-simple-tab.c`, `src/kgx-terminal.c`; ported to
//! Rust, one type, its shell started by the host's service, VTE's widget configured in code.
//!
//! The tab's subclass: its template's widgets, what it shows of its
//! terminal, and the shell it was started with.

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use atomos_console_model::link::Flavour;
use atomos_console_model::location::Location;
use gtk::prelude::*;

/// The tab's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Tab)]
#[template(file = "../../data/ui/tab.ui")]
pub struct Tab {
    /// The tab's toasts.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The search in the scrollback.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// The text searched for.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The match before.
    #[template_child]
    pub(super) previous_button: TemplateChild<gtk::Button>,
    /// The match after.
    #[template_child]
    pub(super) next_button: TemplateChild<gtk::Button>,
    /// The terminal.
    #[template_child]
    pub(super) terminal: TemplateChild<vte4::Terminal>,
    /// What ended the shell, or kept it from starting.
    #[template_child]
    pub(super) banner: TemplateChild<adw::Banner>,
    /// The tab's title: its program's, else "Tab" and its number.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// The shell's directory as the window's subtitle shows it; empty where
    /// it is not known, or not on this machine.
    #[property(get)]
    pub(super) subtitle: RefCell<String>,
    /// The shell's directory in full, the tab's tooltip.
    #[property(get)]
    pub(super) tooltip: RefCell<String>,
    /// The status of the commands in it, the bits of
    /// `atomos_console_model::status::Status`.
    #[property(get)]
    pub(super) status: Cell<u32>,
    /// Whether its bell rang in the last half second.
    #[property(get)]
    pub(super) ringing: Cell<bool>,
    /// Whether its shell has ended, or never started.
    #[property(get)]
    pub(super) ended: Cell<bool>,
    /// Whether it closes as its shell ends: a tab of the person's shell
    /// does, a tab of a command stays to show how it ended (upstream's
    /// `close-on-quit`).
    #[property(get, set, construct_only)]
    pub(super) closes_on_exit: Cell<bool>,
    /// The number of its fallback title.
    #[property(get, set, construct_only)]
    pub(super) number: Cell<u32>,
    /// The title it shows until its program sets one: the one given on
    /// the command line, or the window's as the tab opened.
    #[property(get, set, construct_only)]
    pub(super) initial_title: RefCell<Option<String>>,
    /// The settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The title its program set.
    pub(super) program_title: RefCell<Option<String>>,
    /// The shell's directory, as it last reported it.
    pub(super) location: RefCell<Option<Location>>,
    /// The directory the shell was started in, until it reports one.
    pub(super) initial_directory: RefCell<Option<std::path::PathBuf>>,
    /// The unit the shell runs in.
    pub(super) unit: RefCell<Option<String>>,
    /// The unique name of the service that started it, checked as the
    /// image's.
    pub(super) owner: RefCell<Option<String>>,
    /// The system bus the person's manager is anchored on, which the
    /// service's owner is checked by: its window's, given as the shell
    /// starts.
    pub(super) system_bus: RefCell<String>,
    /// The listening for the ends of shells.
    pub(super) ends: RefCell<Option<gio::SignalSubscription>>,
    /// The ends heard before the shell's unit was known: each sender,
    /// unit, `code` and `status`.
    pub(super) early_ends: RefCell<Vec<(String, String, i32, i32)>>,
    /// Whether an inspection of the unit is waiting or running.
    pub(super) inspecting: Cell<bool>,
    /// The tags of the terminal's link patterns, each with its flavour.
    pub(super) patterns: RefCell<Vec<(i32, Flavour)>>,
    /// The link under the pointer where the context menu last opened;
    /// empty, and its actions disabled, where there was none.
    pub(super) link: RefCell<String>,
    /// The handlers on objects that outlive the tab, each with its object.
    pub(super) held: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Tab {
    const NAME: &'static str = "AtomosConsoleTab";
    type Type = super::Tab;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        vte4::Terminal::ensure_type();
        class.bind_template();
        super::actions(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Tab {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().setup();
    }

    /// Lets go of the settings and the style manager.
    fn dispose(&self) {
        for (source, handler) in self.held.take() {
            source.disconnect(handler);
        }
    }
}

impl WidgetImpl for Tab {
    fn grab_focus(&self) -> bool {
        self.terminal.grab_focus()
    }
}

impl BinImpl for Tab {}
