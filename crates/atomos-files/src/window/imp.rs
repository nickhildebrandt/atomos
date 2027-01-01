// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties and its
//! actions (GNOME Files 52.alpha's `NautilusWindow`, `src/nautilus-window.c`,
//! with its slot's and its view's actions, `src/nautilus-window-slot.c` and
//! `src/nautilus-files-view.c`).

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::location::{PathBar, ViewOptions};
use atomos_desktop_kit::operations::Indicator;
use atomos_desktop_kit::sidebar::Sidebar;
use atomos_desktop_kit::tabs::ClosedTabs;
use atomos_files_model::location::Location;
use atomos_files_model::navigation::Navigation;
use atomos_system_clock::SystemClock;

use crate::application::Machine;
use crate::browser::Browser;
use crate::history::History;
use crate::places::Place;
use crate::thumbnails::Queue;

/// The window's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where results and small failures are said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// What sits above the content while the sidebar is not shown: the
    /// primary menu and the operations indicator.
    #[template_child]
    pub(super) unsided: TemplateChild<gtk::Box>,
    /// The View Options' button, which the narrowest width folds into the
    /// primary menu.
    #[template_child]
    pub(super) view_options: TemplateChild<ViewOptions>,
    /// The View Options' menu.
    #[template_child]
    pub(super) view_menu: TemplateChild<gio::MenuModel>,
    /// The sidebar and the content.
    #[template_child]
    pub(super) split_view: TemplateChild<adw::OverlaySplitView>,
    /// The places.
    #[template_child]
    pub(super) sidebar: TemplateChild<Sidebar>,
    /// Where the place is, and what is searched.
    #[template_child]
    pub(super) path_bar: TemplateChild<PathBar>,
    /// The button of the other view.
    #[template_child]
    pub(super) view_button: TemplateChild<gtk::Button>,
    /// The overview of every tab.
    #[template_child]
    pub(super) tab_overview: TemplateChild<adw::TabOverview>,
    /// The tabs, each a [`crate::slot::Slot`].
    #[template_child]
    pub(super) tab_view: TemplateChild<adw::TabView>,
    /// The tab button, which opens the overview below the narrow width.
    #[template_child]
    pub(super) tab_button: TemplateChild<adw::TabButton>,
    /// The context menu of the selection.
    #[template_child]
    pub(super) selection_menu: TemplateChild<gio::MenuModel>,
    /// The context menu of the place.
    #[template_child]
    pub(super) background_menu: TemplateChild<gio::MenuModel>,
    /// The context menu of a place of the sidebar and of a folder of the
    /// path bar.
    #[template_child]
    pub(super) place_menu: TemplateChild<gio::MenuModel>,
    /// Whether the window is narrow: the list shows its name column alone,
    /// with what the others show in a line under each name.
    #[property(get, set = Self::set_narrow, explicit_notify)]
    pub(super) narrow: Cell<bool>,
    /// Whether the window is below the narrow width (R23.7's 600sp), where
    /// the tab bar gives way to the tab button; the breakpoints set it.
    #[property(get, set = Self::set_compact, explicit_notify)]
    pub(super) compact: Cell<bool>,
    /// Whether the window is at its narrowest (400sp), where the View
    /// Options' button gives the tab button room, folded into the primary
    /// menu; the narrowest breakpoint sets it.
    #[property(get, set = Self::set_folded, explicit_notify)]
    pub(super) folded: Cell<bool>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The undo and redo of every window of the application.
    #[property(get, set, construct_only)]
    pub(super) history: OnceCell<History>,
    /// Whether the sidebar shows: the split view's, which `win.show-sidebar`
    /// toggles.
    #[property(get, set)]
    pub(super) sidebar_shown: Cell<bool>,
    /// The sidebar's places, in its order.
    pub(super) places: RefCell<Vec<Place>>,
    /// The handlers the window connected to objects that outlive it --
    /// the application's history, the mount table's monitor -- each with
    /// its object, which it keeps while the window lives; disconnected as
    /// the window goes.
    pub(super) connected: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
    /// The files of the machine Files reads beyond a person's: the
    /// decode helper, the mount table and where the apps are installed.
    pub(super) machine: OnceCell<Machine>,
    /// The machine's clock, which its tabs date files by, held apart from
    /// [`Self::machine`] so that the window is never without one: the
    /// unset clock ([`crate::application::unset_clock`]) until
    /// the window's construction (`Window::without_tabs`) gives the
    /// machine's, before anything reads it.
    pub(super) clock: RefCell<SystemClock>,
    /// The sidebar's section of drives, and how many places come before
    /// them.
    pub(super) drives: RefCell<Option<(atomos_desktop_kit::sidebar::SidebarSection, usize)>>,
    /// How many readings of the mount table have ended, a table that could
    /// not be read too.
    pub(super) drives_read: Cell<u32>,
    /// The thumbnails its tabs ask for, made a few at a time.
    pub(super) thumbnails: Queue,
    /// The toast shown last.
    pub(super) toast: RefCell<Option<adw::Toast>>,
    /// The tabs closed, which Restore Closed Tab opens again.
    pub(super) closed: RefCell<ClosedTabs<Navigation>>,
    /// The tab whose menu is open, which the tab menu's actions act on.
    pub(super) menu_page: RefCell<Option<adw::TabPage>>,
    /// The place whose menu -- a place of the sidebar's, a folder of the
    /// path bar's -- is open, which the place menu's actions act on.
    pub(super) menu_place: RefCell<Option<Location>>,
    /// The bindings of the header to the selected tab's place: the path
    /// bar and the title.
    pub(super) followed: glib::BindingGroup,
    /// The selected tab's place: what is enabled follows it.
    pub(super) browser_signals: glib::SignalGroup,
    /// The selected tab's selection: what is enabled follows it.
    pub(super) selection_signals: glib::SignalGroup,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            toasts: TemplateChild::default(),
            unsided: TemplateChild::default(),
            view_options: TemplateChild::default(),
            view_menu: TemplateChild::default(),
            split_view: TemplateChild::default(),
            sidebar: TemplateChild::default(),
            path_bar: TemplateChild::default(),
            view_button: TemplateChild::default(),
            tab_overview: TemplateChild::default(),
            tab_view: TemplateChild::default(),
            tab_button: TemplateChild::default(),
            selection_menu: TemplateChild::default(),
            background_menu: TemplateChild::default(),
            place_menu: TemplateChild::default(),
            narrow: Cell::default(),
            compact: Cell::default(),
            folded: Cell::default(),
            settings: OnceCell::default(),
            history: OnceCell::default(),
            sidebar_shown: Cell::default(),
            places: RefCell::default(),
            connected: RefCell::default(),
            machine: OnceCell::default(),
            clock: RefCell::new(crate::application::unset_clock()),
            drives: RefCell::default(),
            thumbnails: Queue::default(),
            toast: RefCell::default(),
            closed: RefCell::default(),
            menu_page: RefCell::default(),
            menu_place: RefCell::default(),
            followed: glib::BindingGroup::new(),
            browser_signals: glib::SignalGroup::new::<Browser>(),
            selection_signals: glib::SignalGroup::new::<gtk::MultiSelection>(),
            drives_read: Cell::new(0),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosFilesWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        Indicator::ensure_type();
        PathBar::ensure_type();
        Sidebar::ensure_type();
        ViewOptions::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
        super::actions::install(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().made();
    }

    fn dispose(&self) {
        // Its thumbnails are no longer shown: their helpers end now.
        self.thumbnails.stop();
        for (object, handler) in self.connected.take() {
            object.disconnect(handler);
        }
        self.followed.set_source(None::<&glib::Object>);
        self.browser_signals.set_target(None::<&glib::Object>);
        self.selection_signals.set_target(None::<&glib::Object>);
        // GTK's window forwards its actions' changes from a group that can
        // outlive it: the window lets its actions go as it goes.
        let window = self.obj();
        for name in window.list_actions() {
            window.remove_action(&name);
        }
    }
}

impl Window {
    /// Folds the list's columns into the line under each name, or unfolds
    /// them.
    fn set_narrow(&self, narrow: bool) {
        if self.narrow.replace(narrow) != narrow {
            self.obj().notify_narrow();
            for slot in self.obj().slots() {
                slot.columned(narrow);
            }
        }
    }

    /// Shows the tab button, or hides it, as the width asks.
    fn set_compact(&self, compact: bool) {
        if self.compact.replace(compact) != compact {
            self.obj().notify_compact();
            self.obj().tab_button_shown();
        }
    }

    /// Folds the View Options into the primary menu, or unfolds them, as
    /// the width asks.
    fn set_folded(&self, folded: bool) {
        if self.folded.replace(folded) != folded {
            self.obj().notify_folded();
            self.obj().view_options_folded();
        }
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
