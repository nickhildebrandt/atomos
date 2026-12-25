// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties and its
//! actions (GNOME Files 52.alpha's `NautilusWindow`, `src/nautilus-window.c`,
//! with its slot's and its view's actions, `src/nautilus-window-slot.c` and
//! `src/nautilus-files-view.c`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::path::PathBuf;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::location::{PathBar, ViewOptions};
use atomos_desktop_kit::operations::Indicator;
use atomos_desktop_kit::sidebar::Sidebar;

use crate::browser::Browser;
use crate::grid_cell::GridCell;
use crate::history::History;
use crate::icon::Icon;
use crate::item::Item;
use crate::places::Place;
use crate::thumbnails::Queue;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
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
    /// What says a search stopped at its bounds.
    #[template_child]
    pub(super) incomplete_banner: TemplateChild<adw::Banner>,
    /// The trash's banner, whose button empties it.
    #[template_child]
    pub(super) trash_banner: TemplateChild<adw::Banner>,
    /// The host of the context menus, around the pages
    /// ([`atomos_desktop_kit::menu::Host`]).
    #[template_child]
    pub(super) menu_host: TemplateChild<adw::Bin>,
    /// The banner of an earlier version of a folder, whose button shows
    /// the folder as it is now.
    #[template_child]
    pub(super) version_banner: TemplateChild<adw::Banner>,
    /// The grid, the list, or the page that says why there are no items.
    #[template_child]
    pub(super) pages: TemplateChild<adw::ViewStack>,
    /// The grid.
    #[template_child]
    pub(super) grid: TemplateChild<gtk::GridView>,
    /// The list.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ColumnView>,
    /// The list's location column, shown where files of many folders are
    /// listed.
    #[template_child]
    pub(super) location_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The list's size column.
    #[template_child]
    pub(super) size_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The list's modification column.
    #[template_child]
    pub(super) modified_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The page of a place without items.
    #[template_child]
    pub(super) empty_page: TemplateChild<adw::StatusPage>,
    /// The page of a place being read past a second.
    #[template_child]
    pub(super) loading_page: TemplateChild<adw::StatusPage>,
    /// The context menu of the selection.
    #[template_child]
    pub(super) selection_menu: TemplateChild<gio::MenuModel>,
    /// The context menu of the place.
    #[template_child]
    pub(super) background_menu: TemplateChild<gio::MenuModel>,
    /// Whether the window is narrow: the list shows its name column alone,
    /// with what the others show in a line under each name.
    #[property(get, set = Self::set_narrow, explicit_notify)]
    pub(super) narrow: Cell<bool>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The undo and redo of every window of the application.
    #[property(get, set, construct_only)]
    pub(super) history: OnceCell<History>,
    /// The place shown and its items.
    #[property(get, set, construct_only)]
    pub(super) browser: OnceCell<Browser>,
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
    /// The mount table the drives come from.
    pub(super) mount_table: RefCell<PathBuf>,
    /// Where the apps that offer actions on files are installed.
    pub(super) installed: RefCell<PathBuf>,
    /// The sidebar's section of drives, and how many places come before
    /// them.
    pub(super) drives: RefCell<Option<(atomos_desktop_kit::sidebar::SidebarSection, usize)>>,
    /// The thumbnails asked for, made a few at a time.
    pub(super) thumbnails: Queue,
    /// The views' selection.
    pub(super) selection: Rows,
    /// The toast shown last.
    pub(super) toast: RefCell<Option<adw::Toast>>,
    /// The loading page's showing, a second after a read began.
    pub(super) loading: RefCell<Option<glib::SourceId>>,
    /// The place the view was last given the keyboard for: a place read
    /// again -- a change on disk, a reload -- does not take it back.
    pub(super) focused_for: RefCell<Option<atomos_files_model::location::Location>>,
    /// What the folder shown is to earlier versions, read once a folder:
    /// the selection changes far more often than the folder.
    pub(super) versions_seen: RefCell<Option<super::actions::Seen>>,
}

/// The views' selection, its items given once the window is made.
#[derive(Debug)]
pub(super) struct Rows(pub(super) gtk::MultiSelection);

impl Default for Rows {
    fn default() -> Self {
        Self(gtk::MultiSelection::new(None::<gio::ListModel>))
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosFilesWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        Item::ensure_type();
        Icon::ensure_type();
        GridCell::ensure_type();
        Indicator::ensure_type();
        PathBar::ensure_type();
        Sidebar::ensure_type();
        ViewOptions::ensure_type();
        class.bind_template();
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
        if let Some(source) = self.loading.take() {
            source.remove();
        }
        for (object, handler) in self.connected.take() {
            object.disconnect(handler);
        }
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
            self.obj().columned();
        }
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
