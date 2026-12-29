// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-window.c`, `src/fr-window-actions-entries.h`;
//! ported to Rust as the subclass of a template, where upstream built the
//! window in code.
//!
//! The window's subclass: its template's children, its properties and its
//! actions (File Roller's `FrWindow`, `src/fr-window.c`, and its
//! actions, `src/fr-window-actions-entries.h`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stacks, held by its widget's struct and each given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::location::{PathBar, ViewOptions};
use atomos_desktop_kit::operations::Indicator;
use atomos_desktop_kit::sidebar::Sidebar;

use crate::item::Item;
use crate::session::Session;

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
    /// The add button.
    #[template_child]
    pub(super) add_button: TemplateChild<gtk::MenuButton>,
    /// Where the archive's folders are, and what is searched.
    #[template_child]
    pub(super) path_bar: TemplateChild<PathBar>,
    /// The entries left out for their names.
    #[template_child]
    pub(super) refused_banner: TemplateChild<adw::Banner>,
    /// The empty page and the archive's.
    #[template_child]
    pub(super) pages: TemplateChild<adw::ViewStack>,
    /// The sidebar and the list.
    #[template_child]
    pub(super) split_view: TemplateChild<adw::OverlaySplitView>,
    /// The sidebar: the archive, and its folders.
    #[template_child]
    pub(super) sidebar: TemplateChild<Sidebar>,
    /// The host of the context menus, around the list
    /// ([`atomos_desktop_kit::menu::Host`]).
    #[template_child]
    pub(super) menu_host: TemplateChild<adw::Bin>,
    /// The list, or what a search that finds nothing says.
    #[template_child]
    pub(super) found: TemplateChild<adw::ViewStack>,
    /// The list.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ColumnView>,
    /// The name column.
    #[template_child]
    pub(super) name_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The size column.
    #[template_child]
    pub(super) size_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The type column.
    #[template_child]
    pub(super) type_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The time column.
    #[template_child]
    pub(super) time_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The location column.
    #[template_child]
    pub(super) path_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The context menu of a file.
    #[template_child]
    pub(super) file_menu: TemplateChild<gio::MenuModel>,
    /// The context menu of a folder.
    #[template_child]
    pub(super) folder_menu: TemplateChild<gio::MenuModel>,
    /// Whether the window is narrow: the list shows its name column alone,
    /// with what the others show in a line under each name.
    #[property(get, set = Self::set_narrow, explicit_notify)]
    pub(super) narrow: Cell<bool>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The archive it shows.
    #[property(get)]
    pub(super) session: Session,
    /// The list's selection.
    pub(super) selection: Rows,
    /// The list's sorter and the handler that writes its sort, which goes
    /// before the list does: a list taken apart drops its columns from its
    /// sort, which is no sort a person chose.
    pub(super) sorting: RefCell<Option<(gtk::ColumnViewSorter, glib::SignalHandlerId)>>,
    /// The toast shown last.
    pub(super) toast: RefCell<Option<adw::Toast>>,
    /// The folder members are opened from, made when first needed and
    /// removed with the window.
    pub(super) opened: RefCell<Option<atomos_syscall_process::temporary::TemporaryDirectory>>,
}

/// The list's selection, its rows given once the window is made.
#[derive(Debug)]
pub(super) struct Rows(pub(super) gtk::MultiSelection);

impl Default for Rows {
    fn default() -> Self {
        Self(gtk::MultiSelection::new(None::<gio::ListModel>))
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosArchiveManagerWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        Item::ensure_type();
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
    fn dispose(&self) {
        // The sort is watched from the window's making on (`made`).
        self.sorting
            .take()
            .into_iter()
            .for_each(|(sorter, handler)| sorter.disconnect(handler));
        // GTK's window forwards its actions' changes from a group that can
        // outlive it: an action that follows a setting would tell a window
        // already gone of the setting's change. The window lets its actions
        // go as it goes.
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
            self.obj().arranged();
        }
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    fn close_request(&self) -> glib::Propagation {
        // A dialog over the window takes the request before it comes here:
        // libadwaita's handler of the signal closes the dialog and stops
        // it, so the window, its work and its members stay (the window
        // tests hold this). Changes being written run on after it closed;
        // the view's work stops with it.
        self.obj().save();
        self.session.close();
        // The members opened from the window go with it.
        if let Some(opened) = self.opened.take() {
            super::removed(self.obj().application(), opened);
        }
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
