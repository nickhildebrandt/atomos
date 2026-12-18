// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties and its
//! actions (File Roller 44.8's `FrWindow`, `src/fr-window.c`, and its
//! actions, `src/fr-window-actions-entries.h`).

use std::cell::{OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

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
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The add button.
    #[template_child]
    pub(super) add_button: TemplateChild<gtk::MenuButton>,
    /// The search's toggle.
    #[template_child]
    pub(super) search_button: TemplateChild<gtk::ToggleButton>,
    /// The search bar.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// What the search looks for.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The location bar.
    #[template_child]
    pub(super) location_bar: TemplateChild<gtk::Box>,
    /// The folder shown, as a person types it.
    #[template_child]
    pub(super) location_entry: TemplateChild<gtk::Entry>,
    /// The entries left out for their names.
    #[template_child]
    pub(super) refused_banner: TemplateChild<adw::Banner>,
    /// The empty page and the archive's.
    #[template_child]
    pub(super) pages: TemplateChild<gtk::Stack>,
    /// The sidebar and the list.
    #[template_child]
    pub(super) split_view: TemplateChild<adw::OverlaySplitView>,
    /// The sidebar's folders.
    #[template_child]
    pub(super) sidebar_view: TemplateChild<gtk::ListView>,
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
    /// The bar shown while an operation runs.
    #[template_child]
    pub(super) progress_bar: TemplateChild<gtk::ActionBar>,
    /// What the operation does.
    #[template_child]
    pub(super) progress_message: TemplateChild<gtk::Label>,
    /// How far it is.
    #[template_child]
    pub(super) progress: TemplateChild<gtk::ProgressBar>,
    /// The context menu of a file.
    #[template_child]
    pub(super) file_menu: TemplateChild<gio::MenuModel>,
    /// The context menu of a folder.
    #[template_child]
    pub(super) folder_menu: TemplateChild<gio::MenuModel>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The archive it shows.
    #[property(get)]
    pub(super) session: Session,
    /// The list's selection.
    pub(super) selection: Rows,
    /// The folder members are opened from, made when first needed and
    /// removed with the window.
    pub(super) opened: RefCell<Option<tempfile::TempDir>>,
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
        class.bind_template();
        super::actions::install(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    fn close_request(&self) -> glib::Propagation {
        // A dialog over the window takes the request before it comes here:
        // libadwaita's handler of the signal closes the dialog and stops
        // it, so the window, its work and its members stay (the window
        // tests hold this).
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
