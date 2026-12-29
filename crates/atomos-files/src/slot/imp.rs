// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-window-slot.c`,
//! `src/nautilus-files-view.c`; ported to Rust as the tab's template's
//! subclass.
//!
//! The slot's subclass: its template's children, its properties and what
//! it keeps of the place it shows (GNOME Files's
//! `NautilusWindowSlot`, `src/nautilus-window-slot.c`, with its view's
//! parts, `src/nautilus-files-view.c`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::path::PathBuf;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_files_model::location::Location;

use crate::browser::Browser;
use crate::grid_cell::GridCell;
use crate::icon::Icon;
use crate::item::Item;
use crate::thumbnails::Queue;

/// The slot's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Slot)]
#[template(file = "../../data/ui/slot.ui")]
pub struct Slot {
    /// What says a search stopped at its bounds, or a trash is shown
    /// without a disk's whose trash could not be read.
    #[template_child]
    pub(super) incomplete_banner: TemplateChild<adw::Banner>,
    /// The trash's banner, whose button empties it.
    #[template_child]
    pub(super) trash_banner: TemplateChild<adw::Banner>,
    /// The banner of an earlier version of a folder, whose button shows
    /// the folder as it is now.
    #[template_child]
    pub(super) version_banner: TemplateChild<adw::Banner>,
    /// The host of the context menus, around the pages
    /// ([`atomos_desktop_kit::menu::Host`]).
    #[template_child]
    pub(super) menu_host: TemplateChild<adw::Bin>,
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
    /// The settings the views and the browser follow.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The place shown, its items and its history.
    #[property(get, set, construct_only)]
    pub(super) browser: OnceCell<Browser>,
    /// The thumbnails asked for: the window's, which bounds how many
    /// thumbnailers its tabs start at once.
    pub(super) thumbnails: RefCell<Queue>,
    /// The views' selection.
    pub(super) selection: Rows,
    /// The files a selection was asked of that the views did not list yet,
    /// and the place it was asked in: each selected as a reading of that
    /// place lists it. What is listed stays selected by the reading itself,
    /// which keeps its items (`atomos_files_model::reread`).
    pub(super) chosen: RefCell<(Option<Location>, Vec<PathBuf>)>,
    /// Whether the tab itself selects: a change of the selection that is
    /// no choice of the person's.
    pub(super) choosing: Cell<bool>,
    /// The loading page's showing, a second after a read began.
    pub(super) loading: RefCell<Option<glib::SourceId>>,
    /// The place the view was last given the keyboard for: a place read
    /// again -- a change on disk, a reload -- does not take it back.
    pub(super) focused_for: RefCell<Option<Location>>,
    /// What the folder shown is to earlier versions, read once a folder:
    /// the selection changes far more often than the folder.
    pub(super) versions_seen: RefCell<Option<crate::window::Seen>>,
}

/// The views' selection, its items given once the slot is made.
#[derive(Debug)]
pub(super) struct Rows(pub(super) gtk::MultiSelection);

impl Default for Rows {
    fn default() -> Self {
        Self(gtk::MultiSelection::new(None::<gio::ListModel>))
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Slot {
    const NAME: &'static str = "AtomosFilesSlot";
    type Type = super::Slot;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        Item::ensure_type();
        Icon::ensure_type();
        GridCell::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Slot {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().made();
    }

    fn dispose(&self) {
        if let Some(source) = self.loading.take() {
            source.remove();
        }
    }
}

impl WidgetImpl for Slot {}

impl BinImpl for Slot {}
