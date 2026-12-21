// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page's subclass: its template's children, its properties
//! and its list.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::processes::Shown;

use crate::process::Process;

/// The Processes page's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::ProcessesPage)]
#[template(file = "../../data/ui/processes_page.ui")]
pub struct ProcessesPage {
    /// The search bar.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// What is searched.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The list.
    #[template_child]
    pub(super) column_view: TemplateChild<gtk::ColumnView>,
    /// The column of the names.
    #[template_child]
    pub(super) name_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the processors' shares.
    #[template_child]
    pub(super) cpu_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the IDs.
    #[template_child]
    pub(super) pid_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the memory.
    #[template_child]
    pub(super) memory_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the disks read.
    #[template_child]
    pub(super) disk_read_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the disks written.
    #[template_child]
    pub(super) disk_write_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The menu of the other signals.
    #[template_child]
    pub(super) signals_button: TemplateChild<gtk::MenuButton>,
    /// The bar of the selection's actions.
    #[template_child]
    pub(super) action_bar: TemplateChild<gtk::ActionBar>,
    /// Whether the search bar shows.
    #[property(get, set)]
    pub(super) search_mode: Cell<bool>,
    /// Whether the page is narrow, and its disk columns hidden.
    #[property(get, set)]
    pub(super) narrow: Cell<bool>,
    /// Whether a signal may be sent to the selection: something is
    /// selected, and all of it is the person's own.
    #[property(get)]
    pub(super) signallable: Cell<bool>,
    /// Every process of the last table, in the order they came.
    pub(super) store: gio::ListStore,
    /// The selection over the sorted and filtered list.
    pub(super) selection: gtk::MultiSelection,
    /// The filter of whose processes and the search.
    pub(super) filter: gtk::CustomFilter,
    /// Whose processes are shown, as `show-whose-processes` words it.
    #[property(get, set = Self::set_whose)]
    pub(super) whose: RefCell<String>,
    /// Whose processes are shown.
    pub(super) shown: Cell<Shown>,
    /// The person's own user ID.
    pub(super) own_uid: Cell<u32>,
    /// What the search asks.
    pub(super) query: RefCell<String>,
}

impl Default for ProcessesPage {
    fn default() -> Self {
        Self {
            search_bar: TemplateChild::default(),
            search_entry: TemplateChild::default(),
            column_view: TemplateChild::default(),
            name_column: TemplateChild::default(),
            cpu_column: TemplateChild::default(),
            pid_column: TemplateChild::default(),
            memory_column: TemplateChild::default(),
            disk_read_column: TemplateChild::default(),
            disk_write_column: TemplateChild::default(),
            signals_button: TemplateChild::default(),
            action_bar: TemplateChild::default(),
            search_mode: Cell::default(),
            narrow: Cell::default(),
            signallable: Cell::default(),
            store: gio::ListStore::new::<Process>(),
            selection: gtk::MultiSelection::new(None::<gio::ListModel>),
            filter: gtk::CustomFilter::default(),
            whose: RefCell::default(),
            shown: Cell::default(),
            own_uid: Cell::default(),
            query: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for ProcessesPage {
    const NAME: &'static str = "AtomosSystemMonitorProcessesPage";
    type Type = super::ProcessesPage;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ProcessesPage {
    /// Shows the processes `word` chooses; a word the schema does not
    /// have shows the person's own.
    fn set_whose(&self, word: String) {
        self.shown.set(word.parse().unwrap_or_default());
        self.whose.replace(word);
        self.obj().refiltered();
    }
}

#[gtk::template_callbacks]
impl ProcessesPage {
    /// The opposite of `value`, which a column's visibility is bound by.
    #[template_callback(function)]
    fn not(value: bool) -> bool {
        !value
    }
}

#[glib::derived_properties]
impl ObjectImpl for ProcessesPage {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().build();
    }
}

impl WidgetImpl for ProcessesPage {}

impl BinImpl for ProcessesPage {}
