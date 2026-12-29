// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/proctable.cpp`; ported to Rust as a GTK 4 subclass.
//!
//! The Processes page's subclass: its template's children, its properties
//! and its list.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::processes::Shown;

use crate::columns::Kept;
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
    /// The host of the rows' context menu, around the list.
    #[template_child]
    pub(super) menu_host: TemplateChild<adw::Bin>,
    /// The menu of the selection's actions.
    #[template_child]
    pub(super) signals_button: TemplateChild<gtk::MenuButton>,
    /// The process menu, the rows' context menu too.
    #[template_child]
    pub(super) process_menu: TemplateChild<gio::MenuModel>,
    /// The bar of the selection's actions.
    #[template_child]
    pub(super) action_bar: TemplateChild<gtk::ActionBar>,
    /// Whether the search bar shows.
    #[property(get, set)]
    pub(super) search_mode: Cell<bool>,
    /// Whether the page is narrow, and only Name and CPU shown.
    #[property(get, set = Self::set_narrow)]
    pub(super) narrow: Cell<bool>,
    /// Whether the processes are listed as the tree of their parents.
    #[property(get, set = Self::set_dependencies)]
    pub(super) dependencies: Cell<bool>,
    /// Whether the processes' memory is written in binary units.
    #[property(get, set = Self::set_memory_in_iec)]
    pub(super) memory_in_iec: Cell<bool>,
    /// Whether a signal may be sent to the selection: something is
    /// selected, and all of it is the person's own.
    #[property(get)]
    pub(super) signallable: Cell<bool>,
    /// Whether exactly one process is selected, which a process's dialog
    /// shows.
    #[property(get)]
    pub(super) single: Cell<bool>,
    /// Whether exactly one process is selected and it is the person's own,
    /// whose memory maps and open files the kernel shows.
    #[property(get)]
    pub(super) single_own: Cell<bool>,
    /// Every process of the last table, by its ID and start.
    pub(super) items: RefCell<HashMap<(u32, u64), Process>>,
    /// The processes at the tree's top: every one shown in the flat list.
    pub(super) roots: gio::ListStore,
    /// The selection over the sorted tree.
    pub(super) selection: gtk::MultiSelection,
    /// The tree over the roots and each process's children.
    pub(super) tree: gtk::TreeListModel,
    /// The columns, kept as the person leaves them.
    pub(super) kept: OnceCell<Kept>,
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
        let roots = gio::ListStore::new::<Process>();
        // Every process's children are a list of their own, empty or not:
        // a row is expanded once and shows children that come later.
        let tree = gtk::TreeListModel::new(roots.clone(), false, true, |item| {
            item.downcast_ref::<Process>()
                .map(|process| process.children().upcast())
        });
        Self {
            search_bar: TemplateChild::default(),
            search_entry: TemplateChild::default(),
            column_view: TemplateChild::default(),
            menu_host: TemplateChild::default(),
            signals_button: TemplateChild::default(),
            process_menu: TemplateChild::default(),
            action_bar: TemplateChild::default(),
            search_mode: Cell::default(),
            narrow: Cell::default(),
            dependencies: Cell::default(),
            memory_in_iec: Cell::default(),
            signallable: Cell::default(),
            single: Cell::default(),
            single_own: Cell::default(),
            items: RefCell::default(),
            roots,
            selection: gtk::MultiSelection::new(None::<gio::ListModel>),
            tree,
            kept: OnceCell::default(),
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
        class.install_action("list.context-menu", None, |page, _, _| {
            page.context_menu(None);
        });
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
        self.obj().relaid();
    }

    /// Keeps only Name and CPU where `narrow`.
    fn set_narrow(&self, narrow: bool) {
        self.narrow.set(narrow);
        if let Some(kept) = self.kept.get() {
            kept.set_narrow(narrow);
        }
    }

    /// Lists the processes as a tree where `dependencies`, else flat.
    fn set_dependencies(&self, dependencies: bool) {
        if self.dependencies.replace(dependencies) != dependencies {
            for item in self.items.borrow().values() {
                item.collapsed_once().set(false);
            }
            self.obj().relaid();
        }
    }

    /// Writes the processes' memory in binary units where `iec`.
    fn set_memory_in_iec(&self, iec: bool) {
        if self.memory_in_iec.replace(iec) != iec {
            self.obj().rewritten();
        }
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
