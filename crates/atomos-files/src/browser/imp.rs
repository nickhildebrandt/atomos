// SPDX-License-Identifier: GPL-3.0-or-later

//! The browser's subclass.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_files_model::location::Location;
use atomos_files_model::navigation::Navigation;
use atomos_system_clock::SystemClock;

use super::State;
use crate::item::Item;

/// The browser's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Browser)]
pub struct Browser {
    /// What the path bar shows after its root crumb: the place's path below
    /// the root, `/` and the names joined by `/`.
    #[property(get, set)]
    pub(super) location: RefCell<String>,
    /// The path bar's root crumb's name.
    #[property(get, set)]
    pub(super) root_label: RefCell<String>,
    /// The path bar's root crumb's icon.
    #[property(get, set)]
    pub(super) root_icon_name: RefCell<String>,
    /// The window's title: the place's name.
    #[property(get, set)]
    pub(super) title: RefCell<String>,
    /// The place written out as a person types it: a folder's path, else
    /// the view's location (`trash:///`); the path bar's entry starts
    /// from it, and a tab's tooltip says it.
    #[property(get, set)]
    pub(super) address: RefCell<String>,
    /// What is searched; empty while nothing is.
    #[property(get, set = Self::set_query, explicit_notify)]
    pub(super) query: RefCell<String>,
    /// Whether hidden files are shown.
    #[property(get, set = Self::set_show_hidden, explicit_notify)]
    pub(super) show_hidden: Cell<bool>,
    /// What the view shows: its items, or a page that says why there are
    /// none.
    #[property(get, set, builder(State::Loading))]
    pub(super) state: Cell<State>,
    /// Whether the place is shown in part: what [`Self::gaps`] says is
    /// left out.
    #[property(get, set)]
    pub(super) incomplete: Cell<bool>,
    /// What the place shown leaves out, said in one text: the sentences of
    /// [`Self::gaps`], the banner's title over the items.
    #[property(get, set)]
    pub(super) incompleteness: RefCell<String>,
    /// What the place shown leaves out, one sentence each.
    pub(super) gaps: RefCell<Vec<String>>,
    /// How far a place is read.
    pub(super) bounds: Cell<super::Bounds>,
    /// Why the place could not be read, in the person's words, where it
    /// could not.
    #[property(get, set)]
    pub(super) failure: RefCell<String>,
    /// Whether the place has a place before it in the history.
    #[property(get, set)]
    pub(super) can_go_back: Cell<bool>,
    /// Whether the place has a place after it in the history.
    #[property(get, set)]
    pub(super) can_go_forward: Cell<bool>,
    /// Whether the place has a folder above it.
    #[property(get, set)]
    pub(super) can_go_up: Cell<bool>,
    /// Whether the place is a folder files can be put in.
    #[property(get, set)]
    pub(super) folder_shown: Cell<bool>,
    /// The place shown, and the places before and after it.
    pub(super) navigation: RefCell<Navigation>,
    /// The person's home folder.
    pub(super) home: RefCell<PathBuf>,
    /// The mount table the person's trash finds the other file systems'
    /// trashes by.
    pub(super) mount_table: RefCell<PathBuf>,
    /// The items of the place.
    pub(super) store: gio::ListStore,
    /// The hidden items left out unless they are shown; its function is
    /// the browser's, given once it is made.
    pub(super) filter: gtk::CustomFilter,
    /// The items, without the hidden ones unless shown.
    pub(super) filtered: gtk::FilterListModel,
    /// The order the views show; its function is the browser's, given
    /// once it is made.
    pub(super) sorter: gtk::CustomSorter,
    /// The items, filtered and sorted.
    pub(super) sorted: gtk::SortListModel,
    /// What the views sort by, and whether reversed.
    pub(super) sort: Cell<(crate::settings::SortColumn, bool)>,
    /// The flag the work for the place shown listens to.
    pub(super) cancel: RefCell<Arc<AtomicBool>>,
    /// How many times the place or the query changed: a result of work for
    /// an earlier one is dropped.
    pub(super) generation: Cell<u64>,
    /// The folder's monitor, while a folder is shown.
    pub(super) monitor: RefCell<Option<gio::FileMonitor>>,
    /// A reading again the monitor asked for, not yet begun.
    pub(super) pending: RefCell<Option<glib::SourceId>>,
    /// The place whose reading the items are, whole: none while they are
    /// a search's, another place's being read, or none at all.
    pub(super) listed: RefCell<Option<Location>>,
    /// What each item was read as, in the items' order: what a reading of
    /// the same place again is compared with
    /// (`atomos_files_model::reread`).
    pub(super) records: RefCell<Vec<(super::Read, bool)>>,
    /// The clock its items' dates are written by, given by
    /// [`super::Browser::new`] (before that the unset one,
    /// [`crate::application::unset_clock`]).
    pub(super) clock: RefCell<SystemClock>,
}

impl Default for Browser {
    fn default() -> Self {
        let store = gio::ListStore::new::<Item>();
        let filter: gtk::CustomFilter = glib::Object::new();
        let filtered = gtk::FilterListModel::new(Some(store.clone()), Some(filter.clone()));
        let sorter: gtk::CustomSorter = glib::Object::new();
        let ordered = gtk::SortListModel::new(Some(filtered.clone()), Some(sorter.clone()));
        Self {
            location: RefCell::default(),
            root_label: RefCell::default(),
            root_icon_name: RefCell::default(),
            title: RefCell::default(),
            address: RefCell::default(),
            query: RefCell::default(),
            show_hidden: Cell::default(),
            state: Cell::new(State::Loading),
            incomplete: Cell::default(),
            incompleteness: RefCell::default(),
            gaps: RefCell::default(),
            bounds: Cell::new(super::Bounds::DEFAULT),
            failure: RefCell::default(),
            can_go_back: Cell::default(),
            can_go_forward: Cell::default(),
            can_go_up: Cell::default(),
            folder_shown: Cell::default(),
            navigation: RefCell::new(Navigation::new(Location::Recent)),
            home: RefCell::default(),
            mount_table: RefCell::default(),
            store,
            filter,
            filtered,
            sorter,
            sorted: ordered,
            sort: Cell::new((crate::settings::SortColumn::Name, false)),
            cancel: RefCell::new(Arc::new(AtomicBool::new(false))),
            generation: Cell::new(0),
            monitor: RefCell::default(),
            pending: RefCell::default(),
            listed: RefCell::default(),
            records: RefCell::default(),
            clock: RefCell::new(crate::application::unset_clock()),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Browser {
    const NAME: &'static str = "AtomosFilesBrowser";
    type Type = super::Browser;
}

#[glib::derived_properties]
impl ObjectImpl for Browser {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().made();
    }

    fn dispose(&self) {
        self.obj().stopped();
    }
}

impl Browser {
    /// Searches for `query`, or ends the search where it is empty.
    fn set_query(&self, query: String) {
        if *self.query.borrow() == query {
            return;
        }
        self.query.replace(query);
        self.obj().notify_query();
        self.obj().reload();
    }

    /// Shows the hidden items, or leaves them out.
    fn set_show_hidden(&self, shown: bool) {
        if self.show_hidden.replace(shown) != shown {
            self.obj().notify_show_hidden();
            self.filter.changed(if shown {
                gtk::FilterChange::LessStrict
            } else {
                gtk::FilterChange::MoreStrict
            });
            self.obj().stated();
        }
    }
}
