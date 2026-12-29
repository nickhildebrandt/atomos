// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, the engine's history
//! deciding and the list following it.
//!
//! The history's subclass: the engine's history, the list that follows it,
//! the search's filter and what the pane shows.

use std::cell::{Cell, RefCell};

use atomos_calculator_model::history as model;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::history_item::HistoryItem;

/// The history's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::History)]
pub struct History {
    /// The calculations, newest first: what the list follows.
    pub(super) calculations: RefCell<model::History>,
    /// The calculations as items, newest first.
    pub(super) items: gio::ListStore,
    /// The search's filter, which keeps what the query matches.
    pub(super) filter: gtk::CustomFilter,
    /// The items the search keeps.
    pub(super) found: gtk::FilterListModel,
    /// What the search looks for; empty, everything.
    #[property(get, set = Self::set_query, explicit_notify)]
    pub(super) query: RefCell<String>,
    /// The pane's page: the list, the empty history, or no results.
    #[property(get)]
    pub(super) page: RefCell<String>,
    /// Whether the history holds more than a screenful, and is searched.
    #[property(get)]
    pub(super) searchable: Cell<bool>,
}

impl Default for History {
    fn default() -> Self {
        let items = gio::ListStore::new::<HistoryItem>();
        let filter = gtk::CustomFilter::default();
        let found = gtk::FilterListModel::new(Some(items.clone()), Some(filter.clone()));
        Self {
            calculations: RefCell::default(),
            items,
            filter,
            found,
            query: RefCell::default(),
            page: RefCell::new(super::EMPTY.to_owned()),
            searchable: Cell::new(false),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for History {
    const NAME: &'static str = "AtomosCalculatorHistory";
    type Type = super::History;
}

impl History {
    /// Sets what the search looks for, and filters anew where it changed.
    fn set_query(&self, query: String) {
        if *self.query.borrow() != query {
            self.query.replace(query);
            self.filter.changed(gtk::FilterChange::Different);
            self.obj().notify_query();
        }
    }
}

#[glib::derived_properties]
impl ObjectImpl for History {
    fn constructed(&self) {
        self.parent_constructed();
        let history = self.obj();
        self.filter.set_filter_func(glib::clone!(
            #[weak]
            history,
            #[upgrade_or]
            false,
            move |item| history.keeps(item)
        ));
        for list in [
            self.items.upcast_ref::<gio::ListModel>(),
            self.found.upcast_ref(),
        ] {
            list.connect_items_changed(glib::clone!(
                #[weak]
                history,
                move |_, _, _, _| history.derive()
            ));
        }
    }
}
