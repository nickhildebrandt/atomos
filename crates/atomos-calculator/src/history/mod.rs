// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, every change through
//! the engine's history, which caps it, and a search.
//!
//! A window's history as its pane shows it: the engine's
//! [`History`](model::History) of calculations, newest first, and a list of
//! [`HistoryItem`]s that follows it, filtered by the search's query
//! (GNOME Calculator's `HistoryView` model, `src/math-history.vala`,
//! whose rows were its only list).
//!
//! Each window has one, so that two windows working on two problems keep
//! two histories, as upstream. Every change goes through the engine's
//! history first -- whether a solve is added, which calculation the cap
//! drops, the order a tape is read and written in -- and the list does
//! after it what the engine did; the engine's [`Calculation::matches`]
//! decides what a search keeps.
//!
//! What the pane shows is derived here: [`page`](History::page) names the
//! list, the empty history or the search without results, and
//! [`searchable`](History::searchable) says the history holds more than a
//! screenful.

mod imp;

use atomos_calculator_model::history::{self as model, Addition, Calculation};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::engine::Editor;
use crate::equation::Equation;
use crate::history_item::HistoryItem;

/// The pane's page of a history with calculations a search keeps.
pub const LIST: &str = "list";
/// The pane's page of a history without calculations.
pub const EMPTY: &str = "empty";
/// The pane's page of a search that keeps no calculation.
pub const NO_RESULTS: &str = "no-results";

glib::wrapper! {
    /// A window's history.
    pub struct History(ObjectSubclass<imp::History>);
}

impl Default for History {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl History {
    /// The calculations the search keeps, newest first.
    #[must_use]
    pub fn found(&self) -> gtk::FilterListModel {
        self.imp().found.clone()
    }

    /// How many calculations the history holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.imp().calculations.borrow().len()
    }

    /// Whether the history holds no calculation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.imp().calculations.borrow().is_empty()
    }

    /// The calculation at `position`, newest first.
    #[must_use]
    pub fn get(&self, position: usize) -> Option<Calculation> {
        self.imp().calculations.borrow().get(position).cloned()
    }

    /// Adds a solve as the newest calculation, unless its equation is the
    /// newest one's; past the cap the oldest goes.
    pub fn add(&self, item: &HistoryItem) {
        let imp = self.imp();
        let addition = imp.calculations.borrow_mut().add(item.calculation());
        match addition {
            Addition::Repeated => {}
            Addition::Added => imp.items.insert(0, item),
            Addition::Displaced => {
                imp.items.insert(0, item);
                imp.items.remove(imp.items.n_items() - 1);
            }
        }
    }

    /// Puts the calculations of a tape, oldest first, in the history's
    /// place, each as it was shown.
    pub fn restore(&self, tape: Vec<Calculation>) {
        let imp = self.imp();
        let restored = model::History::restored(tape);
        let items: Vec<HistoryItem> = restored.iter().map(HistoryItem::saved).collect();
        imp.calculations.replace(restored);
        imp.items.splice(0, imp.items.n_items(), &items);
    }

    /// The tape of the history: its calculations oldest first.
    #[must_use]
    pub fn tape(&self) -> Vec<Calculation> {
        self.imp().calculations.borrow().tape()
    }

    /// Removes every calculation.
    pub fn clear(&self) {
        let imp = self.imp();
        imp.calculations.borrow_mut().clear();
        imp.items.remove_all();
    }

    /// Writes every answer of this session anew, in its form, as the
    /// equation now writes numbers; a restored answer stays as it was
    /// shown.
    pub fn rewrite(&self, equation: &Equation) {
        let imp = self.imp();
        for (position, item) in imp.items.iter::<HistoryItem>().flatten().enumerate() {
            if let Some(shown) = item.rewrite(equation, item.form()) {
                imp.calculations.borrow_mut().set_answer(position, shown);
            }
        }
        imp.filter.changed(gtk::FilterChange::Different);
    }

    /// Shows the calculation whose answer the display shows as its result
    /// -- the one its solve made, found by the solve's number, never by its
    /// value -- in the display's form where it is in another (Q-601), so
    /// that the history, and the worksheet it is written in, keep the form
    /// that was shown; whether it did.
    #[must_use]
    pub fn follow_form(&self, equation: &Equation) -> bool {
        let imp = self.imp();
        let Some(solve) = equation.with_editor(Editor::shown_solve) else {
            return false;
        };
        let form = equation.form();
        let found = imp
            .items
            .iter::<HistoryItem>()
            .flatten()
            .enumerate()
            .find(|(_, item)| item.is_answer_of(solve));
        if let Some((position, item)) = found.filter(|(_, item)| item.form() != form)
            && let Some(shown) = item.rewrite(equation, form)
        {
            imp.calculations.borrow_mut().set_answer(position, shown);
            imp.filter.changed(gtk::FilterChange::Different);
            return true;
        }
        false
    }

    /// Whether a search for the query keeps an item of the list.
    fn keeps(&self, item: &glib::Object) -> bool {
        item.downcast_ref::<HistoryItem>()
            .is_some_and(|item| item.calculation().matches(&self.query()))
    }

    /// Derives what the pane shows from the history and the search, and
    /// tells where it changed: called as the list or what the search keeps
    /// changes.
    fn derive(&self) {
        let imp = self.imp();
        let page = if imp.items.n_items() == 0 {
            EMPTY
        } else if imp.found.n_items() == 0 {
            NO_RESULTS
        } else {
            LIST
        };
        if imp.page.replace(page.to_owned()) != page {
            self.notify_page();
        }
        let searchable = imp.calculations.borrow().searchable();
        if imp.searchable.replace(searchable) != searchable {
            self.notify_searchable();
        }
    }
}
