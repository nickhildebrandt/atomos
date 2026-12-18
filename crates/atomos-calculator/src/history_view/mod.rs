// SPDX-License-Identifier: GPL-3.0-or-later

//! The history above the display: a list of the solves, one row made per
//! item (GNOME Calculator 51.1's `HistoryView`, `src/math-history.vala`).

mod imp;

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::equation::Equation;
use crate::history_entry::HistoryEntry;
use crate::history_item::HistoryItem;

glib::wrapper! {
    /// The history.
    pub struct HistoryView(ObjectSubclass<imp::HistoryView>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// The row of an item of the history: its entry. The history's list holds
/// nothing but [`HistoryItem`]s; an object of another type gets an empty
/// row rather than a panic.
#[must_use]
pub fn entry_of(item: &glib::Object) -> gtk::Widget {
    match item.downcast_ref::<HistoryItem>() {
        Some(item) => HistoryEntry::new(item).upcast(),
        None => gtk::Box::default().upcast(),
    }
}

impl HistoryView {
    /// The rows, oldest first.
    #[must_use]
    pub fn entries(&self) -> Vec<HistoryEntry> {
        (0..).map_while(|index| self.entry(index)).collect()
    }

    /// The row at `index`, oldest first.
    #[must_use]
    pub fn entry(&self, index: i32) -> Option<HistoryEntry> {
        self.imp().listbox.row_at_index(index).and_downcast()
    }

    /// Adds a solve, unless its equation is the last one's.
    pub fn add(&self, item: &HistoryItem) {
        let equation = item.equation();
        let imp = self.imp();
        if imp.last_equation.borrow().as_deref() == Some(equation.as_str()) {
            return;
        }
        imp.items.append(item);
        imp.last_equation.replace(Some(equation));
    }

    /// Scrolls to the newest row, once the rows are laid out.
    pub fn scroll_to_end(&self) {
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move || {
                let adjustment = view.imp().scrolled_window.vadjustment();
                adjustment.set_value(adjustment.upper() - adjustment.page_size());
            }
        ));
    }

    /// Removes every solve.
    pub fn clear(&self) {
        let imp = self.imp();
        imp.items.remove_all();
        imp.last_equation.replace(None);
    }

    /// Writes every answer anew, as the equation now writes numbers.
    pub fn rewrite(&self, equation: &Equation) {
        for item in self.imp().items.iter::<HistoryItem>().flatten() {
            item.rewrite(equation);
        }
    }
}
