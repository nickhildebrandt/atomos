// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the history pane: an answer and its equation, bound to the
//! item the list gives it (GNOME Calculator 51.1's `HistoryEntry`,
//! `src/math-history.vala`).
//!
//! Its menu -- a secondary click, a long press, or the Menu key and
//! Shift+F10 through the pane -- copies the answer (Copy Result) or the
//! whole calculation, `equation = answer` (Copy Calculation), the row's
//! own actions. Upstream's rows had no menu: a click on the equation put
//! it in the display and one on the answer inserted it. Here the row is
//! used as a whole, its answer inserted by the pane, and the equation is
//! reached by Alt+Left.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::history_item::HistoryItem;

glib::wrapper! {
    /// A row of the history pane.
    pub struct HistoryEntry(ObjectSubclass<imp::HistoryEntry>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl Default for HistoryEntry {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl HistoryEntry {
    /// Puts a text on the clipboard: the item's answer, or its whole
    /// calculation; nothing where the row shows no item.
    fn copy(&self, text: fn(&HistoryItem) -> String) {
        if let Some(item) = self.item() {
            self.clipboard().set_text(&text(&item));
        }
    }

    /// Opens the row's menu, at `point` in the row or under it.
    pub fn show_menu(&self, point: Option<(f64, f64)>) {
        let popover = gtk::PopoverMenu::from_model(Some(&*self.imp().menu));
        popover.set_parent(self);
        popover.set_has_arrow(false);
        popover.set_halign(gtk::Align::Start);
        if let Some((x, y)) = point {
            // Truncated to the pixel the pointer is on.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a pointer's place in the row"
            )]
            popover.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
        }
        popover.connect_closed(|popover| {
            let popover = popover.clone();
            glib::idle_add_local_once(move || popover.unparent());
        });
        popover.popup();
    }
}
