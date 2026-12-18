// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the history: an equation and its answer, bound to its item
//! (GNOME Calculator 51.1's `HistoryEntry`, `src/math-history.vala`).
//!
//! Clicking the equation puts it in the display, clicking the answer
//! inserts it at the cursor, as upstream: each the window's action, which
//! a row in no window has not. The row is also activatable: Enter on it
//! inserts the answer, which upstream's rows, reachable by the keyboard but
//! inert, did not do.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::history_item::HistoryItem;

/// The left-to-right mark upstream puts before a tooltip, so that an
/// equation reads left to right in a right-to-left language.
const LEFT_TO_RIGHT: &str = "\u{200e}";

glib::wrapper! {
    /// A row of the history.
    pub struct HistoryEntry(ObjectSubclass<imp::HistoryEntry>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

#[gtk::template_callbacks]
impl HistoryEntry {
    /// The row of an item.
    #[must_use]
    pub fn new(item: &HistoryItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Binds the labels, their tooltips and the row's action to the item.
    fn bind(&self) {
        let imp = self.imp();
        let item = self.item();
        for (property, label) in [
            ("equation", &*imp.equation_label),
            ("answer", &*imp.answer_label),
        ] {
            item.bind_property(property, label, "label")
                .sync_create()
                .build();
            item.bind_property(property, label, "tooltip-text")
                .transform_to(|_, text: String| Some(format!("{LEFT_TO_RIGHT}{text}")))
                .sync_create()
                .build();
        }
        item.bind_property("answer", self, "action-target")
            .transform_to(|_, answer: String| Some(answer.to_variant()))
            .sync_create()
            .build();
        item.connect_answer_notify(glib::clone!(
            #[weak(rename_to = entry)]
            self,
            move |_| entry.name()
        ));
        self.name();
    }

    /// Names the row by both texts.
    //
    // A mirror, not a binding: an accessible name is an accessible
    // property, which no GObject property carries.
    fn name(&self) {
        let item = self.item();
        let name = format!("{} = {}", item.equation(), item.answer());
        self.update_property(&[gtk::accessible::Property::Label(&name)]);
    }

    /// The equation.
    #[must_use]
    pub fn equation(&self) -> String {
        self.item().equation()
    }

    /// The answer, as shown.
    #[must_use]
    pub fn answer(&self) -> String {
        self.item().answer()
    }

    /// Puts the equation in the display, through the window's action.
    #[template_callback]
    fn equation_clicked_cb(&self, #[rest] _values: &[glib::Value]) {
        // A row in no window has no action to run, and chooses nothing.
        let _ = self.activate_action("win.show-equation", Some(&self.equation().to_variant()));
    }

    /// Inserts the answer at the cursor, through the window's action.
    #[template_callback]
    fn answer_clicked_cb(&self, #[rest] _values: &[glib::Value]) {
        // A row in no window has no action to run, and chooses nothing.
        let _ = self.activate_action("win.insert-answer", Some(&self.answer().to_variant()));
    }
}
