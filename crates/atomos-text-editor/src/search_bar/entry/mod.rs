// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-search-entry.c`; ported to Rust, a search without
//! a match said in text and by the `Invalid` state, not by colour alone.
//!
//! The search entry: the text searched for, and inside it which match the
//! selection is of how many (GNOME Text Editor's `EditorSearchEntry`,
//! `src/editor-search-entry.c`).
//!
//! It looks like an entry and holds a `GtkText` of its own, so that the
//! count sits inside the frame. A search without a match is said in text
//! ("0 of 0") and by the text box's `Invalid` state, never by the error
//! colour alone (R11.3); upstream left the count empty and only coloured
//! the entry. The count is the text box's accessible description, so that
//! it is read where the focus is.

mod imp;

use atomos_gettext::Message;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::filled;

/// Which match of how many: "2 of 5".
pub(super) const POSITION_OF_COUNT: Message = Message::new("%u of %u");

glib::wrapper! {
    /// The search entry.
    pub struct SearchEntry(ObjectSubclass<imp::SearchEntry>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl SearchEntry {
    /// Joins the template's children: the clearing icon to the text, and
    /// the icon's visibility to whether there is text.
    fn wire(&self) {
        let imp = self.imp();
        imp.clear_click.connect_pressed(glib::clone!(
            #[weak(rename_to = entry)]
            self,
            move |click, _, _, _| {
                click.set_state(gtk::EventSequenceState::Claimed);
                entry.set_text("");
                entry.grab_focus();
            }
        ));
        imp.text.connect_changed(glib::clone!(
            #[weak(rename_to = entry)]
            self,
            move |text| {
                // A mirror: the icon shows while there is text to clear,
                // which no property of the text box says as a boolean.
                entry.imp().clear.set_visible(!text.text().is_empty());
            }
        ));
    }

    /// The text box, for the search bar's keys and signals.
    pub(super) fn text_box(&self) -> gtk::Text {
        self.imp().text.get()
    }

    /// The text searched for, as typed.
    #[must_use]
    pub fn text(&self) -> glib::GString {
        self.imp().text.text()
    }

    /// Sets the text searched for.
    pub fn set_text(&self, text: &str) {
        self.imp().text.set_text(text);
    }

    /// Selects the whole text, so that typing replaces it.
    pub fn select_all(&self) {
        self.imp().text.select_region(0, -1);
    }

    /// Which match the selection is, from one; 0 where it is none, -1 where
    /// nothing is selected.
    #[must_use]
    pub fn occurrence_position(&self) -> i32 {
        self.imp().occurrence_position.get()
    }

    /// Sets how many matches the text has.
    pub fn set_occurrence_count(&self, count: u32) {
        if self.imp().occurrence_count.replace(count) != count {
            self.show_position();
        }
    }

    /// Sets which match the selection is.
    pub fn set_occurrence_position(&self, position: i32) {
        let position = position.max(-1);
        if self.imp().occurrence_position.replace(position) != position {
            self.show_position();
        }
    }

    /// Sets whether the search is invalid: text without a match, or a
    /// regular expression that does not compile.
    pub fn set_invalid(&self, invalid: bool) {
        let imp = self.imp();
        if imp.invalid.replace(invalid) == invalid {
            return;
        }
        // A mirror: the error colour is one class among the entry's, and
        // the Invalid state is outside the GObject properties.
        if invalid {
            self.add_css_class("error");
        } else {
            self.remove_css_class("error");
        }
        imp.text
            .update_state(&[gtk::accessible::State::Invalid(if invalid {
                gtk::AccessibleInvalidState::True
            } else {
                gtk::AccessibleInvalidState::False
            })]);
        self.show_position();
    }

    /// Shows the position and the count: nothing while there is nothing to
    /// count, "0 of 0" for a search without a match.
    fn show_position(&self) {
        let imp = self.imp();
        let count = imp.occurrence_count.get();
        let label = if count == 0 && !imp.invalid.get() {
            String::new()
        } else {
            let position = imp.occurrence_position.get().max(0).to_string();
            filled(POSITION_OF_COUNT, &[&position, &count.to_string()])
        };
        // A mirror: the label's text and the text box's description, which
        // GTK keeps outside the GObject properties.
        imp.info.set_label(&label);
        imp.text
            .update_property(&[gtk::accessible::Property::Description(&label)]);
    }
}
