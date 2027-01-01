// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-encoding-row.c`; ported to Rust, bound in its
//! template.
//!
//! A row of the encoding dialog: an encoding's name and character set, and
//! a mark where it is the document's (GNOME Text Editor's
//! `EditorEncodingRow`, `src/editor-encoding-row.c`).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::language_dialog::Query;

glib::wrapper! {
    /// A row of the encoding dialog.
    pub struct Row(ObjectSubclass<imp::Row>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl Row {
    /// The row of the encoding of `charset`, titled `name` -- its region
    /// and its registered name (`crate::encoding_dialog::name`) -- which
    /// activates `action` with the character set.
    #[must_use]
    pub fn new(charset: &str, name: &str, action: &str) -> Self {
        let row: Self = glib::Object::new();
        let charset = charset.to_owned();
        row.set_title(name);
        row.set_action_name(Some(action));
        row.set_action_target_value(Some(&charset.to_variant()));
        let _ = row.imp().charset.set(charset);
        row
    }

    /// The character set the row chooses.
    #[must_use]
    pub fn charset(&self) -> &str {
        self.imp().charset.get().map_or("", String::as_str)
    }

    /// Whether the row is the document's: its mark shown, and its state
    /// told to assistive technology, which the mark alone does not.
    pub fn set_selected(&self, selected: bool) {
        self.imp().image.set_visible(selected);
        // An accessible state is no property a binding reaches (R4.5).
        self.update_state(&[gtk::accessible::State::Selected(Some(selected))]);
    }

    /// Whether the search `query` keeps the row: by its character set or
    /// its title, the registered name among it (upstream's identifier and
    /// name).
    #[must_use]
    pub fn kept_by(&self, query: &Query) -> bool {
        query.keeps(self.charset(), &self.title())
    }
}
