// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-language-row.c`; ported to Rust, bound in its
//! template.
//!
//! A row of the language dialog: a language's name, and a mark where it is
//! the document's (GNOME Text Editor's `EditorLanguageRow`,
//! `src/editor-language-row.c`).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::query::Query;

/// The identifier upstream gives the plain-text row, which its search
/// matches as a language's identifier.
const PLAIN_TEXT: &str = "plaintext";

glib::wrapper! {
    /// A row of the language dialog.
    pub struct Row(ObjectSubclass<imp::Row>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl Row {
    /// The row of `language`, or of plain text where it is `None`.
    #[must_use]
    pub fn new(language: Option<&sourceview5::Language>) -> Self {
        glib::Object::builder()
            .property("language", language)
            .build()
    }

    /// Whether the row is the document's: its mark shown, and its state
    /// told to assistive technology, which the mark alone does not.
    pub fn set_selected(&self, selected: bool) {
        self.imp().image.set_visible(selected);
        // An accessible state is no property a binding reaches (R4.5).
        self.update_state(&[gtk::accessible::State::Selected(Some(selected))]);
    }

    /// Whether the search `query` keeps the row.
    #[must_use]
    pub fn kept_by(&self, query: &Query) -> bool {
        match self.language() {
            Some(language) => query.keeps(&language.id(), &language.name()),
            None => query.keeps(PLAIN_TEXT, &self.title()),
        }
    }
}
