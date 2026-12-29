// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-display.vala`; ported to Rust, a GObject because
//! GtkSourceView lists it.
//!
//! A word the display's completion proposes: a function, a variable or a
//! keyword, and what it is (GNOME Calculator's `CompletionProposal`,
//! `src/math-display.vala`). A GObject because GtkSourceView lists it.

mod imp;

glib::wrapper! {
    /// A word the completion proposes.
    pub struct CompletionProposal(ObjectSubclass<imp::CompletionProposal>)
        @implements sourceview5::CompletionProposal;
}

impl CompletionProposal {
    /// A proposal of a word and what it is.
    #[must_use]
    pub fn new(label: &str, details: &str) -> Self {
        glib::Object::builder()
            .property("label", label)
            .property("details", details)
            .build()
    }
}
