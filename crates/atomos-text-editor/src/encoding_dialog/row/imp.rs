// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-encoding-row.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The encoding row's subclass.

use std::cell::OnceCell;

use adw::subclass::prelude::*;

/// The encoding row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../../data/ui/encoding_row.ui")]
pub struct Row {
    /// The character set the row chooses, as GtkSourceView names it.
    pub(super) charset: OnceCell<String>,
    /// The mark of the chosen row.
    #[template_child]
    pub(super) image: TemplateChild<gtk::Image>,
}

#[glib::object_subclass]
impl ObjectSubclass for Row {
    const NAME: &'static str = "AtomosTextEditorEncodingRow";
    type Type = super::Row;
    type ParentType = adw::ActionRow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Row {}

impl WidgetImpl for Row {}

impl ListBoxRowImpl for Row {}

impl PreferencesRowImpl for Row {}

impl ActionRowImpl for Row {}
