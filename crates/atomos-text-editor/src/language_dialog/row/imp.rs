// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-language-row.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The language row's subclass.

use std::cell::RefCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::messages::{self, translated};

/// The language row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Row)]
#[template(file = "../../../data/ui/language_row.ui")]
pub struct Row {
    /// The language the row chooses, `None` for plain text.
    #[property(get, construct_only)]
    pub(super) language: RefCell<Option<sourceview5::Language>>,
    /// The mark of the chosen row.
    #[template_child]
    pub(super) image: TemplateChild<gtk::Image>,
}

#[glib::object_subclass]
impl ObjectSubclass for Row {
    const NAME: &'static str = "AtomosTextEditorLanguageRow";
    type Type = super::Row;
    type ParentType = adw::ActionRow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Row {
    fn constructed(&self) {
        self.parent_constructed();
        let title = self.language.borrow().as_ref().map_or_else(
            || translated(messages::PLAIN_TEXT),
            |language| language.name().to_string(),
        );
        self.obj().set_title(&title);
    }
}

impl WidgetImpl for Row {}

impl ListBoxRowImpl for Row {}

impl PreferencesRowImpl for Row {}

impl ActionRowImpl for Row {}
