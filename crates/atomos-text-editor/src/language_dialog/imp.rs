// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-language-dialog.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The language dialog's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::row::Row;

/// The language dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::LanguageDialog)]
#[template(file = "../../data/ui/language_dialog.ui")]
pub struct LanguageDialog {
    /// The chosen row, whose language is the dialog's: `None` for plain
    /// text.
    #[property(
        name = "language",
        get = |dialog: &Self| dialog.selected.borrow().as_ref().and_then(super::row::Row::language),
        set = Self::set_language,
        type = Option<sourceview5::Language>,
        nullable,
        explicit_notify
    )]
    pub(super) selected: RefCell<Option<Row>>,
    /// The group of every other language.
    #[template_child]
    pub(super) group: TemplateChild<adw::PreferencesGroup>,
    /// Every other language, plain text first.
    #[template_child]
    pub(super) list_box: TemplateChild<gtk::ListBox>,
    /// The group of the languages last chosen.
    #[template_child]
    pub(super) recent_group: TemplateChild<adw::PreferencesGroup>,
    /// The languages last chosen.
    #[template_child]
    pub(super) recent_list_box: TemplateChild<gtk::ListBox>,
    /// The search.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The lists, or the page that says nothing was found.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
}

#[glib::object_subclass]
impl ObjectSubclass for LanguageDialog {
    const NAME: &'static str = "AtomosTextEditorLanguageDialog";
    type Type = super::LanguageDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for LanguageDialog {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.stack);
    }
}

impl WidgetImpl for LanguageDialog {}

impl AdwDialogImpl for LanguageDialog {}

impl LanguageDialog {
    /// Chooses the row of `language`, where the dialog lists it.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the property's setter is handed its value"
    )]
    fn set_language(&self, language: Option<sourceview5::Language>) {
        let row = self
            .rows()
            .into_iter()
            .find(|row| row.language() == language);
        if let Some(row) = row {
            self.obj().select(&row);
        }
    }

    /// Every row: the languages last chosen, then every other.
    pub(super) fn rows(&self) -> Vec<Row> {
        [&*self.recent_list_box, &*self.list_box]
            .into_iter()
            .flat_map(|list| std::iter::successors(list.first_child(), WidgetExt::next_sibling))
            .filter_map(|widget| widget.downcast::<Row>().ok())
            .collect()
    }
}
