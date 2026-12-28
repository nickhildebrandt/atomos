// SPDX-License-Identifier: GPL-3.0-or-later

//! The delete dialog's subclass.

use adw::subclass::prelude::*;

use crate::answer::Answer;
use crate::window::operations::Which;

/// The dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/delete_dialog.ui")]
pub struct DeleteDialog {
    /// The choice, which says that a deletion is final.
    #[template_child]
    pub(super) choice_group: TemplateChild<adw::PreferencesGroup>,
    /// Cancel.
    #[template_child]
    pub(super) cancel_button: TemplateChild<gtk::Button>,
    /// The selected entries' row.
    #[template_child]
    pub(super) selected_row: TemplateChild<adw::ActionRow>,
    /// The selected entries.
    #[template_child]
    pub(super) selected_check: TemplateChild<gtk::CheckButton>,
    /// The entries the patterns match.
    #[template_child]
    pub(super) pattern_check: TemplateChild<gtk::CheckButton>,
    /// The patterns.
    #[template_child]
    pub(super) pattern_entry: TemplateChild<gtk::Entry>,
    /// The answer, once the person gives it.
    pub(super) answer: Answer<Which>,
}

#[glib::object_subclass]
impl ObjectSubclass for DeleteDialog {
    const NAME: &'static str = "AtomosArchiveManagerDeleteDialog";
    type Type = super::DeleteDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for DeleteDialog {}
impl WidgetImpl for DeleteDialog {}
impl AdwDialogImpl for DeleteDialog {}
