// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/dlg-extract.c`,
//! `src/ui/extract-dialog-options.ui`; ported to Rust as the subclass of an
//! `AdwDialog` template rewritten for GTK 4 and libadwaita.
//!
//! The extract dialog's subclass.

use std::cell::RefCell;
use std::path::PathBuf;

use adw::subclass::prelude::*;

use super::ExtractChoice;
use crate::answer::Answer;

/// The dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/extract_dialog.ui")]
pub struct ExtractDialog {
    /// The folder's row.
    #[template_child]
    pub(super) destination_row: TemplateChild<adw::ActionRow>,
    /// Every entry.
    #[template_child]
    pub(super) all_check: TemplateChild<gtk::CheckButton>,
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
    /// Keeping the folders.
    #[template_child]
    pub(super) keep_row: TemplateChild<adw::SwitchRow>,
    /// Leaving newer files.
    #[template_child]
    pub(super) newer_row: TemplateChild<adw::SwitchRow>,
    /// The folder chosen.
    pub(super) destination: RefCell<PathBuf>,
    /// The answer, once the person gives it.
    pub(super) answer: Answer<ExtractChoice>,
}

#[glib::object_subclass]
impl ObjectSubclass for ExtractDialog {
    const NAME: &'static str = "AtomosArchiveManagerExtractDialog";
    type Type = super::ExtractDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for ExtractDialog {}
impl WidgetImpl for ExtractDialog {}
impl AdwDialogImpl for ExtractDialog {}
