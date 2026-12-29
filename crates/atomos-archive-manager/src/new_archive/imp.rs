// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-new-archive-dialog.c`,
//! `src/ui/new-archive-dialog.ui`; ported to Rust as the subclass of an
//! `AdwDialog` template, without encryption and volumes.
//!
//! The new-archive dialog's subclass.

use std::cell::RefCell;
use std::path::PathBuf;

use adw::subclass::prelude::*;
use atomos_archive_manager_model::format::Format;

use crate::answer::Answer;

/// The dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/new_archive.ui")]
pub struct NewArchive {
    /// The name.
    #[template_child]
    pub(super) name_row: TemplateChild<adw::EntryRow>,
    /// The extension.
    #[template_child]
    pub(super) extension_row: TemplateChild<adw::ComboRow>,
    /// The extensions offered.
    #[template_child]
    pub(super) extensions: TemplateChild<gtk::StringList>,
    /// The folder.
    #[template_child]
    pub(super) location_row: TemplateChild<adw::ActionRow>,
    /// The folder chosen.
    pub(super) folder: RefCell<PathBuf>,
    /// The answer, once the person gives it.
    pub(super) answer: Answer<(PathBuf, Format)>,
}

#[glib::object_subclass]
impl ObjectSubclass for NewArchive {
    const NAME: &'static str = "AtomosArchiveManagerNewArchive";
    type Type = super::NewArchive;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for NewArchive {}
impl WidgetImpl for NewArchive {}
impl AdwDialogImpl for NewArchive {}
