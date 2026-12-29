// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/dlg-prop.c`, `src/ui/properties.ui`; ported to
//! Rust as the subclass of an `AdwDialog` template rewritten for GTK 4 and
//! libadwaita.
//!
//! The properties dialog's subclass.

use std::cell::RefCell;
use std::path::PathBuf;

use adw::subclass::prelude::*;

/// The dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/properties.ui")]
pub struct Properties {
    /// The archive's name, over its file's rows.
    #[template_child]
    pub(super) file_group: TemplateChild<adw::PreferencesGroup>,
    /// Its folder.
    #[template_child]
    pub(super) location_row: TemplateChild<adw::ActionRow>,
    /// When it changed.
    #[template_child]
    pub(super) date_row: TemplateChild<adw::ActionRow>,
    /// Its type.
    #[template_child]
    pub(super) type_row: TemplateChild<adw::ActionRow>,
    /// Its size.
    #[template_child]
    pub(super) size_row: TemplateChild<adw::ActionRow>,
    /// What its files hold.
    #[template_child]
    pub(super) uncompressed_row: TemplateChild<adw::ActionRow>,
    /// The one over the other.
    #[template_child]
    pub(super) ratio_row: TemplateChild<adw::ActionRow>,
    /// How many files.
    #[template_child]
    pub(super) count_row: TemplateChild<adw::ActionRow>,
    /// The archive's file, shown in its folder by the location row.
    pub(super) archive: RefCell<PathBuf>,
}

#[glib::object_subclass]
impl ObjectSubclass for Properties {
    const NAME: &'static str = "AtomosArchiveManagerProperties";
    type Type = super::Properties;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Properties {}
impl WidgetImpl for Properties {}
impl AdwDialogImpl for Properties {}
