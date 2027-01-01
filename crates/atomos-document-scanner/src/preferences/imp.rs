// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/preferences-dialog.vala`; ported to Rust as the preferences'
//! subclass of its template's rows.
//!
//! The preferences' subclass: its template's rows and its settings.

use std::cell::OnceCell;

use adw::subclass::prelude::*;
use gtk::prelude::*;

/// The preferences' subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Preferences)]
#[template(file = "../../data/ui/preferences.ui")]
pub struct Preferences {
    /// The sides the feeder scans.
    #[template_child]
    pub(super) page_side: TemplateChild<adw::ComboRow>,
    /// The paper's size.
    #[template_child]
    pub(super) paper_size: TemplateChild<adw::ComboRow>,
    /// Its items: none, then the catalogue's papers.
    #[template_child]
    pub(super) paper_sizes: TemplateChild<gtk::StringList>,
    /// The delay between the pages of a batch.
    #[template_child]
    pub(super) page_delay: TemplateChild<adw::ComboRow>,
    /// The text resolution.
    #[template_child]
    pub(super) text_dpi: TemplateChild<adw::ComboRow>,
    /// Its items.
    #[template_child]
    pub(super) text_resolutions: TemplateChild<gtk::StringList>,
    /// The image resolution.
    #[template_child]
    pub(super) photo_dpi: TemplateChild<adw::ComboRow>,
    /// Its items.
    #[template_child]
    pub(super) photo_resolutions: TemplateChild<gtk::StringList>,
    /// The JPEG quality.
    #[template_child]
    pub(super) quality: TemplateChild<gtk::Scale>,
    /// The word under its smallest end.
    #[template_child]
    pub(super) minimum_size: TemplateChild<gtk::Label>,
    /// The word under its largest end.
    #[template_child]
    pub(super) full_detail: TemplateChild<gtk::Label>,
    /// The settings the rows write.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosDocumentScannerPreferences";
    type Type = super::Preferences;
    type ParentType = adw::PreferencesDialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Preferences {}

impl WidgetImpl for Preferences {}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
