// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences' subclass: its template's rows.

use adw::subclass::prelude::*;

/// The preferences' subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/preferences.ui")]
pub struct Preferences {
    /// The format a recording is made in.
    #[template_child]
    pub(super) format: TemplateChild<adw::ComboRow>,
    /// The channels a recording keeps.
    #[template_child]
    pub(super) channels: TemplateChild<adw::ComboRow>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosSoundRecorderPreferences";
    type Type = super::Preferences;
    type ParentType = adw::PreferencesDialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Preferences {}

impl WidgetImpl for Preferences {}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
