// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences dialog's subclass.

use adw::subclass::prelude::*;

/// The preferences dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/preferences.ui")]
pub struct Preferences {
    /// The result format.
    #[template_child(id = "row_number_format")]
    pub(super) number_format: TemplateChild<adw::ComboRow>,
    /// The digits after the radix.
    #[template_child(id = "row_decimals")]
    pub(super) decimals: TemplateChild<adw::SpinRow>,
    /// Whether trailing zeroes are kept.
    #[template_child(id = "row_trailing_zeroes")]
    pub(super) trailing_zeroes: TemplateChild<adw::SwitchRow>,
    /// Whether thousands are separated.
    #[template_child(id = "row_thousands_separators")]
    pub(super) thousands_separators: TemplateChild<adw::SwitchRow>,
    /// The angle unit.
    #[template_child(id = "row_angle_units")]
    pub(super) angle_units: TemplateChild<adw::ComboRow>,
    /// The word size.
    #[template_child(id = "row_word_size")]
    pub(super) word_size: TemplateChild<adw::ComboRow>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosCalculatorPreferences";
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
