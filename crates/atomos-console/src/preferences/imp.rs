// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/preferences/kgx-preferences-window.c`; ported to Rust, each setting
//! written the moment it changes.
//!
//! The preferences' subclass: its template's rows and the settings they
//! change.

use std::cell::OnceCell;

use adw::subclass::prelude::*;
use gtk::prelude::*;

/// The preferences' subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Preferences)]
#[template(file = "../../data/ui/preferences.ui")]
pub struct Preferences {
    /// The desktop's monospace font, or the person's.
    #[template_child]
    pub(super) system_font: TemplateChild<adw::SwitchRow>,
    /// The person's font.
    #[template_child]
    pub(super) custom_font: TemplateChild<adw::ActionRow>,
    /// Its name, drawn in it.
    #[template_child]
    pub(super) font_label: TemplateChild<gtk::Label>,
    /// Every line kept.
    #[template_child]
    pub(super) unlimited_scrollback: TemplateChild<adw::SwitchRow>,
    /// How many lines are kept.
    #[template_child]
    pub(super) scrollback_lines: TemplateChild<adw::SpinRow>,
    /// The bell's sound.
    #[template_child]
    pub(super) audible_bell: TemplateChild<adw::SwitchRow>,
    /// The bell's flash.
    #[template_child]
    pub(super) visual_bell: TemplateChild<adw::SwitchRow>,
    /// The settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosConsolePreferences";
    type Type = super::Preferences;
    type ParentType = adw::PreferencesDialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action_async("prefs.select-font", None, |preferences, _, _| async move {
            preferences.select_font().await;
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Preferences {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
    }
}

impl WidgetImpl for Preferences {}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
