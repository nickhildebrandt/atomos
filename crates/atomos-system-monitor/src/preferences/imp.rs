// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/prefsdialog.cpp`; ported to Rust as a GTK 4 subclass.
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
    /// The graphs' interval, in seconds.
    #[template_child]
    pub(super) graph_interval: TemplateChild<adw::SpinRow>,
    /// The points a graph holds.
    #[template_child]
    pub(super) data_points: TemplateChild<gtk::Scale>,
    /// Memory and swap in binary units.
    #[template_child]
    pub(super) resources_memory_in_iec: TemplateChild<adw::SwitchRow>,
    /// The network's speeds in bits.
    #[template_child]
    pub(super) network_in_bits: TemplateChild<adw::SwitchRow>,
    /// The network's totals in bits.
    #[template_child]
    pub(super) network_total_in_bits: TemplateChild<adw::SwitchRow>,
    /// The processes' interval, in seconds.
    #[template_child]
    pub(super) process_interval: TemplateChild<adw::SpinRow>,
    /// The processes' interval following the monitor's own load.
    #[template_child]
    pub(super) smooth_refresh: TemplateChild<adw::SwitchRow>,
    /// Asking before ending or force stopping.
    #[template_child]
    pub(super) kill_dialog: TemplateChild<adw::SwitchRow>,
    /// A share divided by the processors' count.
    #[template_child]
    pub(super) solaris_mode: TemplateChild<adw::SwitchRow>,
    /// The processes' memory in binary units.
    #[template_child]
    pub(super) process_memory_in_iec: TemplateChild<adw::SwitchRow>,
    /// The file systems' interval, in seconds.
    #[template_child]
    pub(super) file_systems_interval: TemplateChild<adw::SpinRow>,
    /// The settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosSystemMonitorPreferences";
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
impl ObjectImpl for Preferences {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
    }
}

impl WidgetImpl for Preferences {}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
