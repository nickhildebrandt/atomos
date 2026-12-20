// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences' subclass: its template's rows, what it was given, and
//! its meter.

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::devices::Devices;
use crate::meter::Meter;
use crate::microphones::Microphones;

/// A microphone the row offers: its name, empty for the default, and its
/// description, as the setting holds them.
pub(super) type Offered = (String, String);

/// The preferences' subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Preferences)]
#[template(file = "../../data/ui/preferences.ui")]
pub struct Preferences {
    /// The microphone recorded from.
    #[template_child]
    pub(super) microphone: TemplateChild<adw::ComboRow>,
    /// The microphone row's items.
    #[template_child]
    pub(super) microphones: TemplateChild<gtk::StringList>,
    /// The microphone's level.
    #[template_child]
    pub(super) level: TemplateChild<gtk::LevelBar>,
    /// The format a recording is made in.
    #[template_child]
    pub(super) format: TemplateChild<adw::ComboRow>,
    /// The step of its encoder's settings.
    #[template_child]
    pub(super) quality: TemplateChild<adw::ComboRow>,
    /// The channels a recording keeps.
    #[template_child]
    pub(super) channels: TemplateChild<adw::ComboRow>,
    /// The folder of recordings.
    #[template_child]
    pub(super) folder: TemplateChild<adw::ActionRow>,
    /// Back to the default folder.
    #[template_child]
    pub(super) reset_folder: TemplateChild<gtk::Button>,
    /// Another folder.
    #[template_child]
    pub(super) choose_folder: TemplateChild<gtk::Button>,
    /// The settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The session's microphones.
    pub(super) sources: OnceCell<Microphones>,
    /// The devices the meter captures from.
    pub(super) devices: Cell<Devices>,
    /// What each item of the microphone row stands for.
    pub(super) offered: RefCell<Vec<Offered>>,
    /// Whether the row's items are being made, which chooses nothing.
    pub(super) filling: Cell<bool>,
    /// The meter, while the dialog is shown.
    pub(super) meter: RefCell<Option<Meter>>,
    /// The meter's generation: one started for an earlier choice gives
    /// way.
    pub(super) generation: Cell<u64>,
    /// The handlers it holds on the window's settings and microphones,
    /// which outlive it, each with its object: disconnected as it goes.
    pub(super) held: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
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

#[glib::derived_properties]
impl ObjectImpl for Preferences {
    /// Stops the meter, and lets go of the settings and the microphones.
    fn dispose(&self) {
        self.meter.replace(None);
        for (source, handler) in self.held.take() {
            source.disconnect(handler);
        }
    }
}

impl WidgetImpl for Preferences {
    /// Starts the meter as the dialog shows.
    fn map(&self) {
        self.parent_map();
        self.obj().measure();
    }

    /// Stops it as the dialog hides: nothing captures unseen.
    fn unmap(&self) {
        self.generation.set(self.generation.get().wrapping_add(1));
        self.meter.replace(None);
        self.level.set_value(0.0);
        self.parent_unmap();
    }
}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
