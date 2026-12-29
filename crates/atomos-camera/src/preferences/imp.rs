// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/preferences_window.rs`; ported to Rust as a GTK 4 subclass.
//!
//! The preferences' subclass: its template's rows and what each list
//! stands for.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::mode::{Offer, Rate};
use atomos_desktop_kit::choice_row::ChoiceRow;
use atomos_encoding::codec::VideoCodec;
use atomos_microphones::Microphones;

/// The preferences' subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/preferences.ui")]
#[properties(wrapper_type = super::Preferences)]
pub struct Preferences {
    /// The shutter's sound.
    #[template_child]
    pub(super) shutter_sound: TemplateChild<adw::SwitchRow>,
    /// The composition guidelines.
    #[template_child]
    pub(super) guidelines: TemplateChild<adw::SwitchRow>,
    /// The viewfinder's mirror.
    #[template_child]
    pub(super) mirror: TemplateChild<adw::SwitchRow>,
    /// The camera shown's group, titled by its name.
    #[template_child]
    pub(super) camera_group: TemplateChild<adw::PreferencesGroup>,
    /// The camera's resolution: "Automatic", then its sizes.
    #[template_child]
    pub(super) resolution: TemplateChild<ChoiceRow>,
    /// The camera's frame rate: the size's rates, or "Automatic".
    #[template_child]
    pub(super) rate: TemplateChild<ChoiceRow>,
    /// The picture format.
    #[template_child]
    pub(super) picture_format: TemplateChild<ChoiceRow>,
    /// A JPEG's quality step.
    #[template_child]
    pub(super) picture_quality: TemplateChild<ChoiceRow>,
    /// The video's codec.
    #[template_child]
    pub(super) video_format: TemplateChild<ChoiceRow>,
    /// The video's picture's quality step.
    #[template_child]
    pub(super) video_quality: TemplateChild<ChoiceRow>,
    /// The video's sound's quality step.
    #[template_child]
    pub(super) sound_quality: TemplateChild<ChoiceRow>,
    /// Whether a video records sound.
    #[template_child]
    pub(super) record_sound: TemplateChild<adw::SwitchRow>,
    /// The microphone.
    #[template_child]
    pub(super) microphone: TemplateChild<adw::ComboRow>,
    /// Its items.
    #[template_child]
    pub(super) microphones: TemplateChild<gtk::StringList>,
    /// The window's settings.
    #[property(get, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The key of the camera the rows of the camera stand for.
    pub(super) camera: RefCell<String>,
    /// The modes the camera offers.
    pub(super) offers: RefCell<Vec<Offer>>,
    /// The sizes the resolution's items after "Automatic" stand for.
    pub(super) sizes: RefCell<Vec<(u32, u32)>>,
    /// The rates the frame rate's items stand for.
    pub(super) rate_items: RefCell<Vec<Rate>>,
    /// The codecs the video format's items after "Automatic" stand for.
    pub(super) codecs: RefCell<Vec<VideoCodec>>,
    /// The microphones the microphone's items stand for, by their names
    /// and descriptions: the default's first, empty.
    pub(super) microphone_items: RefCell<Vec<(String, String)>>,
    /// The window's microphones and the handler of their changes, while
    /// the preferences follow them.
    pub(super) followed: RefCell<Vec<(Microphones, glib::SignalHandlerId)>>,
    /// Whether the rows are being filled from the settings: a change made
    /// then is the settings', not the person's.
    pub(super) filling: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosCameraPreferences";
    type Type = super::Preferences;
    type ParentType = adw::PreferencesDialog;

    fn class_init(class: &mut Self::Class) {
        ChoiceRow::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Preferences {
    /// Stops following the window's microphones.
    fn dispose(&self) {
        for (microphones, handler) in self.followed.take() {
            microphones.disconnect(handler);
        }
    }
}

impl WidgetImpl for Preferences {}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
