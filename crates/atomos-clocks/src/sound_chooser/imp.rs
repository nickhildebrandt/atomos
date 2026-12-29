// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/sound-chooser.vala`, `data/ui/sound-chooser.ui`,
//! `src/alarm-sound-model.vala`; ported to Rust as gtk-rs's subclass, a toast for a failed
//! preview added.
//!
//! The sound chooser's subclass.

use std::cell::RefCell;

use adw::subclass::prelude::*;
use glib::prelude::*;

use crate::bell::Bell;

/// The sound chooser's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::SoundChooser)]
#[template(file = "../../data/ui/sound_chooser.ui")]
pub struct SoundChooser {
    /// The group of silence.
    #[template_child]
    pub(super) silent_group: TemplateChild<adw::PreferencesGroup>,
    /// The group of the sounds.
    #[template_child]
    pub(super) sound_group: TemplateChild<adw::PreferencesGroup>,
    /// Every sound's item, silence first.
    pub(super) items: RefCell<Vec<crate::sound_item::SoundItem>>,
    /// The word of the chosen sound.
    #[property(get, set = Self::set_sound)]
    pub(super) sound: RefCell<String>,
    /// The preview.
    pub(super) bell: Bell,
}

impl SoundChooser {
    /// Chooses a sound, by its word.
    fn set_sound(&self, word: String) {
        self.sound.replace(word);
        self.obj().mark();
    }
}

#[glib::object_subclass]
impl ObjectSubclass for SoundChooser {
    const NAME: &'static str = "AtomosClocksSoundChooser";
    type Type = super::SoundChooser;
    type ParentType = adw::NavigationPage;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action(
            "sound.choose",
            Some(glib::VariantTy::STRING),
            |chooser, _, word| {
                chooser.choose(word.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for SoundChooser {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().fill();
    }

    fn dispose(&self) {
        self.bell.stop();
    }
}

impl WidgetImpl for SoundChooser {}

impl NavigationPageImpl for SoundChooser {
    fn hiding(&self) {
        self.parent_hiding();
        self.obj().quiet();
    }
}
