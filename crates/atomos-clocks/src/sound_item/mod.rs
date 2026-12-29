// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/sound.vala`; ported to Rust, a sound named by its word rather
//! than a file's URI.
//!
//! One of the alarm sounds as the chooser shows it (GNOME Clocks'
//! `Sound`, `src/sound.vala`): its name, and whether it is chosen and
//! plays.

mod imp;

use atomos_clocks_model::sound::Sound;
use glib::subclass::prelude::*;

use crate::messages;

glib::wrapper! {
    /// One of the alarm sounds.
    pub struct SoundItem(ObjectSubclass<imp::SoundItem>);
}

impl SoundItem {
    /// The item of `sound`.
    #[must_use]
    pub fn new(sound: Sound) -> Self {
        let item: Self = glib::Object::new();
        item.imp().word.replace(sound.word().to_owned());
        item.imp()
            .label
            .replace(messages::translated(sound.label()));
        item
    }

    /// The sound.
    #[must_use]
    pub fn sound(&self) -> Sound {
        Sound::of_word(&self.word()).unwrap_or_default()
    }
}
