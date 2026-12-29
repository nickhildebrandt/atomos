// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/sound-chooser.vala`, `data/ui/sound-chooser.ui`,
//! `src/alarm-sound-model.vala`; ported to Rust, the sounds collated in the user's language
//! and a failed preview said.
//!
//! The page of the alarm dialog that chooses the alarm's sound: silence,
//! then the sounds by their names in the user's language; choosing one
//! plays it, choosing the chosen one again stops or plays it (GNOME Clocks'
//! `SoundChooser`, `src/sound-chooser.vala`,
//! `data/ui/sound-chooser.ui`, with `Alarm.SoundModel`,
//! `src/alarm-sound-model.vala`).
//!
//! Upstream ordered the sounds by `strcmp` of their translated names; here
//! they are in the desktop's one order of names
//! ([`atomos_matching::compare_names`], decision 0205). The preview stops
//! when the page is left. A preview whose stream fails is no longer marked as
//! playing, and a toast of the page says that the sound could not be
//! played (R31-10); the bell says why in the journal.

mod imp;

use adw::prelude::*;
use atomos_clocks_model::sound::Sound;
use atomos_desktop_kit::toast;
use glib::subclass::prelude::*;

use crate::messages;
use crate::sound_item::SoundItem;
use crate::sound_row::SoundRow;

glib::wrapper! {
    /// The page that chooses the alarm's sound.
    pub struct SoundChooser(ObjectSubclass<imp::SoundChooser>)
        @extends adw::NavigationPage, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl SoundChooser {
    /// Makes the rows (from `constructed`).
    fn fill(&self) {
        let imp = self.imp();
        let mut items: Vec<SoundItem> = Sound::ALL.into_iter().map(SoundItem::new).collect();
        // Silence first, then the sounds in the one order of their names.
        items[1..]
            .sort_by(|one, other| atomos_matching::compare_names(&one.label(), &other.label()));
        for (index, item) in items.iter().enumerate() {
            let group = if index == 0 {
                &imp.silent_group
            } else {
                &imp.sound_group
            };
            group.add(&SoundRow::new(item));
        }
        imp.items.replace(items);
        self.mark();
    }

    /// Every sound's item, in the order shown.
    #[must_use]
    pub fn items(&self) -> Vec<SoundItem> {
        self.imp().items.borrow().clone()
    }

    /// The chosen sound.
    #[must_use]
    pub fn chosen(&self) -> Sound {
        Sound::of_word(&self.sound()).unwrap_or_default()
    }

    /// Chooses the sound `word` names and plays it; the chosen sound's
    /// preview is stopped or played again (`row_activated`).
    pub fn choose(&self, word: &str) {
        let imp = self.imp();
        let again = self.sound() == word;
        let was_ringing = imp.bell.is_ringing();
        imp.bell.stop();
        if again && was_ringing {
            self.mark();
            return;
        }
        if !again {
            self.set_sound(word);
        }
        if let Some(file) = self.chosen().file() {
            imp.bell.ring(
                file,
                true,
                glib::clone!(
                    #[weak(rename_to = chooser)]
                    self,
                    move || chooser.failed()
                ),
            );
        }
        self.mark();
    }

    /// The preview's stream: the one rung last and not stopped since,
    /// failed or not.
    #[must_use]
    pub fn preview(&self) -> Option<gtk::MediaStream> {
        self.imp().bell.stream()
    }

    /// The preview's stream failed: its mark goes, and a toast says so.
    fn failed(&self) {
        self.mark();
        toast::show(self, &messages::translated(messages::SOUND_NOT_PLAYED));
    }

    /// Stops the preview.
    pub fn quiet(&self) {
        self.imp().bell.stop();
        self.mark();
    }

    /// Marks the chosen sound's item, and whether it plays.
    fn mark(&self) {
        let word = self.sound();
        let ringing = self.imp().bell.is_ringing();
        for item in self.items() {
            let chosen = item.word() == word;
            item.set_selected(chosen);
            item.set_ringing(chosen && ringing);
        }
    }
}
