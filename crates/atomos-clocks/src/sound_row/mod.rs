// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/sound-chooser-row.vala`, `data/ui/sound-chooser-row.ui`;
//! ported to Rust, its texts and marks bound to the sound's item.
//!
//! A row of the sound chooser: the sound's name, a pause mark while its
//! preview plays and a check mark while it is chosen; silence has a bell
//! crossed out before its name (GNOME Clocks' `SoundChooserRow`,
//! `src/sound-chooser-row.vala`, `data/ui/sound-chooser-row.ui`).
//!
//! The chosen row is `selected` for assistive technologies, and `checked`
//! while it plays, as upstream sets them.

mod imp;

use adw::prelude::*;
use atomos_clocks_model::sound::Sound;

use crate::sound_item::SoundItem;

glib::wrapper! {
    /// A row of the sound chooser.
    pub struct SoundRow(ObjectSubclass<imp::SoundRow>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl SoundRow {
    /// The row of a sound.
    #[must_use]
    pub fn new(item: &SoundItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Adds silence's bell, and follows the item's states.
    fn bind(&self) {
        let Some(item) = self.item() else {
            return;
        };
        self.set_action_name(Some("sound.choose"));
        self.set_action_target_value(Some(&item.word().to_variant()));
        if item.sound() == Sound::Silent {
            let bell = gtk::Image::from_icon_name("bell-outline-none-symbolic");
            bell.set_accessible_role(gtk::AccessibleRole::Presentation);
            self.add_prefix(&bell);
        }
        for property in ["selected", "ringing"] {
            item.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = row)]
                    self,
                    move |item, _| row.states(item)
                ),
            );
        }
        self.states(&item);
    }

    /// Sets the accessible states of the item's.
    //
    // A mirror, not a binding: accessible states have no property to bind
    // (R4.5).
    fn states(&self, item: &SoundItem) {
        if item.selected() {
            self.update_state(&[
                gtk::accessible::State::Checked(if item.ringing() {
                    gtk::AccessibleTristate::True
                } else {
                    gtk::AccessibleTristate::False
                }),
                gtk::accessible::State::Selected(Some(true)),
            ]);
        } else {
            self.reset_state(gtk::AccessibleState::Checked);
            self.update_state(&[gtk::accessible::State::Selected(Some(false))]);
        }
    }
}
