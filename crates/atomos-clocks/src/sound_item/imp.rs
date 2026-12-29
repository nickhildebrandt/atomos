// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/sound.vala`; ported to Rust as gtk-rs's subclass.
//!
//! The sound item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The sound item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::SoundItem)]
pub struct SoundItem {
    /// The word the settings keep the sound by.
    #[property(get)]
    pub(super) word: RefCell<String>,
    /// Its name, in the user's language.
    #[property(get)]
    pub(super) label: RefCell<String>,
    /// Whether it is the alarm's sound.
    #[property(get, set)]
    pub(super) selected: Cell<bool>,
    /// Whether it plays, as a preview.
    #[property(get, set)]
    pub(super) ringing: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for SoundItem {
    const NAME: &'static str = "AtomosClocksSoundItem";
    type Type = super::SoundItem;
}

#[glib::derived_properties]
impl ObjectImpl for SoundItem {}
