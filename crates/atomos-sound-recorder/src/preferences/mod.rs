// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences (the rulebook, R23.10; the design's §5.3): the settings
//! that change how a recording is made, which upstream's main menu held as
//! its Format and Channel submenus -- a primary menu has no submenu and no
//! setting (R23.2). The dialog is libadwaita's `AdwPreferencesDialog`, one
//! page, a group per subject -- "Recording" -- and a row per setting, in
//! upstream's words: "Preferred Format" and "Audio Channel".
//!
//! A row chooses one of a setting's values: [`Choice`] names the row's
//! items' values, the schema's nicks in the row's order, and the row is
//! bound to its key both ways, so that a choice is written the moment it is
//! made (R8.3) and a change from elsewhere shows. A setting more is a row
//! in the template and a [`Choice`] here, a subject more a group.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::settings::keys;
use crate::window::Window;

glib::wrapper! {
    /// The preferences.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// A setting a row chooses: its key, and the values of the row's items,
/// the schema's nicks, in the row's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    /// The key.
    pub key: &'static str,
    /// The nick of each item.
    pub nicks: &'static [&'static str],
}

/// The format: Vorbis, Opus, FLAC, MP3, upstream's menu's order.
pub const FORMAT: Choice = Choice {
    key: keys::AUDIO_PROFILE,
    nicks: &["vorbis", "opus", "flac", "mp3"],
};

/// The channels: mono first, the fewer.
pub const CHANNELS: Choice = Choice {
    key: keys::AUDIO_CHANNEL,
    nicks: &["mono", "stereo"],
};

impl Preferences {
    /// The preferences of `settings`, each row bound to its key.
    #[must_use]
    pub fn new(settings: &gio::Settings) -> Self {
        let preferences: Self = glib::Object::new();
        for (row, choice) in preferences.rows() {
            bound(settings, &row, choice);
        }
        preferences
    }

    /// Each row and the setting it chooses.
    #[must_use]
    pub fn rows(&self) -> [(adw::ComboRow, Choice); 2] {
        let imp = self.imp();
        [(imp.format.get(), FORMAT), (imp.channels.get(), CHANNELS)]
    }
}

/// Shows the preferences over `window`, the Sound Recorder's window, of its
/// settings: the program's `preferences`. Nothing is shown over another
/// window, which has no settings of the Sound Recorder's.
pub fn present(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        Preferences::new(&window.settings()).present(Some(window));
    }
}

/// Binds `row`'s selected item to `choice`'s key, both ways: the item of
/// the key's nick is selected, and the nick of the item selected written.
fn bound(settings: &gio::Settings, row: &adw::ComboRow, choice: Choice) {
    let nicks = choice.nicks;
    settings
        .bind(choice.key, row, "selected")
        .mapping(move |variant, _| {
            let nick = variant.str()?;
            let position = nicks.iter().position(|known| *known == nick)?;
            u32::try_from(position)
                .ok()
                .map(|position| position.to_value())
        })
        .set_mapping(move |value, _| {
            let position = usize::try_from(value.get::<u32>().ok()?).ok()?;
            nicks.get(position).map(ToVariant::to_variant)
        })
        .build();
}
