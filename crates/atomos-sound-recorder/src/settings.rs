// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SoundRecorder.gschema.xml`, ported from GNOME
//! Sound Recorder's `data/app.drey.Vocalis.gschema.xml.in`).
//!
//! The format and the channels are enumerations the preferences
//! ([`crate::preferences`]) write the moment a person chooses -- upstream's
//! main menu had them as radio items, which the rulebook's primary menu has
//! no place for (R23.2). Each is mirrored by a [`glib::Enum`],
//! [`AudioProfile`] and [`AudioChannel`], whose nicks a test holds to the
//! schema's; the window binds the keys to properties of those types, which
//! a recording reads as it starts, as the model's [`Profile`] and
//! [`Channels`]. The window's size and whether it is maximised are the
//! kit's keys (`atomos_desktop_kit::window_state`), as every app of the
//! desktop keeps them; upstream's `window-size` and `window-position`,
//! which nothing read or wrote, are not ported.

use atomos_sound_recorder_model::profile::{Channels, Profile};
use gio::prelude::*;

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.SoundRecorder";

/// The keys of the schema.
pub mod keys {
    /// The profile a recording is made in.
    pub const AUDIO_PROFILE: &str = "audio-profile";
    /// The channels a recording keeps.
    pub const AUDIO_CHANNEL: &str = "audio-channel";
}

/// The schema's `de.ts13.atomos.SoundRecorder.AudioProfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosSoundRecorderAudioProfile")]
pub enum AudioProfile {
    /// Vorbis in Ogg.
    #[enum_value(nick = "vorbis")]
    Vorbis,
    /// Opus in Ogg, the schema's default.
    #[default]
    #[enum_value(nick = "opus")]
    Opus,
    /// FLAC.
    #[enum_value(nick = "flac")]
    Flac,
    /// MP3.
    #[enum_value(nick = "mp3")]
    Mp3,
}

impl From<AudioProfile> for Profile {
    fn from(chosen: AudioProfile) -> Self {
        match chosen {
            AudioProfile::Vorbis => Self::Vorbis,
            AudioProfile::Opus => Self::Opus,
            AudioProfile::Flac => Self::Flac,
            AudioProfile::Mp3 => Self::Mp3,
        }
    }
}

/// The schema's `de.ts13.atomos.SoundRecorder.AudioChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosSoundRecorderAudioChannel")]
pub enum AudioChannel {
    /// Two channels, the schema's default.
    #[default]
    #[enum_value(nick = "stereo")]
    Stereo,
    /// One channel.
    #[enum_value(nick = "mono")]
    Mono,
}

impl From<AudioChannel> for Channels {
    fn from(chosen: AudioChannel) -> Self {
        match chosen {
            AudioChannel::Stereo => Self::Stereo,
            AudioChannel::Mono => Self::Mono,
        }
    }
}

/// Binds the window's `audio-profile` and `audio-channel` to the keys of
/// the same names: GSettings maps an enumeration key to an enumeration
/// property by its nicks, and the property follows every change.
pub fn bind(settings: &gio::Settings, window: &impl IsA<glib::Object>) {
    for key in [keys::AUDIO_PROFILE, keys::AUDIO_CHANNEL] {
        settings.bind(key, window, key).get().build();
    }
}
