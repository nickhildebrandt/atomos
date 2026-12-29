// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `data/app.drey.Vocalis.gschema.xml.in`; ported to Rust, the window's size
//! the compositor's and the preferences' keys added.
//!
//! The Sound Recorder's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SoundRecorder.gschema.xml`, ported from GNOME
//! Sound Recorder's `data/app.drey.Vocalis.gschema.xml.in`).
//!
//! The format, the quality, the channels, the microphone and the folder
//! are the preferences ([`crate::preferences`]), written the moment a
//! person chooses -- upstream's main menu had the format and the channels
//! as radio items, which the rulebook's primary menu has no place for
//! (R23.2), and had no other. The three enumerations are mirrored by
//! [`glib::Enum`]s, [`AudioProfile`], [`AudioQuality`] and
//! [`AudioChannel`], whose nicks a test holds to the schema's; the window
//! binds their keys to properties of those types, which a recording reads
//! as it starts. The window's size and whether it is maximised are the
//! compositor's to keep, as every window's (decision 0361); upstream's
//! `window-size` and `window-position`, which nothing read or wrote, are
//! not ported.

use std::path::{Path, PathBuf};

use atomos_sound_recorder_model::location;
use atomos_sound_recorder_model::profile::{Channels, Profile, Quality};
use gio::prelude::*;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("SoundRecorder");

/// The keys of the schema.
pub mod keys {
    /// The profile a recording is made in.
    pub const AUDIO_PROFILE: &str = "audio-profile";
    /// The step of its encoder's settings.
    pub const AUDIO_QUALITY: &str = "audio-quality";
    /// The channels a recording keeps.
    pub const AUDIO_CHANNEL: &str = "audio-channel";
    /// The microphone, `(ss)`: its name and description, or two empty
    /// strings for the system's default.
    pub const MICROPHONE: &str = "microphone";
    /// The folder of recordings, a URI; empty for the default.
    pub const RECORDINGS_FOLDER: &str = "recordings-folder";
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

/// The schema's `de.ts13.atomos.SoundRecorder.AudioQuality`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosSoundRecorderAudioQuality")]
pub enum AudioQuality {
    /// For a voice.
    #[enum_value(nick = "speech")]
    Speech,
    /// The schema's default.
    #[default]
    #[enum_value(nick = "standard")]
    Standard,
    /// For music.
    #[enum_value(nick = "high")]
    High,
}

impl From<AudioQuality> for Quality {
    fn from(chosen: AudioQuality) -> Self {
        match chosen {
            AudioQuality::Speech => Self::Speech,
            AudioQuality::Standard => Self::Standard,
            AudioQuality::High => Self::High,
        }
    }
}

/// The schema's `de.ts13.atomos.SoundRecorder.AudioChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosSoundRecorderAudioChannel")]
pub enum AudioChannel {
    /// As many as the microphone has, two at most: the schema's default.
    #[default]
    #[enum_value(nick = "automatic")]
    Automatic,
    /// One channel.
    #[enum_value(nick = "mono")]
    Mono,
    /// Two channels.
    #[enum_value(nick = "stereo")]
    Stereo,
}

impl AudioChannel {
    /// The channels a recording keeps from a microphone of `count`
    /// channels, where the sound server says them.
    #[must_use]
    pub fn resolved(self, count: Option<u32>) -> Channels {
        match self {
            Self::Automatic => Channels::of_device(count),
            Self::Mono => Channels::Mono,
            Self::Stereo => Channels::Stereo,
        }
    }
}

/// Binds the window's `audio-profile`, `audio-quality` and `audio-channel`
/// to the keys of the same names: GSettings maps an enumeration key to an
/// enumeration property by its nicks, and the property follows every
/// change.
pub fn bind(settings: &gio::Settings, window: &impl IsA<glib::Object>) {
    for key in [
        keys::AUDIO_PROFILE,
        keys::AUDIO_QUALITY,
        keys::AUDIO_CHANNEL,
    ] {
        settings.bind(key, window, key).get().build();
    }
}

/// The profile `settings` choose.
#[must_use]
pub fn audio_profile(settings: &gio::Settings) -> AudioProfile {
    glib::EnumClass::new::<AudioProfile>()
        .to_value_by_nick(&settings.string(keys::AUDIO_PROFILE))
        .and_then(|value| value.get().ok())
        .unwrap_or_default()
}

/// The microphone chosen in `settings`: its name, empty for the default,
/// and its description.
#[must_use]
pub fn microphone(settings: &gio::Settings) -> (String, String) {
    settings.get(keys::MICROPHONE)
}

/// The folder recordings are kept in, as `settings` choose it: the folder
/// of [`keys::RECORDINGS_FOLDER`]'s URI where that is a local folder, else
/// `Recordings` in the person's music directory (the owner's answer to
/// Q10).
#[must_use]
pub fn recordings_folder(settings: &gio::Settings) -> PathBuf {
    let default = location::default(
        glib::user_special_dir(glib::UserDirectory::Music).as_deref(),
        &glib::home_dir(),
    );
    let uri = settings.string(keys::RECORDINGS_FOLDER);
    let chosen = if uri.is_empty() {
        PathBuf::new()
    } else {
        gio::File::for_uri(&uri).path().unwrap_or_default()
    };
    location::chosen(Path::new(&chosen), default)
}
