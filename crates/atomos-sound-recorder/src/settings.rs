// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SoundRecorder.gschema.xml`, ported from GNOME
//! Sound Recorder's `data/app.drey.Vocalis.gschema.xml.in`).
//!
//! The format, the quality, the channels, the microphone and the folder
//! are the preferences ([`crate::preferences`]), written the moment a
//! person chooses -- upstream's main menu had the format and the channels
//! as radio items, which the rulebook's primary menu has no place for
//! (R23.2), and had no other. The format and the quality hold the one
//! catalogue of encodings' words (`atomos_encoding`), `automatic` first
//! for the machine's own choice, as every setting of an encoding does; the
//! channels' enumeration is mirrored by the [`glib::Enum`]
//! [`AudioChannel`]. A test holds each enumeration's nicks to the
//! schema's. A recording reads them as it starts ([`encoding`]). The
//! window's size and whether it is maximised are the kit's keys
//! (`atomos_desktop_kit::window_state`), as every app of the desktop keeps
//! them; upstream's `window-size` and `window-position`, which nothing
//! read or wrote, are not ported.

use std::path::{Path, PathBuf};

use atomos_sound_recorder_model::encoding::{Channels, Encoding};
use atomos_sound_recorder_model::location;
use gio::prelude::*;

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.SoundRecorder";

/// The keys of the schema.
pub mod keys {
    /// The format a recording is made in: `automatic` or a sound codec's
    /// word.
    pub const AUDIO_FORMAT: &str = "audio-format";
    /// The quality step of its encoder's settings: `automatic` or a step's
    /// word.
    pub const AUDIO_QUALITY: &str = "audio-quality";
    /// The channels a recording keeps.
    pub const AUDIO_CHANNEL: &str = "audio-channel";
    /// The microphone, `(ss)`: its name and description, or two empty
    /// strings for the system's default.
    pub const MICROPHONE: &str = "microphone";
    /// The folder of recordings, a URI; empty for the default.
    pub const RECORDINGS_FOLDER: &str = "recordings-folder";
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

/// The encoding a recording from a microphone of `count` channels is made
/// in, as `settings` choose it: the format and the step of their words,
/// the machine's own choice of each where they leave it to the machine
/// ([`Encoding::chosen`]), and the channels [`keys::AUDIO_CHANNEL`] keeps
/// of such a microphone.
#[must_use]
pub fn encoding(settings: &gio::Settings, count: Option<u32>) -> Encoding {
    Encoding::chosen(
        &settings.string(keys::AUDIO_FORMAT),
        &settings.string(keys::AUDIO_QUALITY),
        audio_channel(settings).resolved(count),
    )
}

/// The channels' choice `settings` hold: the default where its nick is
/// none of the enumeration's, which the schema never holds.
#[must_use]
pub fn audio_channel(settings: &gio::Settings) -> AudioChannel {
    glib::EnumClass::new::<AudioChannel>()
        .to_value_by_nick(&settings.string(keys::AUDIO_CHANNEL))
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
