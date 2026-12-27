// SPDX-License-Identifier: Apache-2.0

//! What a choice does, in the person's words: the one description of a
//! choice's effect on quality, file size and the machine's load (the
//! owner, 2026-12-24 01:45, D-20261224-0145-3), which every app that
//! offers an encoding shows beside each choice -- the Camera's settings
//! first, the Sound Recorder's preferences, Files' converting window
//! (decision 0296) as it is.
//!
//! An [`Explanation`] is a sentence of plain words, without a codec's name,
//! and the facts that differ from choice to choice: the size a minute or
//! a picture is expected to take, and who does the work and how heavy it
//! is. The crate translates nothing: every message is an untranslated
//! `msgid` an app looks up in its own domain, and [`Explanation::facts`]
//! fills the facts with what the app hands it -- its translation and its
//! locale's size -- so that the words are built once.

use atomos_gettext::Message;

use crate::codec::{SoundCodec, VideoCodec};
use crate::picture::PictureFormat;
use crate::step::{Kind, Step};

/// Who does a choice's work, and how heavy it is for the processor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Work {
    /// The graphics card: light on the processor and the battery.
    Graphics,
    /// The processor, lightly: a sound, a picture.
    Light,
    /// The processor, a moderate load.
    Moderate,
    /// The processor, a heavy load that drains a battery faster.
    Heavy,
}

impl Work {
    /// The sentence that says it.
    #[must_use]
    pub const fn message(self) -> Message {
        match self {
            Self::Graphics => WORK_GRAPHICS,
            Self::Light => WORK_LIGHT,
            Self::Moderate => WORK_MODERATE,
            Self::Heavy => WORK_HEAVY,
        }
    }
}

/// The size a choice's file is expected to take, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Size {
    /// A minute of a recording.
    Minute(u64),
    /// One picture.
    Picture(u64),
}

/// What a choice does: its sentence, and the facts beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Explanation {
    /// Its effect on quality and size, in plain words.
    pub effect: Message,
    /// The size a file of it is expected to take, where the catalogue can
    /// say it.
    pub size: Option<Size>,
    /// Who does its work, where it is the choice's to say.
    pub work: Option<Work>,
}

impl Explanation {
    /// The facts' line, where it has any: the size, then the work, apart
    /// by a middle dot, each translated by `translated` and the size
    /// written by `size` -- an app's own translation and its locale's
    /// writing of a size.
    #[must_use]
    pub fn facts(
        &self,
        translated: impl Fn(Message) -> String,
        size: impl Fn(u64) -> String,
    ) -> Option<String> {
        let sized = self.size.map(|expected| {
            let (message, bytes) = match expected {
                Size::Minute(bytes) => (SIZE_MINUTE, bytes),
                Size::Picture(bytes) => (SIZE_PICTURE, bytes),
            };
            atomos_gettext::filled(&translated(message), &[&size(bytes)])
        });
        let worked = self.work.map(|work| translated(work.message()));
        let facts: Vec<String> = sized.into_iter().chain(worked).collect();
        (!facts.is_empty()).then(|| facts.join(" \u{b7} "))
    }
}

/// The choice that leaves a setting to the machine, first in every list
/// (the owner, 2026-12-24 01:45): its label.
pub const AUTOMATIC: Message = Message::new("Automatic (recommended)");

/// A video codec's sentence, by what plays it and what it saves.
#[must_use]
pub const fn video_codec(codec: VideoCodec) -> Message {
    match codec {
        VideoCodec::H264 => VIDEO_H264,
        VideoCodec::Hevc => VIDEO_HEVC,
        VideoCodec::Av1 => VIDEO_AV1,
        VideoCodec::Vp9 => VIDEO_VP9,
    }
}

/// A sound codec's sentence, by what plays it and what it saves: the
/// choice of a sound's format, written alone -- the Sound Recorder's, and
/// a sound converted by itself.
#[must_use]
pub const fn sound_codec(codec: SoundCodec) -> Message {
    match codec {
        SoundCodec::Aac => SOUND_AAC,
        SoundCodec::Opus => SOUND_OPUS,
        SoundCodec::Mp3 => SOUND_MP3,
        SoundCodec::Flac => SOUND_FLAC,
        SoundCodec::Vorbis => SOUND_VORBIS,
    }
}

/// A quality step's sentence for `kind`.
#[must_use]
pub const fn step(kind: Kind, step: Step) -> Message {
    match (kind, step) {
        (Kind::Video, Step::Smallest) => VIDEO_SMALLEST,
        (Kind::Video, Step::Small) => VIDEO_SMALL,
        (Kind::Video, Step::Standard) => VIDEO_STANDARD,
        (Kind::Video, Step::High) => VIDEO_HIGH,
        (Kind::Video, Step::Best) => VIDEO_BEST,
        (Kind::Sound, Step::Smallest) => SOUND_SMALLEST,
        (Kind::Sound, Step::Small) => SOUND_SMALL,
        (Kind::Sound, Step::Standard) => SOUND_STANDARD,
        (Kind::Sound, Step::High) => SOUND_HIGH,
        (Kind::Sound, Step::Best) => SOUND_BEST,
        (Kind::Picture, Step::Smallest) => PICTURE_SMALLEST,
        (Kind::Picture, Step::Small) => PICTURE_SMALL,
        (Kind::Picture, Step::Standard) => PICTURE_STANDARD,
        (Kind::Picture, Step::High) => PICTURE_HIGH,
        (Kind::Picture, Step::Best) => PICTURE_BEST,
    }
}

/// A step's label.
#[must_use]
pub const fn step_label(step: Step) -> Message {
    match step {
        Step::Smallest => LABEL_SMALLEST,
        Step::Small => LABEL_SMALL,
        Step::Standard => LABEL_STANDARD,
        Step::High => LABEL_HIGH,
        Step::Best => LABEL_BEST,
    }
}

/// A picture format's sentence.
#[must_use]
pub const fn picture_format(format: PictureFormat) -> Message {
    match format {
        PictureFormat::Jpeg => PICTURE_JPEG,
        PictureFormat::Png => PICTURE_PNG,
    }
}

/// The context every step's label is translated in, so that "High" or
/// "Best" of a quality is never taken for another's.
const QUALITY: &str = "quality step";

/// The smallest step's label.
pub const LABEL_SMALLEST: Message = Message::in_context(QUALITY, "Smallest");
/// The small step's label.
pub const LABEL_SMALL: Message = Message::in_context(QUALITY, "Small");
/// The standard step's label.
pub const LABEL_STANDARD: Message = Message::in_context(QUALITY, "Standard");
/// The high step's label.
pub const LABEL_HIGH: Message = Message::in_context(QUALITY, "High");
/// The best step's label.
pub const LABEL_BEST: Message = Message::in_context(QUALITY, "Best");

/// H.264's sentence.
pub const VIDEO_H264: Message = Message::new("Plays on every phone, computer and TV.");
/// HEVC's sentence.
pub const VIDEO_HEVC: Message =
    Message::new("Plays on most newer devices; older ones cannot play it.");
/// AV1's sentence.
pub const VIDEO_AV1: Message = Message::new("A modern free format; older devices cannot play it.");
/// VP9's sentence.
pub const VIDEO_VP9: Message = Message::new("A free format most computers and browsers play.");

/// AAC's sentence.
pub const SOUND_AAC: Message = Message::new("Plays on every phone, computer and car radio.");
/// Opus's sentence.
pub const SOUND_OPUS: Message =
    Message::new("The best sound for its size; plays on most devices from recent years.");
/// MP3's sentence.
pub const SOUND_MP3: Message =
    Message::new("Plays on every device, old ones too; larger files for the same sound.");
/// FLAC's sentence.
pub const SOUND_FLAC: Message =
    Message::new("Keeps every detail of the sound; files many times larger.");
/// Vorbis's sentence.
pub const SOUND_VORBIS: Message =
    Message::new("An older free format most computers play; larger files for the same sound.");

/// The smallest video step's sentence.
pub const VIDEO_SMALLEST: Message =
    Message::new("The smallest files; fine detail and fast movement look blocky.");
/// The small video step's sentence.
pub const VIDEO_SMALL: Message = Message::new("Small files that still look good on a phone.");
/// The standard video step's sentence.
pub const VIDEO_STANDARD: Message =
    Message::new("Good quality at a moderate size, right for most videos.");
/// The high video step's sentence.
pub const VIDEO_HIGH: Message = Message::new("Finer detail for large screens; larger files.");
/// The best video step's sentence.
pub const VIDEO_BEST: Message =
    Message::new("As close to the original as the format allows; the largest files.");

/// The smallest sound step's sentence.
pub const SOUND_SMALLEST: Message = Message::new("Enough for speech; music sounds dull.");
/// The small sound step's sentence.
pub const SOUND_SMALL: Message = Message::new("Clear speech and acceptable music.");
/// The standard sound step's sentence.
pub const SOUND_STANDARD: Message = Message::new("Good for speech and music.");
/// The high sound step's sentence.
pub const SOUND_HIGH: Message = Message::new("Music with every detail most ears hear.");
/// The best sound step's sentence.
pub const SOUND_BEST: Message =
    Message::new("Hardly told apart from the original; the largest sound.");

/// The smallest picture step's sentence.
pub const PICTURE_SMALLEST: Message =
    Message::new("The smallest files; edges and skies show blocks.");
/// The small picture step's sentence.
pub const PICTURE_SMALL: Message =
    Message::new("Small files for sending; details soften when you look closely.");
/// The standard picture step's sentence.
pub const PICTURE_STANDARD: Message =
    Message::new("Good quality at a moderate size, right for most pictures.");
/// The high picture step's sentence.
pub const PICTURE_HIGH: Message = Message::new("Fine detail kept; larger files.");
/// The best picture step's sentence.
pub const PICTURE_BEST: Message = Message::new("Hardly any loss; the largest files.");

/// JPEG's sentence.
pub const PICTURE_JPEG: Message =
    Message::new("Opens everywhere; small files with a slight loss of detail.");
/// PNG's sentence.
pub const PICTURE_PNG: Message = Message::new("No loss of detail at all; much larger files.");

/// The size a minute takes, `%s` the size.
pub const SIZE_MINUTE: Message = Message::new("About %s a minute");
/// The size a picture takes, `%s` the size.
pub const SIZE_PICTURE: Message = Message::new("About %s a picture");

/// The graphics card's work.
pub const WORK_GRAPHICS: Message =
    Message::new("The graphics card does the work, which saves battery");
/// The processor's light work.
pub const WORK_LIGHT: Message = Message::new("Little work for the processor");
/// The processor's moderate work.
pub const WORK_MODERATE: Message = Message::new("The processor does the work: a moderate load");
/// The processor's heavy work.
pub const WORK_HEAVY: Message =
    Message::new("The processor does the work: a heavy load that drains the battery faster");

/// Every message the crate can return, in the order a translation template
/// lists them.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![
        AUTOMATIC,
        LABEL_SMALLEST,
        LABEL_SMALL,
        LABEL_STANDARD,
        LABEL_HIGH,
        LABEL_BEST,
        VIDEO_H264,
        VIDEO_HEVC,
        VIDEO_AV1,
        VIDEO_VP9,
        SOUND_AAC,
        SOUND_OPUS,
        SOUND_MP3,
        SOUND_FLAC,
        SOUND_VORBIS,
        VIDEO_SMALLEST,
        VIDEO_SMALL,
        VIDEO_STANDARD,
        VIDEO_HIGH,
        VIDEO_BEST,
        SOUND_SMALLEST,
        SOUND_SMALL,
        SOUND_STANDARD,
        SOUND_HIGH,
        SOUND_BEST,
        PICTURE_SMALLEST,
        PICTURE_SMALL,
        PICTURE_STANDARD,
        PICTURE_HIGH,
        PICTURE_BEST,
        PICTURE_JPEG,
        PICTURE_PNG,
        SIZE_MINUTE,
        SIZE_PICTURE,
        WORK_GRAPHICS,
        WORK_LIGHT,
        WORK_MODERATE,
        WORK_HEAVY,
    ]
}

/// The note a translator reads beside `message`, where it has one.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        SIZE_MINUTE => Some("Translators: %s is a size, such as \"45 MB\"."),
        SIZE_PICTURE => Some("Translators: %s is a size, such as \"2.1 MB\"."),
        AUTOMATIC => Some("Translators: the choice that leaves a setting to the computer."),
        _ => None,
    }
}
