// SPDX-License-Identifier: Apache-2.0

//! The codecs the desktop writes: each with its consent class, its media
//! type in `GStreamer`'s caps, its parser where a container needs one, and
//! the uses it serves.
//!
//! A codec's consent class is the project's to give (decision 0118): a
//! project that takes nothing proprietary has no encoder and no decoder of
//! a patent-pool codec, so the class is what explains a codec's absence,
//! never what makes it absent -- the machine's registry does that
//! ([`crate::encoder::available`], [`crate::recording::encoders`]).

/// Whether a codec needs the project's consent to patent-pool formats
/// (decision 0118, the one consent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Consent {
    /// Free of any patent pool: written on every machine that has its
    /// encoder.
    RoyaltyFree,
    /// Under a patent pool: its encoders and decoders come only with the
    /// consent (`proprietary: true`).
    PatentPool,
}

/// What a stream is written for: the two uses an encoder serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    /// Recorded as it happens -- the Camera, the Sound Recorder, the
    /// screen: at a rate the processor and the card keep up with.
    Recording,
    /// Converted from a file in Files' converting window (decision 0296):
    /// at the quality the person chose, as fast as the machine can.
    Converting,
}

impl Purpose {
    /// Both purposes.
    pub const ALL: [Self; 2] = [Self::Recording, Self::Converting];
}

/// The codec a video's picture is encoded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VideoCodec {
    /// H.264 (ITU-T H.264, MPEG-4 AVC): under patent pools, and played by
    /// every device.
    H264,
    /// HEVC (ITU-T H.265): under patent pools; the same picture as H.264
    /// in a smaller file, which older devices do not play.
    Hevc,
    /// AV1 (Alliance for Open Media): royalty-free, and the smallest file
    /// at the same picture.
    Av1,
    /// VP9: royalty-free. Written for a recording alone: the converting
    /// window never writes it (the owner, 2026-12-22 23:43).
    Vp9,
}

impl VideoCodec {
    /// Every video codec.
    pub const ALL: [Self; 4] = [Self::H264, Self::Hevc, Self::Av1, Self::Vp9];

    /// Its word in a setting.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
            Self::Av1 => "av1",
            Self::Vp9 => "vp9",
        }
    }

    /// The codec a setting's `word` chooses: none -- the machine's own
    /// choice -- for [`crate::AUTOMATIC`] and any word no codec has.
    #[must_use]
    pub fn chosen(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|codec| codec.word() == word)
    }

    /// Its consent class.
    #[must_use]
    pub const fn consent(self) -> Consent {
        match self {
            Self::H264 | Self::Hevc => Consent::PatentPool,
            Self::Av1 | Self::Vp9 => Consent::RoyaltyFree,
        }
    }

    /// Whether it is written for `purpose`: every codec for a recording,
    /// every codec but VP9 for a conversion.
    #[must_use]
    pub const fn serves(self, purpose: Purpose) -> bool {
        !matches!((self, purpose), (Self::Vp9, Purpose::Converting))
    }

    /// Its media type in `GStreamer`'s caps: what a decoder that plays it
    /// takes and what a muxer that holds it accepts.
    #[must_use]
    pub const fn caps(self) -> &'static str {
        match self {
            Self::H264 => "video/x-h264",
            Self::Hevc => "video/x-h265",
            Self::Av1 => "video/x-av1",
            Self::Vp9 => "video/x-vp9",
        }
    }

    /// The parser between its encoder and a container, where the container
    /// takes another stream format than the encoder writes: an H.264 or
    /// HEVC encoder's byte stream is put in MP4's and Matroska's
    /// length-prefixed form, an AV1 encoder's units in temporal units; a
    /// VP9 encoder's frames go in as they are.
    #[must_use]
    pub const fn parser(self) -> Option<&'static str> {
        match self {
            Self::H264 => Some("h264parse"),
            Self::Hevc => Some("h265parse"),
            Self::Av1 => Some("av1parse"),
            Self::Vp9 => None,
        }
    }

    /// Its name in a sentence and on a choice's label: a codec's name is
    /// the same in every language.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::H264 => "H.264",
            Self::Hevc => "HEVC",
            Self::Av1 => "AV1",
            Self::Vp9 => "VP9",
        }
    }
}

/// The codec a sound is encoded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoundCodec {
    /// AAC (ISO/IEC 14496-3): under patent pools; played with H.264 by
    /// every device.
    Aac,
    /// Opus (RFC 6716): royalty-free, the best sound at a low rate.
    Opus,
    /// MP3 (ISO/IEC 11172-3): its patents have run out; played everywhere.
    Mp3,
    /// FLAC: royalty-free and lossless.
    Flac,
    /// Vorbis: royalty-free.
    Vorbis,
}

impl SoundCodec {
    /// Every sound codec.
    pub const ALL: [Self; 5] = [Self::Aac, Self::Opus, Self::Mp3, Self::Flac, Self::Vorbis];

    /// Its word in a setting.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Aac => "aac",
            Self::Opus => "opus",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
            Self::Vorbis => "vorbis",
        }
    }

    /// Its consent class.
    #[must_use]
    pub const fn consent(self) -> Consent {
        match self {
            Self::Aac => Consent::PatentPool,
            Self::Opus | Self::Mp3 | Self::Flac | Self::Vorbis => Consent::RoyaltyFree,
        }
    }

    /// Whether it keeps every sample as it was: a lossless codec has no
    /// quality to choose.
    #[must_use]
    pub const fn lossless(self) -> bool {
        matches!(self, Self::Flac)
    }

    /// Its media type in `GStreamer`'s caps.
    #[must_use]
    pub const fn caps(self) -> &'static str {
        match self {
            Self::Aac | Self::Mp3 => "audio/mpeg",
            Self::Opus => "audio/x-opus",
            Self::Flac => "audio/x-flac",
            Self::Vorbis => "audio/x-vorbis",
        }
    }

    /// Its caps' fields that tell it apart from another codec of the same
    /// media type: MPEG-4's version for AAC, MPEG-1 layer 3 for MP3.
    #[must_use]
    pub const fn fields(self) -> &'static [(&'static str, i32)] {
        match self {
            Self::Aac => &[("mpegversion", 4)],
            Self::Mp3 => &[("mpegversion", 1), ("layer", 3)],
            Self::Opus | Self::Flac | Self::Vorbis => &[],
        }
    }

    /// Its name in a sentence and on a choice's label.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Aac => "AAC",
            Self::Opus => "Opus",
            Self::Mp3 => "MP3",
            Self::Flac => "FLAC",
            Self::Vorbis => "Vorbis",
        }
    }
}

/// The kind of a subtitle stream, which decides the containers that hold
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subtitle {
    /// Text, timed: MP4 holds it as 3GPP timed text (`tx3g`) alone.
    Text,
    /// Pictures of text, a DVD's: only Matroska holds them. A Blu-ray's
    /// (PGS) no muxer of `GStreamer` 1.26 writes.
    Image,
}

impl Subtitle {
    /// Both kinds.
    pub const ALL: [Self; 2] = [Self::Text, Self::Image];

    /// Its media type in `GStreamer`'s caps: UTF-8 text, and a DVD's
    /// pictures for the pictures of text, the only ones `matroskamux`
    /// takes.
    #[must_use]
    pub const fn caps(self) -> &'static str {
        match self {
            Self::Text => "text/x-raw",
            Self::Image => "subpicture/x-dvd",
        }
    }
}

/// One stream of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    /// A video's picture.
    Video(VideoCodec),
    /// A sound.
    Sound(SoundCodec),
    /// Subtitles.
    Subtitle(Subtitle),
}

impl Stream {
    /// Every stream the catalogue knows.
    #[must_use]
    pub fn all() -> Vec<Self> {
        VideoCodec::ALL
            .into_iter()
            .map(Self::Video)
            .chain(SoundCodec::ALL.into_iter().map(Self::Sound))
            .chain(Subtitle::ALL.into_iter().map(Self::Subtitle))
            .collect()
    }

    /// Its media type in `GStreamer`'s caps.
    #[must_use]
    pub const fn caps(self) -> &'static str {
        match self {
            Self::Video(codec) => codec.caps(),
            Self::Sound(codec) => codec.caps(),
            Self::Subtitle(kind) => kind.caps(),
        }
    }

    /// Its caps' distinguishing fields ([`SoundCodec::fields`]).
    #[must_use]
    pub const fn fields(self) -> &'static [(&'static str, i32)] {
        match self {
            Self::Sound(codec) => codec.fields(),
            Self::Video(_) | Self::Subtitle(_) => &[],
        }
    }

    /// Its consent class: subtitles need none.
    #[must_use]
    pub const fn consent(self) -> Consent {
        match self {
            Self::Video(codec) => codec.consent(),
            Self::Sound(codec) => codec.consent(),
            Self::Subtitle(_) => Consent::RoyaltyFree,
        }
    }
}
