// SPDX-License-Identifier: GPL-3.0-or-later

//! What a recording is encoded as: its [`Profile`] -- the container and
//! the codec, as `GStreamer`'s caps name them -- and its [`Channels`]
//! (upstream's `EncodingProfiles` and `AudioChannels`, `src/recorder.ts`).
//!
//! Upstream listed a fifth profile, M4A (AAC in MP4), which no setting can
//! choose: the schema's enumeration ends at MP3. It is not ported; AAC is a
//! patent-pool codec, whose place on atomos the desktop's question DQ-2 is
//! to decide.

/// A container and a codec a recording is made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Profile {
    /// Vorbis in Ogg.
    Vorbis,
    /// Opus in Ogg, upstream's default since 2023.
    #[default]
    Opus,
    /// FLAC, lossless.
    Flac,
    /// MPEG-1 Layer III with an ID3 tag.
    Mp3,
}

impl Profile {
    /// Every profile, in the schema's order.
    pub const ALL: [Self; 4] = [Self::Vorbis, Self::Opus, Self::Flac, Self::Mp3];

    /// The container's caps, which `encodebin` chooses a muxer by.
    #[must_use]
    pub const fn container_caps(self) -> &'static str {
        match self {
            Self::Vorbis => "application/ogg;audio/ogg;video/ogg",
            Self::Opus => "application/ogg",
            Self::Flac => "audio/x-flac",
            Self::Mp3 => "application/x-id3",
        }
    }

    /// The codec's caps, which `encodebin` chooses an encoder by.
    #[must_use]
    pub const fn audio_caps(self) -> &'static str {
        match self {
            Self::Vorbis => "audio/x-vorbis",
            Self::Opus => "audio/x-opus",
            Self::Flac => "audio/x-flac",
            Self::Mp3 => "audio/mpeg,mpegversion=(int)1,layer=(int)3",
        }
    }

    /// The content type a recording of the profile is recognised by, as
    /// shared-mime-info names it.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Vorbis => "audio/x-vorbis+ogg",
            Self::Opus => "audio/x-opus+ogg",
            Self::Flac => "audio/flac",
            Self::Mp3 => "audio/mpeg",
        }
    }

    /// The extension an exported recording is offered with.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Vorbis => "ogg",
            Self::Opus => "opus",
            Self::Flac => "flac",
            Self::Mp3 => "mp3",
        }
    }

    /// The profile a file of `content_type` was recorded in, if any.
    #[must_use]
    pub fn of_content_type(content_type: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.content_type() == content_type)
    }
}

/// How many channels a recording keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Channels {
    /// Two.
    #[default]
    Stereo,
    /// One.
    Mono,
}

impl Channels {
    /// Every layout, in the schema's order.
    pub const ALL: [Self; 2] = [Self::Stereo, Self::Mono];

    /// How many channels it is.
    #[must_use]
    pub const fn count(self) -> i32 {
        match self {
            Self::Stereo => 2,
            Self::Mono => 1,
        }
    }
}
