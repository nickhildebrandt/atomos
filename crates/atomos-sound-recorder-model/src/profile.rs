// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recorder.ts`; ported to Rust, three steps of quality, MP3 the codec's
//! own stream and no M4A.
//!
//! What a recording is encoded as: its [`Profile`] -- the container and
//! the codec, as `GStreamer`'s elements make them -- its [`Quality`], the step
//! of its encoder's settings, and its [`Channels`] (upstream's
//! `EncodingProfiles` and `AudioChannels`, `src/recorder.ts`).
//!
//! Upstream listed a fifth profile, M4A (AAC in MP4), which no setting can
//! choose: the schema's enumeration ends at MP3. It is not ported. That AAC
//! is a patent-pool codec does not keep it out: every image carries the
//! patent-pool codecs (`manual/src/concepts/what-is-not-free.md`).
//!
//! Upstream recorded every profile at its encoder's defaults. Here a
//! profile with a lossy codec has three steps, Speech, Standard and High,
//! each a setting of its encoder ([`Profile::encoder`]); FLAC, which is
//! lossless, has one, its smallest files (the design's §5.3, measured in
//! measurement 0132).
//!
//! Upstream's MP3 was an ID3 container, which only `id3mux` of `GStreamer`'s
//! "bad" plugins muxes; here the container is the codec's own stream, which
//! `xingmux` of the good plugins heads with the Xing frame a variable bit
//! rate needs for its duration and seeking, so that every profile records
//! with the base and good plugins decision 0111 names (measurement 0132).
//! The file has no ID3 tag; a recording's name is its file's (decision
//! 0143).
//! Upstream recorded in stereo unless the person chose mono; here the
//! channels follow the microphone by default ([`Channels::of_device`]):
//! two for a microphone of exactly two channels, one for every other (the
//! owner's answer to Q11, 2026-12-20).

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
    /// MPEG-1 Layer III, headed by a Xing frame.
    Mp3,
}

impl Profile {
    /// Every profile, in the schema's order.
    pub const ALL: [Self; 4] = [Self::Vorbis, Self::Opus, Self::Flac, Self::Mp3];

    /// The muxer that puts the encoder's stream into the profile's
    /// container -- Ogg for Vorbis and Opus, the Xing frame ahead of
    /// MP3's -- and none for FLAC, whose encoder writes the file itself.
    /// `flacenc` finishes its `STREAMINFO` -- the count of samples, the
    /// MD5 signature, the sizes of the frames -- at the end of the stream,
    /// by seeking back to the file's head; an element between it and the
    /// file takes that seek and those bytes as its own. `encodebin`, which
    /// chose the elements before, put `flacparse` and `flactag` there for
    /// FLAC's caps, with or without a container, and every recording's
    /// `STREAMINFO` said no length: a player guessed it.
    #[must_use]
    pub const fn muxer(self) -> Option<&'static str> {
        match self {
            Self::Vorbis | Self::Opus => Some("oggmux"),
            Self::Flac => None,
            Self::Mp3 => Some("xingmux"),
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

    /// The extension a recording of the profile is named with: the one
    /// shared-mime-info knows its content type by, `.opus` for Ogg Opus
    /// as RFC 7845 section 9 recommends it.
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

    /// The encoder a recording of the profile is made by and its settings
    /// at `quality`, which the recorder gives the encoder it makes
    /// (measurement 0132):
    ///
    /// - Opus: the bit rate, 32, 96 and 160 kbit/s, constrained-variable
    ///   as the encoder's default is;
    /// - Vorbis: the quality, 0.2, 0.5 and 0.8 (oggenc's q2, q5 and q8);
    /// - FLAC: compression level 8 at every step, lossless and 5 % smaller
    ///   than the encoder's default 5 for a millisecond of processor time
    ///   per second of sound;
    /// - MP3: LAME's variable bit rate by quality, V7, V4 and V0.
    #[must_use]
    pub const fn encoder(self, quality: Quality) -> Encoder {
        // The settings of each step, from Speech to High.
        let (element, steps): (&'static str, [Settings; 3]) = match self {
            Self::Flac => ("flacenc", [&[("quality", Value::Integer(8))]; 3]),
            Self::Opus => (
                "opusenc",
                [
                    &[("bitrate", Value::Integer(32_000))],
                    &[("bitrate", Value::Integer(96_000))],
                    &[("bitrate", Value::Integer(160_000))],
                ],
            ),
            Self::Vorbis => (
                "vorbisenc",
                [
                    &[("quality", Value::Real(0.2))],
                    &[("quality", Value::Real(0.5))],
                    &[("quality", Value::Real(0.8))],
                ],
            ),
            // Its `target` is the quality, the encoder's default.
            Self::Mp3 => (
                "lamemp3enc",
                [
                    &[("quality", Value::Real(7.0))],
                    &[("quality", Value::Real(4.0))],
                    &[("quality", Value::Real(0.0))],
                ],
            ),
        };
        let step = match quality {
            Quality::Speech => 0,
            Quality::Standard => 1,
            Quality::High => 2,
        };
        Encoder {
            element,
            settings: steps[step],
        }
    }

    /// Whether the profile has steps of quality: every lossy one.
    #[must_use]
    pub const fn has_steps(self) -> bool {
        !matches!(self, Self::Flac)
    }
}

/// A step of an encoder's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Quality {
    /// For a voice: the smallest files that keep speech clear.
    Speech,
    /// The default: speech and music alike.
    #[default]
    Standard,
    /// The largest files, for music.
    High,
}

impl Quality {
    /// Every step, from the smallest files to the largest.
    pub const ALL: [Self; 3] = [Self::Speech, Self::Standard, Self::High];
}

/// Each property's name and value, of one step.
pub(crate) type Settings = &'static [(&'static str, Value)];

/// An encoder and the settings of a step: the element's factory and each
/// property's name and value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Encoder {
    /// The factory of the encoder, as `GStreamer` names it.
    pub element: &'static str,
    /// Each property's name and value.
    pub settings: Settings,
}

/// The value of an encoder's property, of the property's own type.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value {
    /// An integer (`gint`, or an enumeration's value): a bit rate in
    /// bit/s, or a compression level.
    Integer(i32),
    /// A real number (`gfloat`): a quality.
    Real(f32),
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
    /// Every layout, the larger first.
    pub const ALL: [Self; 2] = [Self::Stereo, Self::Mono];

    /// How many channels it is.
    #[must_use]
    pub const fn count(self) -> i32 {
        match self {
            Self::Stereo => 2,
            Self::Mono => 1,
        }
    }

    /// The channels a recording from a microphone of `count` channels
    /// keeps, as the sound server says it: stereo for a device of exactly
    /// two, a stereo microphone; mono for every other -- one, or the three
    /// and more of a laptop's array, whose channels are one voice heard
    /// from places a few centimetres apart, not a left and a right (the
    /// owner's answer to Q11). A microphone whose count is unknown -- the
    /// sound server says none, or there is no sound server to ask -- is
    /// taken for the common one, a voice's: mono.
    #[must_use]
    pub const fn of_device(count: Option<u32>) -> Self {
        match count {
            Some(2) => Self::Stereo,
            Some(_) | None => Self::Mono,
        }
    }
}
