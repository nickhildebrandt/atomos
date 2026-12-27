// SPDX-License-Identifier: GPL-3.0-or-later

//! What a recording is encoded as, and the graph that encodes it: its
//! codec, written alone in the codec's own container, the quality step of
//! its encoder's settings, and its [`Channels`] -- every one of them the
//! one catalogue of encodings' (`atomos_encoding`; decision 0296 points 5
//! and 6, roadmap M22.223), where upstream named `GStreamer`'s caps and let
//! `encodebin` choose the elements by rank (`EncodingProfiles` and
//! `AudioChannels`, `src/recorder.ts`).
//!
//! - **The formats** are the catalogue's sound codecs the Sound Recorder
//!   offers ([`FORMATS`]), each in the container [`Format::sound`] writes
//!   it in alone: Opus and Vorbis in Ogg, FLAC's and MP3's own streams.
//!   Opus is the one a person who chose none records in ([`RECOMMENDED`]):
//!   royalty-free and the best sound for its size, upstream's default since
//!   2023 (R22.20 as decision 0296 amends it: by default the format the
//!   purpose needs, within the consent). Upstream listed a fifth, M4A (AAC
//!   in MP4), which no setting could choose; it is not offered (see the
//!   roadmap's M22.223 for the question it leaves).
//! - **The steps** are three of the catalogue's five ([`STEPS`]): decision
//!   0143's three, Smallest, Standard and Best, with their values
//!   unchanged (Opus 32, 96 and 160 kbit/s; LAME's V7, V4 and V0; Vorbis
//!   0.2, 0.5 and 0.8; FLAC compression level 8 at every one). A person
//!   who chose none records at the catalogue's recommended step for a
//!   sound, Standard. FLAC, which is lossless, has none to choose
//!   ([`SoundCodec::lossless`]).
//! - **The graph** ([`Encoding::graph`]) is built element by element from
//!   the catalogue's encoder and the container's muxer -- no `encodebin`,
//!   no bin that chooses an element by rank (the owner, 2026-12-22 23:33,
//!   D-20261222-2333): nothing stands between the encoder and the file but
//!   that muxer, so that an encoder that finishes its file by seeking back
//!   to its head reaches it. FLAC's encoder writes its `STREAMINFO` -- the
//!   count of samples, the signature of the samples -- anew at the end of
//!   the stream; `encodebin` put `flacparse` and `flactag` behind it,
//!   which took that seek and those bytes for their own, and every FLAC
//!   recording said no length. Ogg's muxer says the length in its last
//!   page's granule position as it writes it. MP3 has no muxer: its
//!   stream is the encoder's frames behind an Info frame the Sound
//!   Recorder writes itself ([`crate::mp3`]), empty in the file before the
//!   first sound and filled in place once the recording is finished, so
//!   that a reader plays exactly the samples recorded. Its rate is fixed
//!   at [`MP3_RATE`] on both sides of the encoder: LAME then encodes the
//!   samples it is given, without a resampling of its own, whose delay no
//!   tag says (`gstlamemp3enc.c` of `GStreamer` 1.26.2, lines 866 to 886,
//!   lets LAME choose the rate where nothing downstream fixes it), and the
//!   Info frame is known before the first sound. Every format says its
//!   length to the sample.
//!   `audiorate` fills a gap in the timestamps with silence: where a
//!   microphone replaced while it records leaves such a gap, the file
//!   holds silence of its length, not a jump in its time.
//! - **The channels** follow the microphone by default
//!   ([`Channels::of_device`]): two for a microphone of exactly two, one
//!   for every other (the owner's answer to Q11, 2026-12-20).
//!
//! A recording cut off before its end -- the program killed, the power
//! lost -- keeps what its encoder wrote: Ogg's pages up to the last one
//! written, FLAC's frames with a `STREAMINFO` whose count of samples is
//! the encoder's first, none ("unknown", RFC 9639 section 8.2), MP3's
//! frames behind its empty Info frame, which holds no count; every reader
//! plays such a file, and finds its length by reading it.

use atomos_encoding::codec::SoundCodec;
use atomos_encoding::container::Format;
use atomos_encoding::step::{Kind, Step};

/// The formats a recording is offered in, after the machine's own choice:
/// Opus, the recommended one, then FLAC, the lossless one, then the older
/// Vorbis and MP3.
pub const FORMATS: [SoundCodec; 4] = [
    SoundCodec::Opus,
    SoundCodec::Flac,
    SoundCodec::Vorbis,
    SoundCodec::Mp3,
];

/// The format a recording is made in where a person chose none.
pub const RECOMMENDED: SoundCodec = SoundCodec::Opus;

/// The quality steps a recording is offered at, after the machine's own
/// choice, from the smallest files to the largest: decision 0143's three.
pub const STEPS: [Step; 3] = [Step::Smallest, Step::Standard, Step::Best];

/// The elements a recording's sound passes from the level to its
/// channels' filter, in order: a queue, so that the encoder runs on a
/// thread of its own, apart from the capture's; the stream made whole,
/// every gap in its time filled and every overlap dropped, so that the
/// file holds as many samples as the recording lasted; and the samples
/// brought to the format, the channels and the rate the encoder takes.
pub const CONVERTERS: [&str; 4] = ["queue", "audiorate", "audioconvert", "audioresample"];

/// The element that holds the sound to the recording's channels on its way
/// to the encoder -- and an MP3's to its rate, on both sides of it.
pub const CHANNELS_FILTER: &str = "capsfilter";

/// The rate an MP3 is recorded at: the sound server's own, so that a
/// microphone's sound is seldom resampled, and one LAME encodes as it is
/// given.
pub const MP3_RATE: u32 = 48_000;

/// The bytes of one sample of one channel the MP3 encoder takes: it takes
/// 16-bit integers alone (`gstlamemp3enc.c` lines 85 to 90).
pub const MP3_SAMPLE_BYTES: u64 = 2;

/// One element of a recording's graph: its factory, and its settings,
/// each a property's name and its value as `GStreamer` reads it from text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Element {
    /// The factory that makes it.
    pub factory: &'static str,
    /// Its settings.
    pub settings: Vec<(&'static str, String)>,
}

/// How a recording is encoded: its codec, its step and its channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Encoding {
    /// The codec of its sound.
    pub codec: SoundCodec,
    /// The step of its encoder's settings.
    pub step: Step,
    /// The channels it keeps.
    pub channels: Channels,
}

impl Encoding {
    /// The encoding a person's choices make: the offered codec of the
    /// setting's word, else [`RECOMMENDED`]; the offered step of its word,
    /// else the catalogue's recommended step for a sound; and `channels`.
    /// A word of the catalogue's that is not offered -- AAC's, or a step
    /// outside [`STEPS`] -- chooses nothing.
    #[must_use]
    pub fn chosen(codec: &str, step: &str, channels: Channels) -> Self {
        Self {
            codec: FORMATS
                .into_iter()
                .find(|offered| offered.word() == codec)
                .unwrap_or(RECOMMENDED),
            step: STEPS
                .into_iter()
                .find(|offered| offered.word() == step)
                .unwrap_or(Step::recommended(Kind::Sound)),
            channels,
        }
    }

    /// The format of its file: its codec alone in the codec's own
    /// container, whose extension the recording is named with.
    #[must_use]
    pub const fn format(&self) -> Format {
        Format::sound(self.codec)
    }

    /// Its encoder, the catalogue's element of its codec.
    #[must_use]
    pub const fn encoder(&self) -> &'static str {
        self.codec.encoder()
    }

    /// Its encoder's settings at its step, the catalogue's.
    #[must_use]
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        self.codec.settings(self.step)
    }

    /// The muxer that writes its container: `oggmux` for Ogg; none for
    /// FLAC, whose encoder writes the file itself, and none for MP3, whose
    /// first frame the Sound Recorder writes ([`Self::info_frame`]).
    #[must_use]
    pub const fn muxer(&self) -> Option<&'static str> {
        self.format().container.muxer()
    }

    /// The empty Info frame an MP3's file begins with, the stream appended
    /// behind it ([`crate::mp3::empty`] at [`MP3_RATE`] and its channels);
    /// none for another format, whose file its graph writes whole.
    #[must_use]
    pub fn info_frame(&self) -> Option<Vec<u8>> {
        (self.codec == SoundCodec::Mp3)
            .then(|| crate::mp3::empty(MP3_RATE, self.channels.count().unsigned_abs()))
            .flatten()
    }

    /// The bytes one sample of every channel takes on its way into the
    /// encoder, where the samples it takes are counted -- an MP3's, whose
    /// Info frame says them ([`crate::mp3::filled`]); none for another
    /// format, whose muxer or encoder counts them itself.
    #[must_use]
    pub fn sample_bytes(&self) -> Option<u64> {
        (self.codec == SoundCodec::Mp3)
            .then(|| MP3_SAMPLE_BYTES * u64::from(self.channels.count().unsigned_abs()))
    }

    /// The elements from the level to the file's writer, in the order they
    /// are linked, each with its settings: the [`CONVERTERS`], the
    /// [`CHANNELS_FILTER`] at the recording's channels -- and an MP3's
    /// rate -- the encoder at its step, and the muxer where its container
    /// has one, or for an MP3 the filter that holds the encoder's output to
    /// the same rate -- nothing else, so that the encoder's and the muxer's
    /// last writes reach the file.
    #[must_use]
    pub fn graph(&self) -> Vec<Element> {
        let bare = |factory| Element {
            factory,
            settings: Vec::new(),
        };
        let filter = |caps: String| Element {
            factory: CHANNELS_FILTER,
            settings: vec![("caps", caps)],
        };
        let mp3 = self.codec == SoundCodec::Mp3;
        let channels = self.channels.count();
        let mut graph: Vec<Element> = CONVERTERS.into_iter().map(bare).collect();
        graph.push(filter(if mp3 {
            format!("audio/x-raw, channels=(int){channels}, rate=(int){MP3_RATE}")
        } else {
            format!("audio/x-raw, channels=(int){channels}")
        }));
        graph.push(Element {
            factory: self.encoder(),
            settings: self.settings(),
        });
        graph.extend(self.muxer().map(bare));
        if mp3 {
            graph.push(filter(format!("audio/mpeg, rate=(int){MP3_RATE}")));
        }
        graph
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
