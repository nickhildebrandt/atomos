// SPDX-License-Identifier: Apache-2.0

//! A recording's encoders: the one table a video is recorded by, the
//! graphics card first (decision 0330), and the settings of the recording
//! the table's row and the person's steps make.
//!
//! The table is asked of the machine as a video starts ([`encoders`]):
//! the first row whose elements the machine has and whose codec a decoder
//! the machine plays with takes, so that a recording plays on the machine
//! that made it; the rows it encodes and does not play after them, said
//! so. Nothing is built for a project with or without the consent to
//! patent-pool formats: the consent decides which elements the machine has
//! (decision 0118), and the table chooses among them. Where the person
//! chose a codec, its rows come first, the rest after them, so that a
//! person never ends without a video the machine could have made.

use crate::codec::{SoundCodec, VideoCodec};
use crate::container::{Container, Format};
use crate::encoder::{
    Context, Control, LIBVPX_VP9, SVT_AV1, VA_AV1, VA_AV1_LOW_POWER, VA_H264, VA_H264_LOW_POWER,
    VA_VP9, VA_VP9_LOW_POWER, VideoEncoder,
};
use crate::picture::PictureFormat;
use crate::step::{self, Step};
use crate::unit::Unit;

/// One row of the table: an encoder and the container its video is
/// written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Row {
    /// The encoder of the picture.
    pub encoder: VideoEncoder,
    /// The container.
    pub container: Container,
}

impl Row {
    /// The elements it needs beside the frames' own way: its encoder's
    /// ([`VideoEncoder::needs`]) and its container's muxer.
    #[must_use]
    pub fn needs(&self) -> Vec<&'static str> {
        let mut needs = self.encoder.needs();
        needs.extend(self.container.muxer());
        needs
    }

    /// The format of its file: its container with its picture's codec,
    /// whose extension and media type a recording is written and opened by.
    #[must_use]
    pub const fn format(&self) -> Format {
        Format {
            container: self.container,
            video: Some(self.encoder.codec),
            sound: None,
        }
    }

    /// The codec of its sound on a machine that encodes AAC where `aac`
    /// says so -- it has [`SoundCodec::Aac`]'s encoder, FFmpeg's, which
    /// comes with the consent as H.264 on the card does: AAC in MP4, which
    /// every device plays with H.264, where the machine encodes it, and
    /// Opus otherwise, which MP4 holds too; Opus in `WebM`.
    #[must_use]
    pub const fn sound(&self, aac: bool) -> SoundCodec {
        match self.container {
            Container::Mp4 if aac => SoundCodec::Aac,
            _ => SoundCodec::Opus,
        }
    }
}

/// Every row, the one chosen first first: the graphics processor before
/// the processor, each codec's low-power variant first, and
///
/// 1. H.264 in MP4, which every device plays; its encoders come with the
///    consent alone (decision 0118);
/// 2. AV1, then VP9, in `WebM` on the card: royalty-free, AV1 first, as
///    decision 0330 orders them;
/// 3. VP9 by libvpx on the processor: the owner's fallback (2026-12-22),
///    in real time on a laptop's processors (measurement 0164);
/// 4. AV1 by SVT-AV1 at its fastest preset, at two to two and a half times
///    VP9's processor time for no smaller file (measurement 0185): chosen
///    only where the machine plays AV1 and not VP9.
pub const ROWS: [Row; 8] = [
    Row {
        encoder: VA_H264_LOW_POWER,
        container: Container::Mp4,
    },
    Row {
        encoder: VA_H264,
        container: Container::Mp4,
    },
    Row {
        encoder: VA_AV1_LOW_POWER,
        container: Container::WebM,
    },
    Row {
        encoder: VA_AV1,
        container: Container::WebM,
    },
    Row {
        encoder: VA_VP9_LOW_POWER,
        container: Container::WebM,
    },
    Row {
        encoder: VA_VP9,
        container: Container::WebM,
    },
    Row {
        encoder: LIBVPX_VP9,
        container: Container::WebM,
    },
    Row {
        encoder: SVT_AV1,
        container: Container::WebM,
    },
];

/// A row a video may be recorded by, and whether the machine that records
/// it plays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chosen {
    /// The row.
    pub row: Row,
    /// Whether a decoder the machine plays with takes its codec.
    pub plays: bool,
}

impl Chosen {
    /// What the journal is told as a video starts: its codec, container
    /// and sound -- none where it records none --, its encoder and who
    /// runs it, and where the machine plays none of it, that.
    #[must_use]
    pub fn said(&self, sound: Option<SoundCodec>) -> String {
        let encoder = &self.row.encoder;
        let played = if self.plays {
            ""
        } else {
            ", which no decoder this machine plays with takes"
        };
        let voiced = sound.map_or_else(String::new, |sound| format!(" and {}", sound.named()));
        format!(
            "a video: {}{voiced} in {}, encoded by {} on {}{played}",
            encoder.codec.named(),
            self.row.container.named(),
            encoder.element,
            encoder.unit().named(),
        )
    }

    /// The journal's line for a video this row failed before its first
    /// frame, `why`, recorded again by `next`.
    #[must_use]
    pub fn failed(&self, why: &str, next: &Self) -> String {
        format!(
            "a video by {} failed before its first frame ({why}): it is recorded by {} instead",
            self.row.encoder.element, next.row.encoder.element,
        )
    }
}

/// The row and the playing a line of the journal names, where it is one
/// [`Chosen::said`] writes, with or without a sound: what a reader of the
/// journal -- the hardware harness's `camera-record` -- learns of the
/// encoder that recorded a video, found among the lines the table can
/// make, never by taking the line apart. None for any other line.
#[must_use]
pub fn heard(line: &str) -> Option<Chosen> {
    let sounds = || std::iter::once(None).chain(SoundCodec::ALL.into_iter().map(Some));
    ROWS.into_iter()
        .flat_map(|row| [true, false].map(|plays| Chosen { row, plays }))
        .find(|chosen| sounds().any(|sound| chosen.said(sound) == line))
}

/// The rows a video may be recorded by on a machine where `present` says
/// which elements it has and `plays` which codecs a decoder it plays with
/// takes, in the order they are tried: the rows whose elements are all
/// present ([`Row::needs`]) and whose codec the machine plays, then those
/// it encodes and does not play -- where the person chose `wanted`, its
/// rows first in each --; none where it encodes no video at all. A
/// codec chosen that the machine no longer plays is passed over as the
/// choices pass it over ([`choices`]): a recording plays where it was
/// made, whenever the machine can make one that does. The
/// first is the one a video starts with; a later one is tried where the
/// one before failed before anything reached its file -- a card's encoder
/// that refuses the camera's frames, say.
#[must_use]
pub fn encoders(
    present: impl Fn(&str) -> bool,
    plays: impl Fn(VideoCodec) -> bool,
    wanted: Option<VideoCodec>,
) -> Vec<Chosen> {
    let (played, unplayed): (Vec<Chosen>, Vec<Chosen>) = ROWS
        .into_iter()
        .filter(|row| row.needs().into_iter().all(&present))
        .map(|row| Chosen {
            row,
            plays: plays(row.encoder.codec),
        })
        .partition(|chosen| chosen.plays);
    let wanted_first = |rows: Vec<Chosen>| {
        let (first, rest): (Vec<Chosen>, Vec<Chosen>) = rows
            .into_iter()
            .partition(|chosen| Some(chosen.row.encoder.codec) == wanted);
        first.into_iter().chain(rest)
    };
    wanted_first(played).chain(wanted_first(unplayed)).collect()
}

/// The codecs a person may choose for a recording on a machine where
/// `present` and `plays` say what it has: those of the table's rows the
/// machine encodes and plays, each once, in the table's order.
#[must_use]
pub fn choices(
    present: impl Fn(&str) -> bool,
    plays: impl Fn(VideoCodec) -> bool,
) -> Vec<VideoCodec> {
    let mut codecs = Vec::new();
    for chosen in encoders(present, plays, None) {
        let codec = chosen.row.encoder.codec;
        if chosen.plays && !codecs.contains(&codec) {
            codecs.push(codec);
        }
    }
    codecs
}

/// The frames a recording is fed: their size and their rate, a fraction
/// of frames a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Frames {
    /// The width in pixels.
    pub width: u32,
    /// The height in pixels.
    pub height: u32,
    /// The frames in [`Self::seconds`] seconds.
    pub frames: u32,
    /// The seconds [`Self::frames`] frames take.
    pub seconds: u32,
}

impl Frames {
    /// The frames in `seconds` seconds, rounded up; none where the rate
    /// has no seconds.
    #[must_use]
    pub fn in_seconds(&self, seconds: u32) -> Option<u64> {
        let frames = u64::from(self.frames) * u64::from(seconds);
        let per = u64::from(self.seconds);
        frames
            .checked_div(per)
            .map(|whole| if frames % per == 0 { whole } else { whole + 1 })
    }
}

/// The thousandths of a bit per pixel and frame a recording of `codec`
/// takes at `step` ([`crate::step`]).
#[must_use]
pub const fn millibits(codec: VideoCodec, step: Step) -> u32 {
    let place = step.place();
    match codec {
        VideoCodec::H264 => step::H264_MILLIBITS[place],
        VideoCodec::Hevc => step::HEVC_MILLIBITS[place],
        VideoCodec::Av1 => step::AV1_MILLIBITS[place],
        VideoCodec::Vp9 => step::VP9_MILLIBITS[place],
    }
}

/// The bit rate of a recording of `codec` at `step` of `frames`, in bits a
/// second: its [`millibits`] for every pixel of every frame, rounded to the
/// nearest bit and saturating at [`u32::MAX`]; nought where the rate has
/// no seconds.
#[must_use]
pub fn bitrate(codec: VideoCodec, step: Step, frames: &Frames) -> u32 {
    let thousandths = u128::from(frames.width)
        * u128::from(frames.height)
        * u128::from(frames.frames)
        * u128::from(millibits(codec, step));
    let per = u128::from(frames.seconds) * 1000;
    thousandths.checked_div(per).map_or(0, |whole| {
        let rounded = if (thousandths % per) * 2 >= per {
            whole + 1
        } else {
            whole
        };
        u32::try_from(rounded).unwrap_or(u32::MAX)
    })
}

/// The picture format a processor's encoder is handed: 8-bit 4:2:0, what
/// a camera gives and what libvpx and SVT-AV1 both take. Held for the
/// whole video, so that the conversion before the encoder never turns to a
/// deeper format the encoder prefers once the video runs -- SVT-AV1
/// prefers 10 bits, and a branch added to a running camera's tee is
/// reconfigured into it two seconds in, restarting the encoder and
/// changing its caps, which MP4's muxer refuses after its header.
pub const PROCESSOR_FORMAT: &str = "I420";

/// The most threads a video is encoded on: VP9's row-based threading gains
/// nothing beyond eight at the sizes a camera streams.
pub const MAXIMUM_THREADS: u32 = 8;

/// The seconds from one key frame to the next, at most: a player seeks to
/// any moment within them.
pub const KEYFRAME_SECONDS: u32 = 2;

/// How a video is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Recording {
    /// The row of its picture's encoder and its container.
    pub row: Row,
    /// The codec of its sound, where it records any.
    pub sound: SoundCodec,
    /// The step of its picture.
    pub step: Step,
    /// The step of its sound.
    pub sound_step: Step,
    /// Its picture's bit rate, in bits a second.
    pub bitrate: u32,
    /// What else its encoder's settings depend on.
    pub context: Context,
}

impl Recording {
    /// A recording by `row` with sound in `sound` of `frames` at the steps
    /// `step` and `sound_step` on a machine of `processors` processors: at
    /// the codec's [`bitrate`]; on every processor up to
    /// [`MAXIMUM_THREADS`], and at least one; a key frame every
    /// [`KEYFRAME_SECONDS`].
    #[must_use]
    pub fn new(
        row: Row,
        sound: SoundCodec,
        steps: (Step, Step),
        frames: &Frames,
        processors: u32,
    ) -> Self {
        let (step, sound_step) = steps;
        let distance = frames.in_seconds(KEYFRAME_SECONDS).unwrap_or(1);
        Self {
            row,
            sound,
            step,
            sound_step,
            bitrate: bitrate(row.encoder.codec, step, frames),
            context: Context {
                threads: processors.clamp(1, MAXIMUM_THREADS),
                keyframe_distance: u32::try_from(distance).unwrap_or(u32::MAX).max(1),
                rate_controls: Vec::new(),
            },
        }
    }

    /// The container it is written in.
    #[must_use]
    pub const fn container(&self) -> Container {
        self.row.container
    }

    /// Who encodes its picture.
    #[must_use]
    pub const fn unit(&self) -> Unit {
        self.row.encoder.library.unit()
    }

    /// The settings of its picture's encoder: at its bit rate
    /// ([`VideoEncoder::settings`]), which every encoder of the table takes.
    #[must_use]
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        self.row
            .encoder
            .settings(self.step, Control::BitRate(self.bitrate), &self.context)
            .unwrap_or_default()
    }

    /// The settings of its sound's encoder.
    #[must_use]
    pub fn sound_settings(&self) -> Vec<(&'static str, String)> {
        self.sound.settings(self.sound_step)
    }

    /// The muxer's settings ([`Container::recording_settings`]), each a
    /// property's name and its value as text.
    #[must_use]
    pub fn muxer_settings(&self) -> Vec<(&'static str, String)> {
        self.row
            .container
            .recording_settings()
            .iter()
            .map(|(property, value)| (*property, (*value).to_owned()))
            .collect()
    }

    /// The bytes a minute of it takes: its picture's bit rate as its
    /// encoder is held to it ([`crate::encoder::Library::maximum_bits`])
    /// and, where it records sound, its sound's, for sixty seconds.
    #[must_use]
    pub fn bytes_a_minute(&self, voiced: bool) -> u64 {
        let sound = if voiced {
            self.sound.bitrate(self.sound_step).unwrap_or(0)
        } else {
            0
        };
        let picture = u64::from(self.bitrate).min(self.row.encoder.library.maximum_bits());
        (picture + u64::from(sound)) * 60 / 8
    }
}

/// The media type of a capture whose file ends in `extension`: one a
/// [`PictureFormat`] or a row's container writes; nothing for any other
/// file, which is no capture.
#[must_use]
pub fn media_type(extension: &str) -> Option<&'static str> {
    PictureFormat::ALL
        .into_iter()
        .map(|format| (format.extension(), format.media_type()))
        .chain(ROWS.into_iter().map(|row| {
            let format = row.format();
            (format.extension(), format.media_type())
        }))
        .find(|(known, _)| *known == extension)
        .map(|(_, media_type)| media_type)
}
