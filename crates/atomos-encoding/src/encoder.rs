// SPDX-License-Identifier: Apache-2.0

//! The encoders of each codec, in the order they are preferred, and each
//! one's settings for a quality step.
//!
//! The graphics card before the processor, a codec's low-power variant on
//! the card -- its fixed-function encoder, which spends the least power --
//! before its full one; FFmpeg's AAC, never `fdkaacenc`, which is
//! non-free, nor `voaacenc`, which is weaker. Nothing is chosen by rank:
//! the card's encoders have rank none, so that `encodebin` would never take
//! them (the owner, 2026-12-22 23:33), and every graph is built from this
//! table explicitly.
//!
//! What a machine has is read as the program runs ([`available`]): the
//! factories in the caller's plugin allow-list that `GStreamer`'s registry
//! holds -- its VA plugin registers an encoder only for what the card
//! encodes, and a project without the consent to patent-pool formats has
//! neither the card's encoders nor any patent-pool codec's (decision
//! 0118) -- and the rate-control modes the card's driver lists
//! ([`constant_quality_mode`]).

use crate::codec::{Purpose, SoundCodec, VideoCodec};
use crate::explanation::Work;
use crate::step::{self, Step};
use crate::unit::Unit;

/// The library an encoder drives, which names its settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Library {
    /// The graphics card's encoder, through VA-API: `GStreamer`'s own
    /// elements, unpatched.
    VaApi,
    /// x264, on the processor.
    X264,
    /// x265, on the processor.
    X265,
    /// SVT-AV1, on the processor.
    SvtAv1,
    /// libvpx, on the processor.
    Libvpx,
}

impl Library {
    /// Who encodes: the graphics processor for VA-API, the processor
    /// otherwise.
    #[must_use]
    pub const fn unit(self) -> Unit {
        match self {
            Self::VaApi => Unit::Graphics,
            Self::X264 | Self::X265 | Self::SvtAv1 | Self::Libvpx => Unit::Processor,
        }
    }

    /// How much work it gives the processor: none on the card; libvpx in
    /// its real-time mode and x264 a moderate load; x265 and SVT-AV1 a
    /// heavy one -- SVT-AV1 at its fastest preset still two to two and a
    /// half times libvpx's processor time (measurement 0185).
    #[must_use]
    pub const fn work(self) -> Work {
        match self {
            Self::VaApi => Work::Graphics,
            Self::Libvpx | Self::X264 => Work::Moderate,
            Self::X265 | Self::SvtAv1 => Work::Heavy,
        }
    }

    /// The highest bit rate it is given, in bits a second: its encoder's
    /// bound, which a recording's rate is held to
    /// ([`VideoEncoder::settings`]) and its size reckoned by.
    #[must_use]
    pub fn maximum_bits(self) -> u64 {
        let kilobits = match self {
            Self::VaApi => VA_MAXIMUM_KILOBITS,
            Self::X264 => X264_MAXIMUM_KILOBITS,
            Self::X265 => X265_MAXIMUM_KILOBITS,
            Self::SvtAv1 => SVT_AV1_MAXIMUM_KILOBITS,
            // libvpx's `target-bitrate` is in bits, up to a 32-bit signed
            // integer's largest.
            Self::Libvpx => return u64::from(I32_MAX),
        };
        u64::from(kilobits) * 1000
    }
}

/// One encoder of a video's picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VideoEncoder {
    /// The `GStreamer` element.
    pub element: &'static str,
    /// The codec it writes.
    pub codec: VideoCodec,
    /// The library it drives.
    pub library: Library,
}

/// The card's H.264 encoder, low-power.
pub const VA_H264_LOW_POWER: VideoEncoder = VideoEncoder {
    element: "vah264lpenc",
    codec: VideoCodec::H264,
    library: Library::VaApi,
};
/// The card's H.264 encoder.
pub const VA_H264: VideoEncoder = VideoEncoder {
    element: "vah264enc",
    codec: VideoCodec::H264,
    library: Library::VaApi,
};
/// x264.
pub const X264: VideoEncoder = VideoEncoder {
    element: "x264enc",
    codec: VideoCodec::H264,
    library: Library::X264,
};
/// The card's HEVC encoder, low-power.
pub const VA_HEVC_LOW_POWER: VideoEncoder = VideoEncoder {
    element: "vah265lpenc",
    codec: VideoCodec::Hevc,
    library: Library::VaApi,
};
/// The card's HEVC encoder.
pub const VA_HEVC: VideoEncoder = VideoEncoder {
    element: "vah265enc",
    codec: VideoCodec::Hevc,
    library: Library::VaApi,
};
/// x265.
pub const X265: VideoEncoder = VideoEncoder {
    element: "x265enc",
    codec: VideoCodec::Hevc,
    library: Library::X265,
};
/// The card's AV1 encoder, low-power.
pub const VA_AV1_LOW_POWER: VideoEncoder = VideoEncoder {
    element: "vaav1lpenc",
    codec: VideoCodec::Av1,
    library: Library::VaApi,
};
/// The card's AV1 encoder.
pub const VA_AV1: VideoEncoder = VideoEncoder {
    element: "vaav1enc",
    codec: VideoCodec::Av1,
    library: Library::VaApi,
};
/// SVT-AV1.
pub const SVT_AV1: VideoEncoder = VideoEncoder {
    element: "svtav1enc",
    codec: VideoCodec::Av1,
    library: Library::SvtAv1,
};
/// The card's VP9 encoder, low-power.
pub const VA_VP9_LOW_POWER: VideoEncoder = VideoEncoder {
    element: "vavp9lpenc",
    codec: VideoCodec::Vp9,
    library: Library::VaApi,
};
/// The card's VP9 encoder.
pub const VA_VP9: VideoEncoder = VideoEncoder {
    element: "vavp9enc",
    codec: VideoCodec::Vp9,
    library: Library::VaApi,
};
/// libvpx's VP9: it records, and plays nothing (R22.18).
pub const LIBVPX_VP9: VideoEncoder = VideoEncoder {
    element: "vp9enc",
    codec: VideoCodec::Vp9,
    library: Library::Libvpx,
};

/// Every video encoder, codec by codec, each codec's in the order it is
/// preferred: the card's low-power, the card's, the processor's.
pub const VIDEO_ENCODERS: [VideoEncoder; 12] = [
    VA_H264_LOW_POWER,
    VA_H264,
    X264,
    VA_HEVC_LOW_POWER,
    VA_HEVC,
    X265,
    VA_AV1_LOW_POWER,
    VA_AV1,
    SVT_AV1,
    VA_VP9_LOW_POWER,
    VA_VP9,
    LIBVPX_VP9,
];

/// VA-API's post-processor: converts, scales and turns frames on the
/// graphics processor, and uploads frames of system memory to it. Every
/// card's encoder is fed through it.
pub const POST_PROCESSOR: &str = "vapostproc";

/// The highest bit rate VA-API's encoders take, in kilobits a second
/// (their `bitrate`'s bound, `GStreamer` 1.26: 2 gigabits).
pub const VA_MAXIMUM_KILOBITS: u32 = 2_048_000;

/// The highest bit rate SVT-AV1 takes, in kilobits a second: it refuses
/// more ("The target bit rate must be between [0, 100000] kbps",
/// measurement 0366).
pub const SVT_AV1_MAXIMUM_KILOBITS: u32 = 100_000;

/// The highest bit rate `x264enc` takes, in kilobits a second (its
/// `bitrate`'s bound, `GStreamer` 1.26).
pub const X264_MAXIMUM_KILOBITS: u32 = 2_048_000;

/// The highest bit rate `x265enc` is given, in kilobits a second: its
/// `bitrate`'s bound, 102400, rounded down to SVT-AV1's.
pub const X265_MAXIMUM_KILOBITS: u32 = 100_000;

/// The most frames from one key frame to the next VA-API's encoders take
/// (their `key-int-max`'s bound, `GStreamer` 1.26).
pub const VA_KEYFRAME_DISTANCE: u32 = 1024;

/// SVT-AV1's preset a recording is encoded at: the fastest its version in
/// Debian 13, 2.3.0, runs in its default mode -- asked for 12, it says it
/// maps it to 11 -- at 2.0 to 2.6 times VP9's processor time (measurement
/// 0185).
pub const AV1_RECORDING_PRESET: u32 = 11;

/// SVT-AV1's preset a conversion is encoded at: the preset measurement
/// [`step::MEASUREMENT`] held its steps at.
pub const AV1_CONVERTING_PRESET: u32 = 8;

/// The largest signed 32-bit integer, the bound of libvpx's, x264's,
/// x265's and SVT-AV1's integer settings.
const I32_MAX: u32 = 0x7fff_ffff;

/// How an encoder's rate is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Control {
    /// At the step's constant quality: the file takes the size the
    /// picture needs. A conversion's.
    ConstantQuality,
    /// At a target bit rate, in bits a second: the size is known before
    /// the work starts. A recording's, at the step's bits per pixel
    /// ([`crate::recording::bitrate`]).
    BitRate(u32),
}

/// What else an encoder's settings depend on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Context {
    /// The threads a processor's encoder that takes a number runs on.
    pub threads: u32,
    /// The frames from one key frame to the next, at most.
    pub keyframe_distance: u32,
    /// The rate-control modes the card's driver lists for this encoder
    /// (its `rate-control` property's words), for a card's encoder; empty
    /// for a processor's.
    pub rate_controls: Vec<String>,
}

impl VideoEncoder {
    /// Who encodes.
    #[must_use]
    pub const fn unit(&self) -> Unit {
        self.library.unit()
    }

    /// The elements it needs: itself, its codec's parser where it has one
    /// and, on the graphics processor, VA-API's post-processor, which
    /// brings the frames to the encoder's memory and turns them there. The
    /// one list both what a machine offers ([`available`]) and a recording's
    /// row ([`crate::recording::Row::needs`]) are held to.
    #[must_use]
    pub fn needs(&self) -> Vec<&'static str> {
        let mut needs = vec![self.element];
        needs.extend(self.codec.parser());
        if self.library == Library::VaApi {
            needs.push(POST_PROCESSOR);
        }
        needs
    }

    /// The settings of the encoder at `step` held by `control`, each a
    /// property's name and its value as `GStreamer` reads it from text;
    /// none where the catalogue holds no such control for it -- VP9 at a
    /// constant quality, which no conversion writes, and a card whose
    /// driver lists no constant-quality mode.
    ///
    /// - libvpx's VP9 in its real-time mode at its fastest speed with
    ///   row-based threads (measurement 0164), at the bit rate in bits;
    /// - SVT-AV1 at [`AV1_RECORDING_PRESET`] at a bit rate in kilobits, at
    ///   most its 100 megabits, or at [`AV1_CONVERTING_PRESET`] and the
    ///   step's rate factor;
    /// - x264 and x265 at `veryfast` with zero latency at a bit rate in
    ///   kilobits, or at `medium` and the step's rate factor;
    /// - VA-API's at a bit rate in kilobits, at most
    ///   [`VA_MAXIMUM_KILOBITS`], its rate control the driver's default, or
    ///   at the step's quality in the first constant-quality mode the
    ///   driver lists ([`constant_quality_mode`]); a key frame at most every
    ///   [`VA_KEYFRAME_DISTANCE`] frames, its elements' bound.
    #[must_use]
    pub fn settings(
        &self,
        step: Step,
        control: Control,
        context: &Context,
    ) -> Option<Vec<(&'static str, String)>> {
        let place = step.place();
        let distance = context.keyframe_distance.max(1);
        let settings = match (self.library, control) {
            (Library::Libvpx, Control::BitRate(bits)) => vec![
                ("deadline", "1".to_owned()),
                ("cpu-used", "8".to_owned()),
                ("row-mt", "true".to_owned()),
                ("threads", context.threads.to_string()),
                ("target-bitrate", bits.min(I32_MAX).to_string()),
                ("keyframe-max-dist", distance.min(I32_MAX).to_string()),
            ],
            (Library::Libvpx, Control::ConstantQuality) => return None,
            (Library::SvtAv1, Control::BitRate(bits)) => vec![
                ("preset", AV1_RECORDING_PRESET.to_string()),
                (
                    "target-bitrate",
                    bits.div_ceil(1000)
                        .min(SVT_AV1_MAXIMUM_KILOBITS)
                        .to_string(),
                ),
                ("intra-period-length", distance.min(I32_MAX).to_string()),
            ],
            (Library::SvtAv1, Control::ConstantQuality) => vec![
                ("preset", AV1_CONVERTING_PRESET.to_string()),
                ("crf", step::SVT_AV1_RATE_FACTOR[place].to_string()),
                ("intra-period-length", distance.min(I32_MAX).to_string()),
            ],
            (Library::X264, Control::BitRate(bits)) => vec![
                ("speed-preset", "veryfast".to_owned()),
                ("tune", "zerolatency".to_owned()),
                ("threads", context.threads.to_string()),
                (
                    "bitrate",
                    bits.div_ceil(1000).min(X264_MAXIMUM_KILOBITS).to_string(),
                ),
                ("key-int-max", distance.min(I32_MAX).to_string()),
            ],
            (Library::X264, Control::ConstantQuality) => vec![
                ("speed-preset", "medium".to_owned()),
                ("pass", "qual".to_owned()),
                ("quantizer", step::X264_RATE_FACTOR[place].to_string()),
                ("key-int-max", distance.min(I32_MAX).to_string()),
            ],
            (Library::X265, Control::BitRate(bits)) => vec![
                ("speed-preset", "veryfast".to_owned()),
                ("tune", "zerolatency".to_owned()),
                (
                    "bitrate",
                    bits.div_ceil(1000).min(X265_MAXIMUM_KILOBITS).to_string(),
                ),
                ("key-int-max", distance.min(I32_MAX).to_string()),
            ],
            (Library::X265, Control::ConstantQuality) => vec![
                ("speed-preset", "medium".to_owned()),
                (
                    "option-string",
                    format!("crf={}", step::X265_RATE_FACTOR[place]),
                ),
                ("key-int-max", distance.min(I32_MAX).to_string()),
            ],
            (Library::VaApi, Control::BitRate(bits)) => vec![
                (
                    "bitrate",
                    bits.div_ceil(1000).min(VA_MAXIMUM_KILOBITS).to_string(),
                ),
                (
                    "key-int-max",
                    distance.min(VA_KEYFRAME_DISTANCE).to_string(),
                ),
            ],
            (Library::VaApi, Control::ConstantQuality) => {
                let mode = constant_quality_mode(&context.rate_controls)?;
                let quality = card_quality(self.codec, step)?;
                let mut settings = vec![("rate-control", mode.to_owned())];
                if self.codec == VideoCodec::Av1 {
                    // `vaav1enc` has one quantiser, `qp`, the quality
                    // factor in every mode.
                    settings.push(("qp", quality.to_string()));
                } else {
                    // `vah264enc`'s and `vah265enc`'s: the intra frames'
                    // quantiser, the quality factor of icq and qvbr, and
                    // in cqp every kind of frame's.
                    settings.push(("qpi", quality.to_string()));
                    if mode == "cqp" {
                        settings.push(("qpp", quality.to_string()));
                        settings.push(("qpb", quality.to_string()));
                    }
                }
                settings.push((
                    "key-int-max",
                    distance.min(VA_KEYFRAME_DISTANCE).to_string(),
                ));
                settings
            }
        };
        Some(settings)
    }
}

/// The constant-quality mode a card's encoder is held in, of the
/// rate-control modes its driver lists (`listed`): Intel's intelligent
/// constant quality first, then quality-defined variable rate, then a
/// constant quantiser, which AMD's drivers offer; none where it lists none
/// of them.
#[must_use]
pub fn constant_quality_mode(listed: &[String]) -> Option<&'static str> {
    ["icq", "qvbr", "cqp"]
        .into_iter()
        .find(|mode| listed.iter().any(|listed| listed == mode))
}

/// The card's quality value of `codec` at `step` (`qpi`, AV1's `qp`): H.264's and
/// HEVC's quantiser on x264's scale, AV1's quantiser index on its own scale
/// of 0 to 255, four times SVT-AV1's rate factor; none for VP9, which no
/// conversion writes. Starting values the laptop's measurement (roadmap
/// M22.224) replaces: no build machine has a card.
#[must_use]
pub const fn card_quality(codec: VideoCodec, step: Step) -> Option<u32> {
    let place = step.place();
    match codec {
        VideoCodec::H264 => Some(step::X264_RATE_FACTOR[place]),
        VideoCodec::Hevc => Some(step::X265_RATE_FACTOR[place]),
        VideoCodec::Av1 => Some(step::SVT_AV1_RATE_FACTOR[place] * 4),
        VideoCodec::Vp9 => None,
    }
}

/// The video encoders of `codec` that serve `purpose` on a machine where
/// `present` says which elements it has -- those of its plugin allow-list
/// that `GStreamer`'s registry holds --, in the order they are preferred,
/// each with every element it needs ([`VideoEncoder::needs`]). None for a
/// codec that does not serve the purpose.
#[must_use]
pub fn available(
    codec: VideoCodec,
    purpose: Purpose,
    present: impl Fn(&str) -> bool,
) -> Vec<VideoEncoder> {
    if !codec.serves(purpose) {
        return Vec::new();
    }
    VIDEO_ENCODERS
        .into_iter()
        .filter(|encoder| encoder.codec == codec)
        .filter(|encoder| encoder.needs().into_iter().all(&present))
        .collect()
}

impl SoundCodec {
    /// The `GStreamer` element that encodes it: FFmpeg's AAC, Opus's,
    /// LAME's MP3, FLAC's and Vorbis's own.
    #[must_use]
    pub const fn encoder(self) -> &'static str {
        match self {
            Self::Aac => "avenc_aac",
            Self::Opus => "opusenc",
            Self::Mp3 => "lamemp3enc",
            Self::Flac => "flacenc",
            Self::Vorbis => "vorbisenc",
        }
    }

    /// Its encoder's settings at `step`: AAC's and Opus's bit rate in bits
    /// a second, LAME's variable-rate quality, Vorbis's quality, FLAC's
    /// highest compression at every step.
    #[must_use]
    pub fn settings(self, step: Step) -> Vec<(&'static str, String)> {
        let place = step.place();
        match self {
            Self::Aac => vec![("bitrate", step::AAC_BITRATE[place].to_string())],
            Self::Opus => vec![("bitrate", step::OPUS_BITRATE[place].to_string())],
            Self::Mp3 => vec![
                ("target", "quality".to_owned()),
                ("quality", step::MP3_QUALITY[place].to_string()),
            ],
            Self::Flac => vec![("quality", step::FLAC_COMPRESSION.to_string())],
            Self::Vorbis => {
                let hundredths = step::VORBIS_HUNDREDTHS[place];
                vec![(
                    "quality",
                    format!("{}.{:02}", hundredths / 100, hundredths % 100),
                )]
            }
        }
    }

    /// The bit rate its encoder writes at `step`, in bits a second, which a
    /// file's size is reckoned by: exact for AAC and Opus, LAME's and
    /// libvorbis's average for their qualities; none for FLAC, whose size
    /// is the sound's own.
    #[must_use]
    pub const fn bitrate(self, step: Step) -> Option<u32> {
        let place = step.place();
        match self {
            Self::Aac => Some(step::AAC_BITRATE[place]),
            Self::Opus => Some(step::OPUS_BITRATE[place]),
            Self::Mp3 => Some(step::MP3_BITRATE[place]),
            Self::Vorbis => Some(step::VORBIS_BITRATE[place]),
            Self::Flac => None,
        }
    }

    /// The bytes a minute of its sound takes at `step`, by its
    /// [`Self::bitrate`]: what a choice's size is said by; none for FLAC.
    #[must_use]
    pub fn bytes_a_minute(self, step: Step) -> Option<u64> {
        self.bitrate(step).map(|bits| u64::from(bits) * 60 / 8)
    }
}
