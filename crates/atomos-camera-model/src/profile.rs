// SPDX-License-Identifier: GPL-3.0-or-later

//! What a capture is encoded as: a picture's JPEG or PNG, and a video's
//! encoder, codec and container as the machine allows, each with its
//! settings.
//!
//! Upstream encodes pictures with `jpegenc` at quality 95 and its most
//! accurate DCT (`aperture/src/viewfinder.rs:978-986`), which the port
//! keeps, PNG the person's choice (decision 0266). Upstream records videos
//! as H.264 in MP4 where the machine has an encoder of it, else VP8 in
//! `WebM`, hardware encoding a switch of its own (`viewfinder.rs:988-1100`).
//!
//! Here a video's encoder is no setting: the owner's (2026-12-22, decision
//! 0266's amendment) "on the graphics card wherever it can -- H.264 where
//! the patent-pool formats are consented to, a free format otherwise --
//! and libvpx on the processor as the fallback", and the coordinator's on
//! archreview-r31 (2026-12-23): the best format the machine encodes is
//! taken by itself. One table, [`ENCODERS`], in the order they are
//! preferred, is asked of the machine as a video starts ([`encoder`]): the
//! first whose elements `GStreamer`'s registry has and whose codec a
//! decoder the machine plays with takes, so that a video plays on the
//! machine that made it. Nothing in it is built for a project with or
//! without the consent: the consent decides which elements the machine
//! has (decision 0118), and the table chooses among them.

use crate::mode::{self, Choice};
use crate::path::Unit;

/// How a picture is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum PictureFormat {
    /// JPEG at quality 95 by the floating-point transform, as upstream
    /// encodes it: the default.
    #[default]
    Jpeg,
    /// PNG: lossless, and about ten times larger.
    Png,
}

impl PictureFormat {
    /// Every picture format, the default first.
    pub const ALL: [Self; 2] = [Self::Jpeg, Self::Png];

    /// Its nick in the settings' schema (upstream's `picture-format`).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
        }
    }

    /// The picture format the settings' nick `word` names; the default
    /// for any other.
    #[must_use]
    pub fn of(word: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|format| format.word() == word)
            .unwrap_or_default()
    }

    /// Its file's extension: upstream's `jpeg` for JPEG.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
        }
    }

    /// Its media type, which the app that opens it is found by.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        self.profile().media_type
    }

    /// How a picture of it is encoded.
    #[must_use]
    pub const fn profile(self) -> Picture {
        match self {
            Self::Jpeg => PICTURE,
            Self::Png => Picture {
                encoder: "pngenc",
                quality: 100,
                transform: "",
                media_type: "image/png",
            },
        }
    }
}

/// How a picture is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Picture {
    /// The `GStreamer` element that encodes it.
    pub encoder: &'static str,
    /// Its quality, 0 to 100: 100 for a lossless format.
    pub quality: u32,
    /// Its `idct-method`, the discrete cosine transform a JPEG is computed
    /// with; empty for a format that has none.
    pub transform: &'static str,
    /// The media type of the file it is written as.
    pub media_type: &'static str,
}

/// A JPEG picture: quality 95 by the floating-point transform, the
/// slowest and most accurate, as upstream encodes it.
pub const PICTURE: Picture = Picture {
    encoder: "jpegenc",
    quality: 95,
    transform: "float",
    media_type: "image/jpeg",
};

/// The codec a video's picture is encoded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Codec {
    /// H.264 (ITU-T H.264, MPEG-4 AVC): under patent pools, and played by
    /// every device.
    H264,
    /// AV1 (Alliance for Open Media): royalty-free.
    Av1,
    /// VP9: royalty-free.
    Vp9,
}

impl Codec {
    /// Every codec.
    pub const ALL: [Self; 3] = [Self::H264, Self::Av1, Self::Vp9];

    /// Its media type in `GStreamer`'s caps: what a decoder that plays it
    /// takes.
    #[must_use]
    pub const fn caps(self) -> &'static str {
        match self {
            Self::H264 => "video/x-h264",
            Self::Av1 => "video/x-av1",
            Self::Vp9 => "video/x-vp9",
        }
    }

    /// The parser between its encoder and the container, where the
    /// container takes another stream format than the encoder writes: an
    /// H.264 encoder's byte stream is put in MP4's `avc` form, an AV1
    /// encoder's units are put in temporal units; a VP9 encoder's frames go
    /// in as they are.
    #[must_use]
    pub const fn parser(self) -> Option<&'static str> {
        match self {
            Self::H264 => Some("h264parse"),
            Self::Av1 => Some("av1parse"),
            Self::Vp9 => None,
        }
    }

    /// Its name in a sentence.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::H264 => "H.264",
            Self::Av1 => "AV1",
            Self::Vp9 => "VP9",
        }
    }
}

/// The container a video is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Container {
    /// MP4 (ISO/IEC 14496-14), H.264's.
    Mp4,
    /// `WebM`, Matroska's royalty-free subset, VP9's and AV1's.
    WebM,
}

impl Container {
    /// Every container.
    pub const ALL: [Self; 2] = [Self::Mp4, Self::WebM];

    /// The `GStreamer` element that writes it.
    #[must_use]
    pub const fn muxer(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4mux",
            Self::WebM => "webmmux",
        }
    }

    /// The muxer's settings, each a property's name and its value as
    /// `GStreamer` reads it from text: `WebM`'s streams begin at zero,
    /// where the camera's stream had run before the recording began; MP4's
    /// muxer begins its streams where they begin by itself, an edit list
    /// taking up the gap, and writes the file in fragments of
    /// [`MP4_FRAGMENT_MILLISECONDS`], each with its own index, so that a
    /// recording cut short -- the program ended, the power lost -- plays up
    /// to its last fragment, as a `WebM` file plays up to its cut. A plain
    /// MP4's one index is written at its end, and a file without it plays
    /// not at all.
    #[must_use]
    pub const fn settings(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Mp4 => &[("fragment-duration", MP4_FRAGMENT_MILLISECONDS)],
            Self::WebM => &[("offset-to-zero", "true")],
        }
    }

    /// Its file's extension.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::WebM => "webm",
        }
    }

    /// Its media type, which the app that opens it is found by.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Mp4 => "video/mp4",
            Self::WebM => "video/webm",
        }
    }

    /// Its name in a sentence.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Mp4 => "MP4",
            Self::WebM => "WebM",
        }
    }

    /// The codec its sound is encoded in on a machine where `present` says
    /// which elements `GStreamer` has: AAC in MP4, which every device plays
    /// with H.264, where the machine encodes it -- FFmpeg's encoder, which
    /// comes with the consent to patent-pool formats as H.264 on the
    /// graphics processor does -- and Opus otherwise, which MP4 holds too;
    /// Opus in `WebM`.
    #[must_use]
    pub fn sound(self, present: impl Fn(&str) -> bool) -> Sound {
        match self {
            Self::Mp4 if present(Sound::Aac.encoder()) => Sound::Aac,
            Self::Mp4 | Self::WebM => Sound::Opus,
        }
    }
}

/// The milliseconds of an MP4 file's fragment: a second, the most a
/// recording cut short loses.
pub const MP4_FRAGMENT_MILLISECONDS: &str = "1000";

/// The codec a video's sound is encoded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sound {
    /// AAC (ISO/IEC 14496-3), by FFmpeg's own encoder: under patent pools.
    Aac,
    /// Opus (RFC 6716): royalty-free.
    Opus,
}

impl Sound {
    /// The `GStreamer` element that encodes it, at its own default bit
    /// rate: FFmpeg's AAC at 128 kilobits a second, Opus at 64.
    #[must_use]
    pub const fn encoder(self) -> &'static str {
        match self {
            Self::Aac => "avenc_aac",
            Self::Opus => "opusenc",
        }
    }

    /// Its name in a sentence.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Aac => "AAC",
            Self::Opus => "Opus",
        }
    }
}

/// The library an encoder drives, which names its settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Library {
    /// The graphics processor's encoder, through VA-API: `GStreamer`'s own
    /// elements of the "bad" set, unpatched.
    VaApi,
    /// libvpx, on the processor.
    Libvpx,
    /// SVT-AV1, on the processor.
    SvtAv1,
}

impl Library {
    /// Who encodes: the graphics processor for VA-API, the processor
    /// otherwise.
    #[must_use]
    pub const fn unit(self) -> Unit {
        match self {
            Self::VaApi => Unit::Graphics,
            Self::Libvpx | Self::SvtAv1 => Unit::Processor,
        }
    }
}

/// One way a video's picture is encoded: an element, its codec, the
/// library it drives and the container it is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Encoder {
    /// The `GStreamer` element that encodes it.
    pub element: &'static str,
    /// Its codec.
    pub codec: Codec,
    /// The library the element drives.
    pub library: Library,
    /// The container it is written in.
    pub container: Container,
}

impl Encoder {
    /// The elements it needs beside the frames' own way: itself, its
    /// codec's parser where it has one, its container's muxer and, on the
    /// graphics processor, VA-API's post-processor, which brings the
    /// frames to the encoder's memory and turns them there.
    #[must_use]
    pub fn needs(&self) -> Vec<&'static str> {
        let mut needs = vec![self.element];
        needs.extend(self.codec.parser());
        needs.push(self.container.muxer());
        if self.library == Library::VaApi {
            needs.push(POST_PROCESSOR);
        }
        needs
    }
}

/// The picture format a processor's encoder is handed: 8-bit 4:2:0, what
/// a camera gives and what libvpx and SVT-AV1 both take. Held for the
/// whole video, so that the conversion before the encoder never turns to
/// a deeper format the encoder prefers once the video runs -- SVT-AV1
/// prefers 10 bits, and a branch added to a running camera's tee is
/// reconfigured into it two seconds in, restarting the encoder and changing
/// its caps, which MP4's muxer refuses after its header.
pub const PROCESSOR_FORMAT: &str = "I420";

/// VA-API's post-processor: converts, scales and turns frames on the
/// graphics processor, and uploads frames of system memory to it.
pub const POST_PROCESSOR: &str = "vapostproc";

/// Every way a video's picture is encoded, the one chosen first first
/// ([`encoder`]): the graphics processor before the processor, each
/// codec's low-power variant first -- the fixed-function encoder, which
/// spends the least power, where the card has one -- and
///
/// 1. H.264 in MP4, which every device plays. Its encoders are VA-API's,
///    and a machine has them only where the project consents to
///    patent-pool formats (decision 0118): its VA-API drivers and the
///    "bad" set of `GStreamer`'s plugins come with the consent alone.
/// 2. AV1, then VP9, in `WebM` on the graphics processor: royalty-free, AV1
///    the smaller at the same quality.
/// 3. VP9 by libvpx on the processor: the owner's fallback (2026-12-22),
///    in real time on a laptop's processors (measurement 0164).
/// 4. AV1 by SVT-AV1 at its fastest preset, at two to two and a half times
///    VP9's processor time for no smaller file (measurement 0185): chosen
///    only where the machine plays AV1 and not VP9.
pub const ENCODERS: [Encoder; 8] = [
    Encoder {
        element: "vah264lpenc",
        codec: Codec::H264,
        library: Library::VaApi,
        container: Container::Mp4,
    },
    Encoder {
        element: "vah264enc",
        codec: Codec::H264,
        library: Library::VaApi,
        container: Container::Mp4,
    },
    Encoder {
        element: "vaav1lpenc",
        codec: Codec::Av1,
        library: Library::VaApi,
        container: Container::WebM,
    },
    Encoder {
        element: "vaav1enc",
        codec: Codec::Av1,
        library: Library::VaApi,
        container: Container::WebM,
    },
    Encoder {
        element: "vavp9lpenc",
        codec: Codec::Vp9,
        library: Library::VaApi,
        container: Container::WebM,
    },
    Encoder {
        element: "vavp9enc",
        codec: Codec::Vp9,
        library: Library::VaApi,
        container: Container::WebM,
    },
    Encoder {
        element: "vp9enc",
        codec: Codec::Vp9,
        library: Library::Libvpx,
        container: Container::WebM,
    },
    Encoder {
        element: "svtav1enc",
        codec: Codec::Av1,
        library: Library::SvtAv1,
        container: Container::WebM,
    },
];

/// The encoder a video is recorded with, and whether the machine that
/// records it plays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chosen {
    /// The encoder.
    pub encoder: Encoder,
    /// Whether a decoder the machine plays with takes its codec.
    pub plays: bool,
}

impl Chosen {
    /// What the journal is told as a video starts: its codec, container
    /// and sound -- none where it records none -- its encoder and who runs
    /// it, and where the machine plays none of it, that.
    #[must_use]
    pub fn said(&self, sound: Option<Sound>) -> String {
        let encoder = &self.encoder;
        let unit = match encoder.library.unit() {
            Unit::Graphics => "the graphics processor",
            Unit::Processor => "the processor",
        };
        let played = if self.plays {
            ""
        } else {
            ", which no decoder this machine plays with takes"
        };
        let voiced = sound.map_or_else(String::new, |sound| format!(" and {}", sound.named()));
        format!(
            "a video: {}{voiced} in {}, encoded by {} on {unit}{played}",
            encoder.codec.named(),
            encoder.container.named(),
            encoder.element,
        )
    }

    /// The journal's line for a video this encoder failed before its first
    /// frame, `why`, recorded again by `next`.
    #[must_use]
    pub fn failed(&self, why: &str, next: &Self) -> String {
        format!(
            "a video by {} failed before its first frame ({why}): it is recorded by {} instead",
            self.encoder.element, next.encoder.element,
        )
    }
}

/// The encoders a video may be recorded with on a machine where `present`
/// says which elements `GStreamer` has and `plays` which codecs a decoder
/// it plays with takes, in the order they are tried: the rows of
/// [`ENCODERS`] whose elements are all present ([`Encoder::needs`]) and
/// whose codec the machine plays, so that a recording plays on the machine
/// that made it, then those it encodes and does not play, said so; none
/// where it encodes no video at all. The first is [`encoder`]'s; a later
/// one is tried where the one before failed before anything reached its
/// file -- a card's encoder that refuses the camera's frames, say -- so
/// that no person is left without a video the processor could have made.
///
/// The project's consent to patent-pool formats needs no question of its
/// own: without it, the machine has neither an H.264 encoder nor a decoder
/// (decision 0118), and the same table chooses among what is left.
#[must_use]
pub fn encoders(present: impl Fn(&str) -> bool, plays: impl Fn(Codec) -> bool) -> Vec<Chosen> {
    let (played, unplayed): (Vec<Chosen>, Vec<Chosen>) = ENCODERS
        .into_iter()
        .filter(|encoder| encoder.needs().into_iter().all(&present))
        .map(|encoder| Chosen {
            encoder,
            plays: plays(encoder.codec),
        })
        .partition(|chosen| chosen.plays);
    played.into_iter().chain(unplayed).collect()
}

/// The encoder a video is recorded with first: the first of [`encoders`].
#[must_use]
pub fn encoder(present: impl Fn(&str) -> bool, plays: impl Fn(Codec) -> bool) -> Option<Chosen> {
    encoders(present, plays).into_iter().next()
}

/// The media type of a capture whose file ends in `extension`: one a
/// format of [`PictureFormat`] or a [`Container`] writes; nothing for any
/// other file, which is no capture of the Camera's.
#[must_use]
pub fn media_type(extension: &str) -> Option<&'static str> {
    PictureFormat::ALL
        .into_iter()
        .map(|format| (format.extension(), format.media_type()))
        .chain(
            Container::ALL
                .into_iter()
                .map(|container| (container.extension(), container.media_type())),
        )
        .find(|(known, _)| *known == extension)
        .map(|(_, media_type)| media_type)
}

/// How a video is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Video {
    /// The encoder of its picture.
    pub encoder: Encoder,
    /// The codec of its sound, where it records any.
    pub sound: Sound,
    /// Its picture's bit rate, in bits a second.
    pub bitrate: u32,
    /// The threads its picture is encoded on, by an encoder of the
    /// processor's that takes a number.
    pub threads: u32,
    /// The frames from one key frame to the next, at most.
    pub keyframe_distance: u32,
}

impl Video {
    /// The container it is written in.
    #[must_use]
    pub const fn container(&self) -> Container {
        self.encoder.container
    }

    /// The settings of its picture's encoder, each a property's name and
    /// its value as `GStreamer` reads it from text:
    ///
    /// - libvpx's VP9 in its real-time mode at its fastest speed with
    ///   row-based threads (measurement 0164), at the bit rate in bits;
    /// - SVT-AV1 at [`AV1_PRESET`], at the bit rate in kilobits, at most
    ///   its 100 megabits, on threads of its own;
    /// - VA-API's at the bit rate in kilobits, at most
    ///   [`VA_MAXIMUM_KILOBITS`], the driver's rate control and speed left
    ///   as the element sets them, a key frame at most every
    ///   [`VA_KEYFRAME_DISTANCE`] frames, its elements' bound.
    #[must_use]
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        let kilobits = self.bitrate.div_ceil(1000);
        match self.encoder.library {
            Library::Libvpx => vec![
                ("deadline", "1".to_owned()),
                ("cpu-used", "8".to_owned()),
                ("row-mt", "true".to_owned()),
                ("threads", self.threads.to_string()),
                ("target-bitrate", self.bitrate.min(I32_MAX).to_string()),
                (
                    "keyframe-max-dist",
                    self.keyframe_distance.min(I32_MAX).to_string(),
                ),
            ],
            Library::SvtAv1 => vec![
                ("preset", AV1_PRESET.to_string()),
                ("target-bitrate", kilobits.min(100_000).to_string()),
                (
                    "intra-period-length",
                    self.keyframe_distance.min(I32_MAX).to_string(),
                ),
            ],
            Library::VaApi => vec![
                ("bitrate", kilobits.min(VA_MAXIMUM_KILOBITS).to_string()),
                (
                    "key-int-max",
                    self.keyframe_distance.min(VA_KEYFRAME_DISTANCE).to_string(),
                ),
            ],
        }
    }
}

/// The largest signed 32-bit integer, the bound of libvpx's and SVT-AV1's
/// integer settings.
const I32_MAX: u32 = 0x7fff_ffff;

/// The highest bit rate VA-API's encoders take, in kilobits a second
/// (their `bitrate`'s bound, `GStreamer` 1.26: 2 gigabits).
pub const VA_MAXIMUM_KILOBITS: u32 = 2_048_000;

/// The most frames from one key frame to the next VA-API's encoders take
/// (their `key-int-max`'s bound, `GStreamer` 1.26).
pub const VA_KEYFRAME_DISTANCE: u32 = 1024;

/// The most threads a video is encoded on: VP9's row-based threading
/// gains nothing beyond eight at the sizes a camera streams.
pub const MAXIMUM_THREADS: u32 = 8;

/// The seconds from one key frame to the next, at most: a player seeks to
/// any moment within them.
pub const KEYFRAME_SECONDS: u32 = 2;

/// SVT-AV1's preset a video is encoded at: the fastest its version of
/// Debian 13, 2.3.0, runs in its default mode -- asked for 12, it says it
/// maps it to 11 -- at 2.0 to 2.6 times VP9's processor time
/// (measurement 0185).
pub const AV1_PRESET: u32 = 11;

/// The bit rate of a video of `codec` for the mode `choice`, in bits a
/// second: [`mode::bitrate`] for VP9 and AV1, and half as much again for
/// H.264, which needs about that much more for the same picture (VP9 and
/// AV1 save a third or more over it at camera rates). Saturating at
/// [`u32::MAX`].
#[must_use]
pub fn bitrate(codec: Codec, choice: &Choice) -> u32 {
    let base = mode::bitrate(choice);
    match codec {
        Codec::H264 => base.saturating_add(base / 2),
        Codec::Av1 | Codec::Vp9 => base,
    }
}

/// A video by `encoder` with sound in `sound` of the mode `choice` on a
/// machine of `processors` processors: at its codec's [`bitrate`]; on every
/// processor up to [`MAXIMUM_THREADS`], and at least one; a key frame
/// every [`KEYFRAME_SECONDS`].
#[must_use]
pub fn video(encoder: Encoder, sound: Sound, choice: &Choice, processors: u32) -> Video {
    let frames = choice.rate.frames_in(KEYFRAME_SECONDS).unwrap_or(1);
    Video {
        encoder,
        sound,
        bitrate: bitrate(encoder.codec, choice),
        threads: processors.clamp(1, MAXIMUM_THREADS),
        keyframe_distance: u32::try_from(frames).unwrap_or(u32::MAX).max(1),
    }
}
