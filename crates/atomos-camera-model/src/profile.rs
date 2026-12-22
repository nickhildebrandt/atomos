// SPDX-License-Identifier: GPL-3.0-or-later

//! What a capture is encoded as: a picture's JPEG or PNG, and a video's
//! VP9 or AV1 with Opus in `WebM`, each with its settings.
//!
//! Upstream encodes pictures with `jpegenc` at quality 95 and its most
//! accurate DCT (`aperture/src/viewfinder.rs:978-986`), which the port
//! keeps; and videos as VP8 in `WebM` by default, H.264 in MP4 where the
//! person turns on hardware encoding or chooses it
//! (`viewfinder.rs:988-1100`). The atomos Desktop records royalty-free by
//! default (the rulebook, R22.20; ME-4): VP9 and Opus in `WebM`, which every
//! browser and player plays, H.264 nowhere by default. VP9 in its real-time
//! mode keeps up on a laptop's processors: ten seconds of 1280 by 720 at 30
//! frames a second take 1.6 to 9.2 seconds of processor time with
//! `deadline=1 cpu-used=8 row-mt=true`, less than VP8 at the same settings
//! (measurement 0164). Hardware encoding waits for the media stack
//! (roadmap M22.21).
//!
//! The second slice (roadmap M22.91, decision 0266) lets the person choose
//! among the formats the machine can write -- the owner's "the container
//! and codec as the platform offers" (2026-12-22), every one royalty-free
//! (R22.20): a picture as JPEG, upstream's, or as PNG, lossless; a video as
//! VP9, the default, or as AV1 by SVT-AV1 where `GStreamer` has its encoder
//! (`svtav1enc`, the "bad" plugins). SVT-AV1 at its fastest preset, 11,
//! keeps up in real time at 2.0 to 2.6 times VP9's processor time and no
//! smaller file at these rates (measurement 0185), so VP9 stays the
//! default and AV1 is the person's choice. Which of them a machine offers
//! is the program's question to `GStreamer`'s registry
//! ([`VideoFormat::available`]);
//! the model names each format's elements. VP8, upstream's default, is not
//! offered: VP9 plays wherever VP8 does and costs no more (measurement
//! 0164). H.264 is never offered (decision 0118).

use crate::mode::{self, Choice};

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

/// How a video's picture is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VideoFormat {
    /// VP9 and Opus in `WebM`: the default.
    #[default]
    Vp9,
    /// AV1 by SVT-AV1 and Opus in `WebM`, where the machine has the
    /// encoder.
    Av1,
}

impl VideoFormat {
    /// Every video format, the default first.
    pub const ALL: [Self; 2] = [Self::Vp9, Self::Av1];

    /// Its nick in the settings' schema.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Vp9 => "vp9-webm",
            Self::Av1 => "av1-webm",
        }
    }

    /// The video format the settings' nick `word` names; the default for
    /// any other.
    #[must_use]
    pub fn of(word: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|format| format.word() == word)
            .unwrap_or_default()
    }

    /// The `GStreamer` element that encodes its picture.
    #[must_use]
    pub const fn encoder(self) -> &'static str {
        match self {
            Self::Vp9 => "vp9enc",
            Self::Av1 => "svtav1enc",
        }
    }

    /// Its file's extension: both are `WebM`.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        "webm"
    }

    /// Its media type, which the app that opens it is found by.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        "video/webm"
    }

    /// The formats whose encoder `present` says the machine has, in the
    /// order of [`VideoFormat::ALL`]: what the preferences offer.
    #[must_use]
    pub fn available(present: impl Fn(&str) -> bool) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|format| present(format.encoder()))
            .collect()
    }

    /// The format a video is recorded in where the person chose `self`:
    /// itself where `present` says the machine has its encoder, else the
    /// default -- a setting carried to a machine without SVT-AV1 records
    /// VP9 rather than nothing.
    #[must_use]
    pub fn usable(self, present: impl Fn(&str) -> bool) -> Self {
        if present(self.encoder()) {
            self
        } else {
            Self::default()
        }
    }
}

/// The media type of a capture whose file ends in `extension`: one a
/// format of [`PictureFormat`] or [`VideoFormat`] writes; nothing for any
/// other file, which is no capture of the Camera's.
#[must_use]
pub fn media_type(extension: &str) -> Option<&'static str> {
    PictureFormat::ALL
        .into_iter()
        .map(|format| (format.extension(), format.media_type()))
        .chain(
            VideoFormat::ALL
                .into_iter()
                .map(|format| (format.extension(), format.media_type())),
        )
        .find(|(known, _)| *known == extension)
        .map(|(_, media_type)| media_type)
}

/// How a video is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Video {
    /// Its picture's format, which names the element that encodes it
    /// ([`VideoFormat::encoder`]).
    pub format: VideoFormat,
    /// The `GStreamer` element that encodes its sound.
    pub audio_encoder: &'static str,
    /// The one that writes the container.
    pub muxer: &'static str,
    /// Its picture's bit rate, in bits a second.
    pub bitrate: u32,
    /// The threads its picture is encoded on.
    pub threads: u32,
    /// The frames from one key frame to the next, at most.
    pub keyframe_distance: u32,
}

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

/// A video of `format` of the mode `choice` on a machine of `processors`
/// processors: its encoder at [`mode::bitrate`], Opus, `WebM`; on every
/// processor up to [`MAXIMUM_THREADS`], and at least one; a key frame
/// every [`KEYFRAME_SECONDS`].
#[must_use]
pub fn video(format: VideoFormat, choice: &Choice, processors: u32) -> Video {
    let frames = choice.rate.frames_in(KEYFRAME_SECONDS).unwrap_or(1);
    Video {
        format,
        audio_encoder: "opusenc",
        muxer: "webmmux",
        bitrate: mode::bitrate(choice),
        threads: processors.clamp(1, MAXIMUM_THREADS),
        keyframe_distance: u32::try_from(frames).unwrap_or(u32::MAX).max(1),
    }
}
