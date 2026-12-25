// SPDX-License-Identifier: Apache-2.0

//! A picture's formats and their encoders: the Camera's photograph, JPEG
//! or PNG, until the one picture writer (`atomos-picture-write`, roadmap
//! M22.216) takes them over.
//!
//! A JPEG is encoded by `GStreamer`'s `jpegenc` by its floating-point
//! transform, the slowest and most accurate, as GNOME Camera encodes it
//! (`aperture/src/viewfinder.rs:978-986`), at the quality of the step
//! ([`crate::step::JPEG_QUALITY`]); a PNG by `pngenc` at its default
//! compression, lossless.

use crate::step::{self, Step};

/// How a picture is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PictureFormat {
    /// JPEG: every device opens it, small files with a slight loss.
    Jpeg,
    /// PNG: lossless, and several times larger.
    Png,
}

impl PictureFormat {
    /// Every picture format, the recommended first.
    pub const ALL: [Self; 2] = [Self::Jpeg, Self::Png];

    /// The format taken where a person chose none.
    pub const RECOMMENDED: Self = Self::Jpeg;

    /// Its word in a setting.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
        }
    }

    /// The format a setting's `word` chooses: none -- the recommended
    /// format -- for [`crate::AUTOMATIC`] and any word no format has.
    #[must_use]
    pub fn chosen(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.word() == word)
    }

    /// Its name on a choice's label.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
        }
    }

    /// Whether it keeps every pixel as it was: a lossless format has no
    /// quality to choose.
    #[must_use]
    pub const fn lossless(self) -> bool {
        matches!(self, Self::Png)
    }

    /// Its file's extension: `jpeg` for JPEG, as GNOME Camera names it.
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
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
        }
    }

    /// The `GStreamer` element that encodes it.
    #[must_use]
    pub const fn encoder(self) -> &'static str {
        match self {
            Self::Jpeg => "jpegenc",
            Self::Png => "pngenc",
        }
    }

    /// The raw frames its encoder is to be fed, as caps in text: for a
    /// JPEG, I420 in JPEG's own colorimetry -- full range, BT.601
    /// (`1:4:0:0`) --, since `jpegenc` writes whatever it is given as
    /// JFIF, which every decoder reads so, and the limited range
    /// `videoconvert` chooses by itself comes out washed out (measurement
    /// 0366: SSIMULACRA2 47 at quality 95 instead of 86); for a PNG, any
    /// format `pngenc` takes.
    #[must_use]
    pub const fn caps(self) -> Option<&'static str> {
        match self {
            Self::Jpeg => Some("video/x-raw,format=I420,colorimetry=1:4:0:0"),
            Self::Png => None,
        }
    }

    /// Its encoder's settings at `step`, each a property's name and its
    /// value as `GStreamer` reads it from text: a JPEG's quality and its
    /// floating-point transform; none for a PNG, lossless at every step.
    #[must_use]
    pub fn settings(self, step: Step) -> Vec<(&'static str, String)> {
        match self {
            Self::Jpeg => vec![
                ("quality", step::JPEG_QUALITY[step.place()].to_string()),
                ("idct-method", "float".to_owned()),
            ],
            Self::Png => Vec::new(),
        }
    }

    /// The bytes a picture of `width` by `height` pixels is expected to
    /// take at `step`: the measured bits per pixel of a camera's pictures
    /// ([`crate::step::JPEG_MILLIBITS`], [`crate::step::PNG_MILLIBITS`]),
    /// saturating at [`u64::MAX`].
    #[must_use]
    pub fn expected_bytes(self, step: Step, width: u32, height: u32) -> u64 {
        let millibits = match self {
            Self::Jpeg => step::JPEG_MILLIBITS[step.place()],
            Self::Png => step::PNG_MILLIBITS,
        };
        let bits = u128::from(width) * u128::from(height) * u128::from(millibits) / 1000;
        u64::try_from(bits.div_ceil(8)).unwrap_or(u64::MAX)
    }
}
