// SPDX-License-Identifier: GPL-3.0-or-later

//! What a capture is encoded as: a picture's JPEG and a video's VP9 and
//! Opus in `WebM`, each with its settings.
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
//! (measurement 0164). Hardware encoding,
//! and AV1 where a machine's GPU encodes it, wait for the media stack
//! (roadmap M22.21).

use crate::mode::{self, Choice};

/// How a picture is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Picture {
    /// The `GStreamer` element that encodes it.
    pub encoder: &'static str,
    /// Its quality, 0 to 100.
    pub quality: u32,
    /// Its `idct-method`: the discrete cosine transform it is computed with.
    pub transform: &'static str,
}

/// A picture: JPEG at quality 95 by the floating-point transform, the
/// slowest and most accurate, as upstream encodes it.
pub const PICTURE: Picture = Picture {
    encoder: "jpegenc",
    quality: 95,
    transform: "float",
};

/// How a video is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Video {
    /// The `GStreamer` element that encodes its picture.
    pub encoder: &'static str,
    /// The one that encodes its sound.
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

/// A video of the mode `choice` on a machine of `processors` processors:
/// VP9 at [`mode::bitrate`], Opus, `WebM`; on every processor up to
/// [`MAXIMUM_THREADS`], and at least one; a key frame every
/// [`KEYFRAME_SECONDS`].
#[must_use]
pub fn video(choice: &Choice, processors: u32) -> Video {
    let frames = choice.rate.frames_in(KEYFRAME_SECONDS).unwrap_or(1);
    Video {
        encoder: "vp9enc",
        audio_encoder: "opusenc",
        muxer: "webmmux",
        bitrate: mode::bitrate(choice),
        threads: processors.clamp(1, MAXIMUM_THREADS),
        keyframe_distance: u32::try_from(frames).unwrap_or(u32::MAX).max(1),
    }
}
