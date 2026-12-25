// SPDX-License-Identifier: Apache-2.0

//! The one table of quality steps: five, from the smallest file to the
//! best picture or sound, each mapped to every encoder's own setting.
//!
//! A step names a perceived quality, never an encoder's number: the
//! video steps are held at equal perceived quality across encoders by
//! measurement [`MEASUREMENT`] -- x264's constant rate factors 33, 28, 23,
//! 20 and 17 at `medium` the anchors, every other encoder's value, and
//! every recording's bits per pixel, the one that gives the same XPSNR on
//! the same eight clips, the median over them (Debian 13 has no VMAF) --,
//! the picture steps at SSIMULACRA2 50, 60, 70, 80 and 90, the scale's
//! low, medium, high, very high and visually lossless. The sound steps
//! keep the Sound Recorder's three (decision 0143) as Smallest, Standard
//! and Best with their values unchanged; between them Opus's and Vorbis's
//! lie halfway on the encoder's own scale and LAME's V2 too, its Small V6
//! the whole level next to the halfway V5.5 on the smaller side, so that
//! LAME's documented averages hold for each; none of them measured. AAC's
//! five rates are no decision's or measurement's: starting values,
//! FFmpeg's own default at Standard. Nothing outside this crate names an
//! encoder's quality setting: its encoders' and pictures' settings read
//! them from here.
//!
//! Which step a kind is taken at where a person chose none is
//! [`Step::recommended`]: none below the quality upstream GNOME Camera
//! writes, a lower step a person's choice alone.

/// The measurement the video and picture steps were measured by.
pub const MEASUREMENT: &str = "0366";

/// A quality step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// The smallest file: fine detail and fast movement suffer.
    Smallest,
    /// A small file that still looks good on a phone.
    Small,
    /// Good quality at a moderate size.
    Standard,
    /// Finer detail, for large screens.
    High,
    /// As close to the original as the format allows.
    Best,
}

impl Step {
    /// Every step, from the smallest to the best.
    pub const ALL: [Self; 5] = [
        Self::Smallest,
        Self::Small,
        Self::Standard,
        Self::High,
        Self::Best,
    ];

    /// The step `kind` is taken at where a person chose none: never one
    /// below the quality upstream GNOME Camera writes, by the owner's "best
    /// by default" (the coordinator on the block's review, 2026-12-25).
    /// Pictures at Best: upstream's JPEG quality 95 lies between High and
    /// Best (measurement [`MEASUREMENT`]). Video at Standard, the lowest
    /// step at least upstream's recording -- `openh264enc` at a tenth of a
    /// bit a pixel -- on every clip of the measurement (its addendum). Sound
    /// at Standard: upstream's, LAME at its default V4 or FFmpeg's AAC at
    /// its default 128 kilobits, is Standard on the encoder's own scale.
    #[must_use]
    pub const fn recommended(kind: Kind) -> Self {
        match kind {
            Kind::Picture => Self::Best,
            Kind::Video | Kind::Sound => Self::Standard,
        }
    }

    /// Its word in a setting.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Smallest => "smallest",
            Self::Small => "small",
            Self::Standard => "standard",
            Self::High => "high",
            Self::Best => "best",
        }
    }

    /// The step a setting's `word` chooses: none -- its kind's recommended
    /// step, chosen by the machine -- for [`crate::AUTOMATIC`] and any word
    /// no step has.
    #[must_use]
    pub fn chosen(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|step| step.word() == word)
    }

    /// Its place in [`Self::ALL`], which every row of the table is indexed
    /// by.
    #[must_use]
    pub const fn place(self) -> usize {
        match self {
            Self::Smallest => 0,
            Self::Small => 1,
            Self::Standard => 2,
            Self::High => 3,
            Self::Best => 4,
        }
    }
}

/// What a step is of: a video's picture, a sound or a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A video's picture.
    Video,
    /// A sound.
    Sound,
    /// A picture.
    Picture,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Video, Self::Sound, Self::Picture];
}

/// x264's constant rate factor of each step: the anchors.
pub const X264_RATE_FACTOR: [u32; 5] = [33, 28, 23, 20, 17];

/// x265's constant rate factor of each step at `medium`, at x264's XPSNR:
/// the median, its half (34.5 at Smallest) taken to the better picture.
pub const X265_RATE_FACTOR: [u32; 5] = [34, 29, 24, 20, 17];

/// SVT-AV1's constant rate factor of each step (0 to 63) at preset 8, at
/// x264's XPSNR: the median, its halves (42.5, 18.5) taken to the better
/// picture. The clips spread widely (6 to 21 at Best).
pub const SVT_AV1_RATE_FACTOR: [u32; 5] = [55, 42, 27, 18, 12];

/// The thousandths of a bit per pixel and frame of a recording at a target
/// rate, by codec family, at each step, with a key frame every two
/// seconds: VP9 by libvpx in its real-time mode, and the card's VP9 alike.
/// At Best three of the eight clips stay below the target at 2 bits.
pub const VP9_MILLIBITS: [u32; 5] = [31, 92, 282, 758, 1463];

/// AV1's, by SVT-AV1 at preset 11, and the card's alike. At Best two of
/// the eight clips stay below the target at 2 bits.
pub const AV1_MILLIBITS: [u32; 5] = [35, 106, 332, 745, 1817];

/// H.264's, on the card: x264 at `veryfast` with zero latency measured in
/// its place, since no build machine has a card.
pub const H264_MILLIBITS: [u32; 5] = [48, 99, 211, 426, 861];

/// HEVC's, on the card: H.264's, since x265 took no fewer bits than x264
/// at the same XPSNR from Standard up (unmeasured at a target rate: no
/// build machine has a card, and the Camera records no HEVC).
pub const HEVC_MILLIBITS: [u32; 5] = H264_MILLIBITS;

/// The JPEG quality of each step (0 to 100) by `jpegenc`, fed I420 in
/// JPEG's own colorimetry ([`crate::picture::PictureFormat::caps`]), at
/// SSIMULACRA2's 50, 60, 70, 80 and 90: the camera frames' median, their
/// halves (51.5, 88.5) taken to the better picture; at Best, which few
/// camera frames reach with 4:2:0 at all, the Kodak pictures' median.
pub const JPEG_QUALITY: [u32; 5] = [40, 52, 72, 89, 98];

/// The thousandths of a bit per pixel a JPEG of a camera's picture takes
/// at each step, the median of the measurement's camera frames; at Best
/// the Kodak pictures' at quality 98.
pub const JPEG_MILLIBITS: [u32; 5] = [780, 890, 1320, 2410, 4640];

/// The thousandths of a bit per pixel a PNG of a camera's picture takes at
/// `pngenc`'s default compression, the median of the measurement's camera
/// frames.
pub const PNG_MILLIBITS: u32 = 17_210;

/// AAC's bit rate by FFmpeg's encoder at each step, in bits a second:
/// starting values, measured by nothing and decided by no one --
/// FFmpeg's own default, 128 kilobits, at Standard, and 64, 96, 192 and
/// 256 around it (roadmap M22.213's open points).
pub const AAC_BITRATE: [u32; 5] = [64_000, 96_000, 128_000, 192_000, 256_000];

/// Opus's bit rate at each step, in bits a second: decision 0143's 32, 96
/// and 160 kilobits, and 64 and 128 between them.
pub const OPUS_BITRATE: [u32; 5] = [32_000, 64_000, 96_000, 128_000, 160_000];

/// LAME's variable-rate quality at each step, `V` 0 the best: decision
/// 0143's V7, V4 and V0; V2 halfway between V4 and V0, and V6 the whole
/// level next to the halfway V5.5, on the smaller side, as LAME documents
/// its averages for whole levels only.
pub const MP3_QUALITY: [u32; 5] = [7, 6, 4, 2, 0];

/// The average bit rate of each LAME step, in bits a second, as LAME's own
/// documentation gives it for its V levels.
pub const MP3_BITRATE: [u32; 5] = [100_000, 115_000, 165_000, 190_000, 245_000];

/// Vorbis's quality at each step, in tenths: decision 0143's 0.2, 0.5 and
/// 0.8, and 0.35 and 0.65 between them -- in hundredths, so that a step
/// between two tenths is said exactly.
pub const VORBIS_HUNDREDTHS: [u32; 5] = [20, 35, 50, 65, 80];

/// The nominal bit rate of each Vorbis step for stereo at 44.1 kHz, in
/// bits a second, as libvorbis's tuning gives it for its whole levels --
/// 2, 5 and 8: 96, 160 and 256 kilobits -- and halfway between its
/// neighbours for 3.5 (112 and 128) and 6.5 (192 and 224).
pub const VORBIS_BITRATE: [u32; 5] = [96_000, 120_000, 160_000, 208_000, 256_000];

/// FLAC's compression level, the same at every step: the highest, 8, 5 %
/// smaller than the default at a millisecond of processor time a second of
/// sound (decision 0143, point 3).
pub const FLAC_COMPRESSION: u32 = 8;

#[cfg(test)]
mod tests {
    use super::Step;

    #[test]
    fn a_step_s_place_is_its_place_in_the_list_of_every_step() {
        for (place, step) in Step::ALL.into_iter().enumerate() {
            assert_eq!(step.place(), place);
        }
    }
}
