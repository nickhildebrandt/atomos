// SPDX-License-Identifier: GPL-3.0-or-later

//! A camera's modes, and the one the viewfinder and every capture use
//! (Aperture's `utils::caps`: `best_mode`, `filter_caps`, `limit_fps` and
//! `recording_bitrate`, `aperture/src/utils.rs:28-189`; its
//! `SUPPORTED_ENCODINGS`, `PREFERRED_FORMATS` and `MAXIMUM_RATE`,
//! `aperture/src/lib.rs:39-42`).
//!
//! A camera offers modes: an encoding -- raw frames or JPEG ones -- a pixel
//! format, a size and the frame rates it streams that size at. The program
//! reads them from the device's caps and hands them here as [`Offer`]s; the
//! model chooses one [`Choice`]: a mode, one rate.
//!
//! Upstream's choice, kept: no rate above thirty frames a second; among
//! sizes, those from 640 by 480 up to 1080 lines and no wider than 16:9,
//! an exact 16:9 first, the largest first; a size outside those bounds
//! only where nothing is inside them; raw frames in the formats I420,
//! `BGRx`, `RGBx`, `xBGR` and `xRGB` before others, so that no decoder runs; and a
//! video's bit rate of a tenth of a bit per pixel.
//!
//! Where the port departs from it (**F**, fixed without asking):
//!
//! - upstream tests for 16:9 with `width == (height as f32 * 16/9) as i32`
//!   (`utils.rs:56-57`), a float truncated, and bounds the width by the
//!   float's ceiling; here both are integer arithmetic, exact for every
//!   size;
//! - upstream's result depends on the order the device lists its modes
//!   in: the first mode wins every tie, and the fallback is the first mode
//!   listed (`utils.rs:49-51`), so a 4K camera that lists 4K before 360p
//!   streams 4K and one that lists them the other way 360p. Here the
//!   choice is a pure function of the set of modes (CONTRIBUTING §5d rule
//!   41): outside the bounds, the height nearest 1080 lines, then the
//!   smaller size; and every tie is broken by the mode itself;
//! - upstream takes a range of rates at its maximum and a list at its
//!   largest rate under thirty (`utils.rs:134-157`) after it chose the
//!   size, and may choose a size the camera streams at five frames a
//!   second over a smaller one at thirty. Here every offered rate is a
//!   candidate, and a fluent rate -- 24 frames a second or more -- comes
//!   before any size: a viewfinder at five frames is no viewfinder;
//! - upstream's bit rate is in kibibits (`/ 1024.0`, `utils.rs:172`) for an
//!   encoder property in kilobits; here it is bits a second, which the
//!   encoder the port uses takes.
//!
//! The person may choose a camera's size and rate in the preferences
//! (roadmap M22.91, the owner's 2026-12-22 "resolution and frame rate, by
//! capability negotiation"): [`sizes`] and [`rates`] list what the camera
//! offers, and [`preferred`] holds the camera to the person's [`Wanted`]
//! where the camera still offers it -- in the format that needs the least
//! conversion -- and to the automatic choice where it does not, so that a
//! choice made for a camera that changed its modes never leaves it dark.

use std::cmp::{Ordering, Reverse};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/// How a mode's frames are encoded (Aperture's `SUPPORTED_ENCODINGS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encoding {
    /// Raw frames, `video/x-raw`.
    Raw,
    /// JPEG frames, `image/jpeg`, decoded before they are shown.
    Jpeg,
}

impl Encoding {
    /// Both encodings.
    pub const ALL: [Self; 2] = [Self::Raw, Self::Jpeg];

    /// Its media type, as `GStreamer`'s caps name it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Raw => "video/x-raw",
            Self::Jpeg => "image/jpeg",
        }
    }
}

/// A media type that is no encoding a mode is chosen from.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{written} is no encoding a camera's mode is chosen from: only video/x-raw and image/jpeg are"
)]
pub struct Error {
    /// The media type as it was written.
    pub written: String,
}

impl FromStr for Encoding {
    type Err = Error;

    fn from_str(written: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|encoding| encoding.word() == written)
            .ok_or_else(|| Error {
                written: written.to_owned(),
            })
    }
}

/// A frame rate, frames per `denominator` seconds, compared by its value:
/// `60/2` is `30/1`.
///
/// The program makes a rate only through [`Rate::new`], which refuses a
/// zero; a variable rate, which `GStreamer` writes `0/1`, is none.
#[derive(Debug, Clone, Copy)]
pub struct Rate {
    /// The frames.
    pub numerator: u32,
    /// The seconds they take.
    pub denominator: u32,
}

impl Rate {
    /// `numerator` frames in `denominator` seconds; nothing where either
    /// is zero.
    #[must_use]
    pub const fn new(numerator: u32, denominator: u32) -> Option<Self> {
        if numerator == 0 || denominator == 0 {
            None
        } else {
            Some(Self {
                numerator,
                denominator,
            })
        }
    }

    /// The frames in `seconds` seconds, rounded up; nothing where the
    /// rate's denominator is zero.
    #[must_use]
    pub fn frames_in(self, seconds: u32) -> Option<u64> {
        let frames = u64::from(self.numerator) * u64::from(seconds);
        frames
            .checked_div(u64::from(self.denominator))
            .map(|whole| {
                if frames % u64::from(self.denominator) == 0 {
                    whole
                } else {
                    whole + 1
                }
            })
    }

    /// The fraction in lowest terms: the same for every spelling of one
    /// value, which the hash is taken of.
    fn reduced(self) -> (u32, u32) {
        let divisor = greatest_common_divisor(self.numerator, self.denominator);
        self.numerator
            .checked_div(divisor)
            .zip(self.denominator.checked_div(divisor))
            .unwrap_or_default()
    }
}

/// Euclid's greatest common divisor; zero only for two zeros.
const fn greatest_common_divisor(mut first: u32, mut second: u32) -> u32 {
    while second != 0 {
        let rest = first % second;
        first = second;
        second = rest;
    }
    first
}

impl PartialEq for Rate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Rate {}

impl PartialOrd for Rate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Rate {
    /// By value: `a/b` against `c/d` as `a*d` against `c*b`, exact in 64
    /// bits.
    fn cmp(&self, other: &Self) -> Ordering {
        (u64::from(self.numerator) * u64::from(other.denominator))
            .cmp(&(u64::from(other.numerator) * u64::from(self.denominator)))
    }
}

impl Hash for Rate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.reduced().hash(state);
    }
}

impl fmt::Display for Rate {
    /// As `GStreamer` writes a fraction: `30/1`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.numerator, self.denominator)
    }
}

/// The highest rate the viewfinder and a capture take: thirty frames a
/// second (Aperture's `MAXIMUM_RATE`).
pub const MAXIMUM_RATE: Rate = Rate {
    numerator: 30,
    denominator: 1,
};

/// The lowest rate that is fluent: a mode at it or above comes before any
/// that is not, whatever their sizes.
pub const FLUENT_RATE: Rate = Rate {
    numerator: 24,
    denominator: 1,
};

/// The raw pixel formats taken first, in order (Aperture's
/// `PREFERRED_FORMATS`): the ones the viewfinder's sink and the encoders
/// take without a conversion.
pub const PREFERRED_FORMATS: [&str; 5] = ["I420", "BGRx", "RGBx", "xBGR", "xRGB"];

/// One mode a camera offers: one encoding, format and size, at every rate
/// it lists for them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Offer {
    /// How its frames are encoded.
    pub encoding: Encoding,
    /// The pixel format its caps name -- a raw mode's, such as `YUY2`; a
    /// JPEG mode names one only rarely -- or nothing.
    pub format: Option<String>,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// The rates it streams at.
    pub rates: Vec<Rate>,
}

/// The mode chosen: one offer at one of its rates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Choice {
    /// How its frames are encoded.
    pub encoding: Encoding,
    /// Its pixel format, as the offer named it.
    pub format: Option<String>,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Its rate.
    pub rate: Rate,
}

/// Where a size stands against the bounds upstream prefers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Below 640 by 480, above 1080 lines or wider than 16:9.
    Outside,
    /// Inside the bounds.
    Inside,
    /// Inside the bounds and exactly 16:9.
    Wide,
}

/// The fit of a size (`utils.rs:44-60`).
fn fit(width: u32, height: u32) -> Fit {
    let widest = (u64::from(height) * 16).div_ceil(9);
    let inside = (480..=1080).contains(&height) && width >= 640 && u64::from(width) <= widest;
    if !inside {
        Fit::Outside
    } else if u64::from(width) * 9 == u64::from(height) * 16 {
        Fit::Wide
    } else {
        Fit::Inside
    }
}

/// The place of a mode's encoding and format, the first taken first:
/// a preferred raw format by its place in [`PREFERRED_FORMATS`], another
/// raw format by its word, JPEG last.
fn format_rank(encoding: Encoding, format: Option<&str>) -> (u8, usize, String) {
    let word = format.unwrap_or_default().to_owned();
    match encoding {
        Encoding::Raw => PREFERRED_FORMATS
            .iter()
            .position(|preferred| Some(*preferred) == format)
            .map_or((1, 0, word), |place| (0, place, String::new())),
        Encoding::Jpeg => (2, 0, word),
    }
}

/// The key a candidate is ordered by, the best the least.
type Key = (
    Reverse<bool>,
    Reverse<Fit>,
    (u64, u64),
    Reverse<Rate>,
    (u8, usize, String),
    u32,
    u32,
);

/// The order of a candidate: fluent first, then its fit, its size, its
/// rate and its format, and the size itself last.
fn key(offer: &Offer, rate: Rate) -> Key {
    let fitting = fit(offer.width, offer.height);
    let area = u64::from(offer.width) * u64::from(offer.height);
    let size = if fitting == Fit::Outside {
        (u64::from(offer.height.abs_diff(1080)), area)
    } else {
        (u64::MAX - area, 0)
    };
    (
        Reverse(rate >= FLUENT_RATE),
        Reverse(fitting),
        size,
        Reverse(rate),
        format_rank(offer.encoding, offer.format.as_deref()),
        offer.width,
        offer.height,
    )
}

/// The mode the viewfinder and every capture use, among `offers`; nothing
/// where no offer has a rate of at most [`MAXIMUM_RATE`].
///
/// The same set of offers gives the same choice in every order.
#[must_use]
pub fn chosen(offers: &[Offer]) -> Option<Choice> {
    offers
        .iter()
        .flat_map(|offer| {
            offer
                .rates
                .iter()
                .filter(|rate| rate.numerator != 0 && rate.denominator != 0)
                .filter(|rate| **rate <= MAXIMUM_RATE)
                .map(move |rate| (key(offer, *rate), offer, *rate))
        })
        .min_by(|first, second| first.0.cmp(&second.0))
        .map(|(_, offer, rate)| Choice {
            encoding: offer.encoding,
            format: offer.format.clone(),
            width: offer.width,
            height: offer.height,
            rate,
        })
}

/// The bit rate a video of `choice` is encoded at, in bits a second: a
/// tenth of a bit per pixel of every frame (upstream's
/// `recording_bitrate`, `utils.rs:159-174`), rounded, at most
/// [`u32::MAX`]; zero for a rate of zero seconds.
#[must_use]
pub fn bitrate(choice: &Choice) -> u32 {
    let pixels = u128::from(choice.width) * u128::from(choice.height);
    let tenths = pixels * u128::from(choice.rate.numerator);
    let per = u128::from(choice.rate.denominator) * 10;
    match tenths.checked_div(per) {
        None => 0,
        Some(whole) => {
            let rounded = if (tenths % per) * 2 >= per {
                whole + 1
            } else {
                whole
            };
            u32::try_from(rounded).unwrap_or(u32::MAX)
        }
    }
}

/// A size and rate a person chose for a camera.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Wanted {
    /// The width in pixels.
    pub width: u32,
    /// The height in pixels.
    pub height: u32,
    /// The rate.
    pub rate: Rate,
}

/// The rates of `offer` a camera streams at: every one that is no zero.
fn valid_rates(offer: &Offer) -> impl Iterator<Item = Rate> + '_ {
    offer
        .rates
        .iter()
        .copied()
        .filter(|rate| rate.numerator != 0 && rate.denominator != 0)
}

/// The sizes `offers` offer at any rate, each once: the largest first, a
/// tie by the wider.
#[must_use]
pub fn sizes(offers: &[Offer]) -> Vec<(u32, u32)> {
    let mut found: Vec<(u32, u32)> = offers
        .iter()
        .filter(|offer| valid_rates(offer).next().is_some())
        .map(|offer| (offer.width, offer.height))
        .collect();
    found.sort_by_key(|&(width, height)| {
        Reverse((u64::from(width) * u64::from(height), width, height))
    });
    found.dedup();
    found
}

/// The rates `offers` offer at `width` by `height`, each once: the fastest
/// first.
#[must_use]
pub fn rates(offers: &[Offer], width: u32, height: u32) -> Vec<Rate> {
    let mut found: Vec<Rate> = offers
        .iter()
        .filter(|offer| (offer.width, offer.height) == (width, height))
        .flat_map(valid_rates)
        .collect();
    found.sort_by_key(|rate| Reverse(*rate));
    found.dedup();
    found
}

/// The mode the viewfinder and every capture use where the person wants
/// `wanted`: among the offers of its size at its rate, the format taken
/// first (raw before JPEG, a preferred raw format before another); the
/// automatic choice ([`chosen`]) where nothing is wanted or the camera no
/// longer offers it.
#[must_use]
pub fn preferred(offers: &[Offer], wanted: Option<&Wanted>) -> Option<Choice> {
    let Some(wanted) = wanted else {
        return chosen(offers);
    };
    offers
        .iter()
        .filter(|offer| (offer.width, offer.height) == (wanted.width, wanted.height))
        .filter(|offer| valid_rates(offer).any(|rate| rate == wanted.rate))
        .min_by_key(|offer| format_rank(offer.encoding, offer.format.as_deref()))
        .map(|offer| Choice {
            encoding: offer.encoding,
            format: offer.format.clone(),
            width: offer.width,
            height: offer.height,
            rate: wanted.rate,
        })
        .or_else(|| chosen(offers))
}
