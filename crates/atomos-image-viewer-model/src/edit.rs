// SPDX-License-Identifier: GPL-3.0-or-later

//! An edit: every change to a photo as a parameter, never as pixels.
//!
//! The parameters are applied in one fixed order, whatever order a person
//! moved them in (the research's §7.3, darktable's and Lightroom's
//! practice): the framing -- orientation, perspective, straightening, crop
//! and size -- then red-eye, noise reduction, white balance and the light,
//! the curves, the colour and its mix, sharpening, and the vignette. An
//! edit is a few hundred bytes, so undo keeps whole states, a draft is a
//! few lines, and the original is the neutral edit, shown for free.
//!
//! Every number is a [`Scalar`] with one word, one range and one neutral
//! value, so that a draft, a check and a slider read the same table.

use std::ops::RangeInclusive;

use crate::curve::{Curve, Point};
use crate::geometry::Orientation;

/// The most red-eye circles an edit holds.
pub const MOST_CIRCLES: usize = 64;

/// The smallest side of a crop, as a fraction of the frame.
pub const SMALLEST_CROP: f32 = 1.0 / 4096.0;

/// The largest side a resize may ask for, in pixels.
pub const LARGEST_SIZE: u32 = 65_535;

/// Why an edit is not one the model renders.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    /// A number outside its range, or not a number.
    #[error("{word} is {value}, outside {start} to {end}")]
    Range {
        /// The parameter's word.
        word: &'static str,
        /// The value.
        value: f32,
        /// The smallest value allowed.
        start: f32,
        /// The largest value allowed.
        end: f32,
    },
    /// A crop that is empty or reaches outside the frame.
    #[error("the crop is not inside the frame")]
    Crop,
    /// A size of nothing, a side larger than [`LARGEST_SIZE`], or more
    /// than [`crate::picture::MOST_PIXELS`] pixels.
    #[error("a size of {width} by {height} pixels is outside the bounds")]
    Size {
        /// The width asked for.
        width: u32,
        /// The height asked for.
        height: u32,
    },
    /// Perspective corners that are no convex quadrilateral inside the
    /// photo.
    #[error("the perspective's corners are not a convex quadrilateral inside the photo")]
    Perspective,
    /// More than [`MOST_CIRCLES`] red-eye circles, or one outside the
    /// photo or of no size.
    #[error("red-eye circle {0} is outside the photo or there are too many")]
    Circle(usize),
}

/// The framing: what part of the photo is shown, which way up, at what
/// size.
#[derive(Debug, Clone, PartialEq)]
pub struct Framing {
    /// The turns and mirroring a person applied, after the file's own
    /// orientation.
    pub orientation: Orientation,
    /// Where the corners of the corrected picture lie in the upright
    /// photo, as fractions of its width and height: top-left, top-right,
    /// bottom-right, bottom-left. The unit square corrects nothing.
    pub perspective: [Point; 4],
    /// The straightening, in degrees, clockwise.
    pub straighten: f32,
    /// The crop of the straightened frame, as fractions of it; `None` is
    /// the largest rectangle of the frame's shape inside the straightened
    /// photo.
    pub crop: Option<Crop>,
    /// The size the crop is resampled to, in pixels; `None` keeps its
    /// own.
    pub size: Option<(u32, u32)>,
}

/// The unit square: no perspective correction.
pub const SQUARE: [Point; 4] = [
    Point { x: 0.0, y: 0.0 },
    Point { x: 1.0, y: 0.0 },
    Point { x: 1.0, y: 1.0 },
    Point { x: 0.0, y: 1.0 },
];

impl Default for Framing {
    fn default() -> Self {
        Self {
            orientation: Orientation::UPRIGHT,
            perspective: SQUARE,
            straighten: 0.0,
            crop: None,
            size: None,
        }
    }
}

/// A crop, as fractions of the straightened frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Crop {
    /// The left edge.
    pub x: f32,
    /// The top edge.
    pub y: f32,
    /// The width.
    pub width: f32,
    /// The height.
    pub height: f32,
}

/// A red-eye correction: a circle on the photo as it was decoded, in
/// fractions of its width (`x`, `radius`) and height (`y`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Circle {
    /// The centre's distance from the left edge.
    pub x: f32,
    /// The centre's distance from the top edge.
    pub y: f32,
    /// The radius, as a fraction of the width.
    pub radius: f32,
}

/// Noise reduction, each 0 (none) to 1.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Noise {
    /// Of the luminance.
    pub luminance: f32,
    /// Of the colour.
    pub colour: f32,
}

/// The light: exposure in stops, the rest -1 to 1.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Light {
    /// The exposure, in stops: one doubles the light.
    pub exposure: f32,
    /// The contrast around the middle grey.
    pub contrast: f32,
    /// The bright tones.
    pub highlights: f32,
    /// The dark tones.
    pub shadows: f32,
    /// The white point.
    pub whites: f32,
    /// The black point.
    pub blacks: f32,
}

/// The white balance, each -1 to 1.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct WhiteBalance {
    /// Blue (negative) to amber (positive).
    pub temperature: f32,
    /// Green (negative) to magenta (positive).
    pub tint: f32,
}

/// The tone curves: one for all three channels, then one each.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Curves {
    /// Of all three channels.
    pub master: Curve,
    /// Of red.
    pub red: Curve,
    /// Of green.
    pub green: Curve,
    /// Of blue.
    pub blue: Curve,
}

/// The colour, each -1 to 1.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Colour {
    /// Every colour's chroma; -1 is grey.
    pub saturation: f32,
    /// The chroma of the dull colours more than the vivid, sparing skin.
    pub vibrance: f32,
}

/// The eight hue bands of the colour mix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Band {
    /// Around `OKLCh` hue 29, sRGB's red.
    Red,
    /// Around 55.
    Orange,
    /// Around 110, sRGB's yellow.
    Yellow,
    /// Around 142, sRGB's green.
    Green,
    /// Around 195, sRGB's cyan.
    Aqua,
    /// Around 264, sRGB's blue.
    Blue,
    /// Around 300.
    Purple,
    /// Around 328, sRGB's magenta.
    Magenta,
}

impl Band {
    /// The bands, in the order of their hues.
    pub const ALL: [Self; 8] = [
        Self::Red,
        Self::Orange,
        Self::Yellow,
        Self::Green,
        Self::Aqua,
        Self::Blue,
        Self::Purple,
        Self::Magenta,
    ];

    /// The band's centre, an `OKLCh` hue in degrees.
    #[must_use]
    pub fn hue(self) -> f32 {
        match self {
            Self::Red => 29.0,
            Self::Orange => 55.0,
            Self::Yellow => 110.0,
            Self::Green => 142.0,
            Self::Aqua => 195.0,
            Self::Blue => 264.0,
            Self::Purple => 300.0,
            Self::Magenta => 328.0,
        }
    }

    /// The band's place in [`Band::ALL`].
    #[must_use]
    pub fn place(self) -> usize {
        self as usize
    }
}

/// What a band of the mix changes, each -1 to 1.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Shift {
    /// The hue, by up to 30 degrees either way.
    pub hue: f32,
    /// The chroma; -1 is grey.
    pub saturation: f32,
    /// The lightness.
    pub luminance: f32,
}

/// Sharpening of the luminance.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sharpening {
    /// The strength, 0 (none) to 2.
    pub amount: f32,
    /// The radius in pixels of the full-size picture, 0.5 to 3.
    pub radius: f32,
}

impl Default for Sharpening {
    fn default() -> Self {
        Self {
            amount: 0.0,
            radius: 1.0,
        }
    }
}

/// The vignette, after the crop.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Vignette {
    /// Darker (negative) or lighter (positive) edges, -1 to 1.
    pub amount: f32,
    /// Where the change begins, from the centre (0) to the corners (1).
    pub midpoint: f32,
    /// From the frame's shape (0) to a circle (1).
    pub roundness: f32,
}

impl Default for Vignette {
    fn default() -> Self {
        Self {
            amount: 0.0,
            midpoint: 0.5,
            roundness: 0.0,
        }
    }
}

/// A photo's edit.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Edit {
    /// The framing.
    pub framing: Framing,
    /// The red-eye corrections.
    pub red_eye: Vec<Circle>,
    /// The noise reduction.
    pub noise: Noise,
    /// The white balance.
    pub white_balance: WhiteBalance,
    /// The light.
    pub light: Light,
    /// The tone curves.
    pub curves: Curves,
    /// The colour.
    pub colour: Colour,
    /// The colour mix, a shift per band in the order of [`Band::ALL`].
    pub mix: [Shift; 8],
    /// The sharpening.
    pub sharpening: Sharpening,
    /// The vignette.
    pub vignette: Vignette,
}

impl Edit {
    /// Whether the edit changes nothing: the original.
    #[must_use]
    pub fn is_neutral(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the edit changes nothing but, at most, the orientation,
    /// which a JPEG keeps losslessly in its metadata.
    #[must_use]
    pub fn changes_the_orientation_at_most(&self) -> bool {
        let mut rest = self.clone();
        rest.framing.orientation = Orientation::UPRIGHT;
        rest.is_neutral()
    }

    /// Whether every parameter after the framing is neutral, so that a
    /// render is the sampled source alone.
    #[must_use]
    pub fn adjusts_nothing(&self) -> bool {
        let mut adjustments = self.clone();
        adjustments.framing = Framing::default();
        adjustments.is_neutral()
    }

    /// The edit as the model renders it, or why not.
    ///
    /// # Errors
    ///
    /// The first parameter out of its bounds.
    pub fn check(&self) -> Result<(), Error> {
        for scalar in Scalar::all() {
            let value = scalar.of(self);
            let range = scalar.range();
            if !range.contains(&value) {
                return Err(Error::Range {
                    word: scalar.word(),
                    value,
                    start: *range.start(),
                    end: *range.end(),
                });
            }
        }
        if let Some(crop) = self.framing.crop {
            let inside = |start: f32, length: f32| {
                (0.0..=1.0).contains(&start)
                    && length >= SMALLEST_CROP
                    && start + length <= 1.0 + f32::EPSILON
            };
            if !inside(crop.x, crop.width) || !inside(crop.y, crop.height) {
                return Err(Error::Crop);
            }
        }
        if let Some((width, height)) = self.framing.size
            && (width == 0
                || height == 0
                || width > LARGEST_SIZE
                || height > LARGEST_SIZE
                || u64::from(width) * u64::from(height) > crate::picture::MOST_PIXELS)
        {
            return Err(Error::Size { width, height });
        }
        if !convex(&self.framing.perspective) {
            return Err(Error::Perspective);
        }
        if self.red_eye.len() > MOST_CIRCLES {
            return Err(Error::Circle(MOST_CIRCLES));
        }
        for (place, circle) in self.red_eye.iter().enumerate() {
            if !(0.0..=1.0).contains(&circle.x)
                || !(0.0..=1.0).contains(&circle.y)
                || !(0.0001..=0.5).contains(&circle.radius)
            {
                return Err(Error::Circle(place));
            }
        }
        Ok(())
    }
}

/// Whether four corners, in order, make a convex quadrilateral inside
/// the unit square, turning the same way at each.
fn convex(corners: &[Point; 4]) -> bool {
    let inside = corners
        .iter()
        .all(|corner| (0.0..=1.0).contains(&corner.x) && (0.0..=1.0).contains(&corner.y));
    let turns: Vec<f32> = (0..4)
        .map(|place| {
            let (first, second, third) = (
                corners[place],
                corners[(place + 1) % 4],
                corners[(place + 2) % 4],
            );
            (second.x - first.x) * (third.y - second.y)
                - (second.y - first.y) * (third.x - second.x)
        })
        .collect();
    inside && (turns.iter().all(|turn| *turn > 1e-6) || turns.iter().all(|turn| *turn < -1e-6))
}

/// What a band's shift changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aspect {
    /// The hue.
    Hue,
    /// The chroma.
    Saturation,
    /// The lightness.
    Luminance,
}

impl Aspect {
    /// The three, in the order a draft writes them.
    pub const ALL: [Self; 3] = [Self::Hue, Self::Saturation, Self::Luminance];
}

/// Every number of an edit: its word, range and neutral value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scalar {
    /// [`Framing::straighten`].
    Straighten,
    /// [`Noise::luminance`].
    NoiseLuminance,
    /// [`Noise::colour`].
    NoiseColour,
    /// [`WhiteBalance::temperature`].
    Temperature,
    /// [`WhiteBalance::tint`].
    Tint,
    /// [`Light::exposure`].
    Exposure,
    /// [`Light::contrast`].
    Contrast,
    /// [`Light::highlights`].
    Highlights,
    /// [`Light::shadows`].
    Shadows,
    /// [`Light::whites`].
    Whites,
    /// [`Light::blacks`].
    Blacks,
    /// [`Colour::saturation`].
    Saturation,
    /// [`Colour::vibrance`].
    Vibrance,
    /// A band's shift in [`Edit::mix`].
    Mix(Band, Aspect),
    /// [`Sharpening::amount`].
    SharpenAmount,
    /// [`Sharpening::radius`].
    SharpenRadius,
    /// [`Vignette::amount`].
    VignetteAmount,
    /// [`Vignette::midpoint`].
    VignetteMidpoint,
    /// [`Vignette::roundness`].
    VignetteRoundness,
}

/// The words of the mix's scalars, band by band and aspect by aspect.
const MIX_WORDS: [[&str; 3]; 8] = [
    ["mix-red-hue", "mix-red-saturation", "mix-red-luminance"],
    [
        "mix-orange-hue",
        "mix-orange-saturation",
        "mix-orange-luminance",
    ],
    [
        "mix-yellow-hue",
        "mix-yellow-saturation",
        "mix-yellow-luminance",
    ],
    [
        "mix-green-hue",
        "mix-green-saturation",
        "mix-green-luminance",
    ],
    ["mix-aqua-hue", "mix-aqua-saturation", "mix-aqua-luminance"],
    ["mix-blue-hue", "mix-blue-saturation", "mix-blue-luminance"],
    [
        "mix-purple-hue",
        "mix-purple-saturation",
        "mix-purple-luminance",
    ],
    [
        "mix-magenta-hue",
        "mix-magenta-saturation",
        "mix-magenta-luminance",
    ],
];

impl Scalar {
    /// Every scalar, in the fixed order of the pipeline.
    #[must_use]
    pub fn all() -> Vec<Self> {
        let mut all = vec![
            Self::Straighten,
            Self::NoiseLuminance,
            Self::NoiseColour,
            Self::Temperature,
            Self::Tint,
            Self::Exposure,
            Self::Contrast,
            Self::Highlights,
            Self::Shadows,
            Self::Whites,
            Self::Blacks,
            Self::Saturation,
            Self::Vibrance,
        ];
        for band in Band::ALL {
            for aspect in Aspect::ALL {
                all.push(Self::Mix(band, aspect));
            }
        }
        all.extend([
            Self::SharpenAmount,
            Self::SharpenRadius,
            Self::VignetteAmount,
            Self::VignetteMidpoint,
            Self::VignetteRoundness,
        ]);
        all
    }

    /// The word a draft writes the scalar with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Straighten => "straighten",
            Self::NoiseLuminance => "noise-luminance",
            Self::NoiseColour => "noise-colour",
            Self::Temperature => "temperature",
            Self::Tint => "tint",
            Self::Exposure => "exposure",
            Self::Contrast => "contrast",
            Self::Highlights => "highlights",
            Self::Shadows => "shadows",
            Self::Whites => "whites",
            Self::Blacks => "blacks",
            Self::Saturation => "saturation",
            Self::Vibrance => "vibrance",
            Self::Mix(band, aspect) => MIX_WORDS[band.place()][aspect as usize],
            Self::SharpenAmount => "sharpen-amount",
            Self::SharpenRadius => "sharpen-radius",
            Self::VignetteAmount => "vignette-amount",
            Self::VignetteMidpoint => "vignette-midpoint",
            Self::VignetteRoundness => "vignette-roundness",
        }
    }

    /// The values the scalar may take.
    #[must_use]
    pub fn range(self) -> RangeInclusive<f32> {
        match self {
            Self::Straighten => -45.0..=45.0,
            Self::Exposure => -5.0..=5.0,
            Self::NoiseLuminance
            | Self::NoiseColour
            | Self::VignetteMidpoint
            | Self::VignetteRoundness => 0.0..=1.0,
            Self::SharpenAmount => 0.0..=2.0,
            Self::SharpenRadius => 0.5..=3.0,
            Self::Temperature
            | Self::Tint
            | Self::Contrast
            | Self::Highlights
            | Self::Shadows
            | Self::Whites
            | Self::Blacks
            | Self::Saturation
            | Self::Vibrance
            | Self::Mix(..)
            | Self::VignetteAmount => -1.0..=1.0,
        }
    }

    /// The value that changes nothing.
    #[must_use]
    pub fn neutral(self) -> f32 {
        self.of(&Edit::default())
    }

    /// The scalar's value in `edit`.
    #[must_use]
    pub fn of(self, edit: &Edit) -> f32 {
        *self.place(&mut edit.clone())
    }

    /// `edit` with the scalar set to `value`.
    ///
    /// # Errors
    ///
    /// [`Error::Range`] for a value outside [`Scalar::range`].
    pub fn set(self, edit: &mut Edit, value: f32) -> Result<(), Error> {
        let range = self.range();
        if !range.contains(&value) {
            return Err(Error::Range {
                word: self.word(),
                value,
                start: *range.start(),
                end: *range.end(),
            });
        }
        *self.place(edit) = value;
        Ok(())
    }

    /// The scalar's field in `edit`.
    fn place(self, edit: &mut Edit) -> &mut f32 {
        match self {
            Self::Straighten => &mut edit.framing.straighten,
            Self::NoiseLuminance => &mut edit.noise.luminance,
            Self::NoiseColour => &mut edit.noise.colour,
            Self::Temperature => &mut edit.white_balance.temperature,
            Self::Tint => &mut edit.white_balance.tint,
            Self::Exposure => &mut edit.light.exposure,
            Self::Contrast => &mut edit.light.contrast,
            Self::Highlights => &mut edit.light.highlights,
            Self::Shadows => &mut edit.light.shadows,
            Self::Whites => &mut edit.light.whites,
            Self::Blacks => &mut edit.light.blacks,
            Self::Saturation => &mut edit.colour.saturation,
            Self::Vibrance => &mut edit.colour.vibrance,
            Self::Mix(band, Aspect::Hue) => &mut edit.mix[band.place()].hue,
            Self::Mix(band, Aspect::Saturation) => &mut edit.mix[band.place()].saturation,
            Self::Mix(band, Aspect::Luminance) => &mut edit.mix[band.place()].luminance,
            Self::SharpenAmount => &mut edit.sharpening.amount,
            Self::SharpenRadius => &mut edit.sharpening.radius,
            Self::VignetteAmount => &mut edit.vignette.amount,
            Self::VignetteMidpoint => &mut edit.vignette.midpoint,
            Self::VignetteRoundness => &mut edit.vignette.roundness,
        }
    }
}

impl WhiteBalance {
    /// The gains of linear red, green and blue: temperature trades red
    /// against blue, tint green against both, and the luminance of grey
    /// stays as it was, so that white balance never changes the exposure.
    #[must_use]
    pub fn gains(self) -> [f32; 3] {
        let red = (0.5 * self.temperature).exp2();
        let blue = (-0.5 * self.temperature).exp2();
        let green = (-0.35 * self.tint).exp2();
        let grey = crate::colour::luminance(red, green, blue);
        [red / grey, green / grey, blue / grey]
    }

    /// The white balance that makes a linear colour grey -- the
    /// eyedropper -- held to the ranges; `None` for a colour with a
    /// channel at or below zero, which no gain makes grey.
    #[must_use]
    pub fn neutralising(red: f32, green: f32, blue: f32) -> Option<Self> {
        let usable = |value: f32| value > 0.0 && value.is_finite();
        if !(usable(red) && usable(green) && usable(blue)) {
            return None;
        }
        // The gains make red, green and blue equal where red over blue is
        // 2^-temperature and red over green 2^-(temperature / 2 + 0.35 tint).
        let temperature = (blue / red).log2();
        let tint = ((green / red).log2() - 0.5 * temperature) / 0.35;
        Some(Self {
            temperature: temperature.clamp(-1.0, 1.0),
            tint: tint.clamp(-1.0, 1.0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Aspect, Band, Circle, Crop, Edit, Error, LARGEST_SIZE, SQUARE, Scalar, WhiteBalance,
    };
    use crate::curve::Point;
    use crate::geometry::Orientation;

    #[test]
    fn the_default_edit_is_neutral_and_checks() {
        let edit = Edit::default();
        assert!(edit.is_neutral());
        assert!(edit.adjusts_nothing());
        assert!(edit.changes_the_orientation_at_most());
        assert_eq!(edit.check(), Ok(()));
    }

    #[test]
    fn every_scalar_has_a_distinct_word_and_a_neutral_value_in_range() {
        let all = Scalar::all();
        let mut words: Vec<&str> = all.iter().map(|scalar| scalar.word()).collect();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), all.len());
        for scalar in all {
            assert!(
                scalar.range().contains(&scalar.neutral()),
                "{}",
                scalar.word()
            );
        }
        assert_eq!(
            Scalar::Mix(Band::Blue, Aspect::Luminance).word(),
            "mix-blue-luminance"
        );
    }

    #[test]
    fn a_scalar_is_set_within_its_range_alone() {
        let mut edit = Edit::default();
        assert_eq!(Scalar::Exposure.set(&mut edit, 1.5), Ok(()));
        assert!((Scalar::Exposure.of(&edit) - 1.5).abs() < f32::EPSILON);
        assert!(Scalar::Exposure.set(&mut edit, 9.0).is_err());
        assert!(
            Scalar::Mix(Band::Red, Aspect::Hue)
                .set(&mut edit, f32::NAN)
                .is_err()
        );
        for aspect in Aspect::ALL {
            assert_eq!(Scalar::Mix(Band::Green, aspect).set(&mut edit, 0.5), Ok(()));
        }
        assert!(!edit.adjusts_nothing());
    }

    #[test]
    fn an_orientation_alone_is_told_apart() {
        let mut edit = Edit::default();
        edit.framing.orientation = Orientation::UPRIGHT.turned_right();
        assert!(edit.changes_the_orientation_at_most());
        assert!(edit.adjusts_nothing());
        edit.light.exposure = 0.5;
        assert!(!edit.changes_the_orientation_at_most());
    }

    #[test]
    fn a_check_names_what_is_out_of_bounds() {
        let mut edit = Edit::default();
        edit.light.contrast = 2.0;
        assert!(matches!(
            edit.check(),
            Err(Error::Range {
                word: "contrast",
                ..
            })
        ));

        let mut edit = Edit::default();
        edit.framing.crop = Some(Crop {
            x: 0.5,
            y: 0.0,
            width: 0.6,
            height: 1.0,
        });
        assert_eq!(edit.check(), Err(Error::Crop));
        edit.framing.crop = Some(Crop {
            x: 0.0,
            y: 0.0,
            width: 0.5,
            height: 0.0,
        });
        assert_eq!(edit.check(), Err(Error::Crop));

        let mut edit = Edit::default();
        edit.framing.size = Some((0, 10));
        assert_eq!(
            edit.check(),
            Err(Error::Size {
                width: 0,
                height: 10
            })
        );
        edit.framing.size = Some((10, 70_000));
        assert!(edit.check().is_err());
        edit.framing.size = Some((LARGEST_SIZE, LARGEST_SIZE));
        assert_eq!(
            edit.check(),
            Err(Error::Size {
                width: LARGEST_SIZE,
                height: LARGEST_SIZE
            })
        );

        let mut edit = Edit::default();
        edit.framing.perspective = [SQUARE[0], SQUARE[2], SQUARE[1], SQUARE[3]];
        assert_eq!(edit.check(), Err(Error::Perspective));
        edit.framing.perspective = [Point { x: -0.1, y: 0.0 }, SQUARE[1], SQUARE[2], SQUARE[3]];
        assert_eq!(edit.check(), Err(Error::Perspective));
        edit.framing.perspective = [SQUARE[3], SQUARE[2], SQUARE[1], SQUARE[0]];
        assert_eq!(edit.check(), Ok(()));

        let mut edit = Edit {
            red_eye: vec![
                Circle {
                    x: 0.5,
                    y: 0.5,
                    radius: 0.0
                };
                1
            ],
            ..Edit::default()
        };
        assert_eq!(edit.check(), Err(Error::Circle(0)));
        edit.red_eye = vec![
            Circle {
                x: 0.5,
                y: 0.5,
                radius: 0.01
            };
            65
        ];
        assert_eq!(edit.check(), Err(Error::Circle(64)));
        edit.red_eye.truncate(2);
        edit.red_eye[1].x = 2.0;
        assert_eq!(edit.check(), Err(Error::Circle(1)));
        edit.red_eye[1].x = 0.2;
        edit.red_eye[1].y = -0.2;
        assert_eq!(edit.check(), Err(Error::Circle(1)));
    }

    #[test]
    fn white_balance_keeps_the_luminance_of_grey() {
        let gains = WhiteBalance {
            temperature: 0.7,
            tint: -0.4,
        }
        .gains();
        assert!((crate::colour::luminance(gains[0], gains[1], gains[2]) - 1.0).abs() < 1e-5);
        assert!(gains[0] > gains[2]);
        let neutral = WhiteBalance::default().gains();
        assert!(neutral.iter().all(|gain| (gain - 1.0).abs() < 1e-6));
    }

    #[test]
    fn the_eyedropper_makes_the_picked_colour_grey() {
        let balance = WhiteBalance::neutralising(0.5, 0.45, 0.4).expect("a colour");
        let gains = balance.gains();
        let picked = [0.5 * gains[0], 0.45 * gains[1], 0.4 * gains[2]];
        assert!((picked[0] - picked[1]).abs() < 1e-4);
        assert!((picked[1] - picked[2]).abs() < 1e-4);
        assert_eq!(WhiteBalance::neutralising(0.0, 0.5, 0.5), None);
        assert_eq!(WhiteBalance::neutralising(f32::INFINITY, 0.5, 0.5), None);
        assert_eq!(WhiteBalance::neutralising(0.5, f32::NAN, 0.5), None);
        let clamped = WhiteBalance::neutralising(0.01, 1.0, 0.9).expect("a colour");
        assert!((clamped.temperature - 1.0).abs() < f32::EPSILON);
    }
}
