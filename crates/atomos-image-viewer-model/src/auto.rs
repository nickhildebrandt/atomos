// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The automatic correction: a white balance and a light measured on the
//! photo, which [`crate::edit::Adjustments::auto`]'s strength adds to the
//! sliders' (the research's §3.1: "exposure, whites, blacks, highlights
//! from histogram percentiles; white balance from grey-world on
//! non-clipped pixels; strength scales the change").
//!
//! **White balance.** Plain grey-world -- the mean colour of the photo
//! taken for grey -- turns a meadow magenta and a sunset blue, because the
//! mean of such a photo is not grey. The suggestion therefore averages
//! only the pixels that are nearly grey, after Huo, Chang, Wang and Wei
//! ("Robust automatic white balance algorithm using gray color points in
//! images", IEEE Trans. Consumer Electronics 52(2), 2006): a pixel counts
//! if its chroma is small against its lightness once the balance found so
//! far is applied, and the balance is found again from the pixels that
//! count, four times, the bound tightening each time ([`GREY_BOUNDS`]) --
//! so a colour cast is followed to the greys it moved, and the meadow's
//! greens never count. Unlike Huo's hard bound, a pixel near the bound
//! counts in part ([`BOUND_WIDTH`]), so the suggestion moves smoothly with
//! the photo: a pixel crossing the bound by a rounding error, as one does
//! when the photo is merely dimmed, cannot swing the balance. Clipped and
//! near-black pixels never count, as their colour is not the light's.
//! Where too few pixels count ([`FEWEST_GREYS`]), the balance found so far
//! stays; where none ever did, there is none.
//!
//! **Light.** The luminance after that balance gives the rest:
//! - the exposure brings the photo's key -- its luminance's geometric mean
//!   (Reinhard, Stark, Shirley and Ferwerda, "Photographic tone
//!   reproduction for digital images", SIGGRAPH 2002) -- to middle grey,
//!   by at most [`LARGEST_EXPOSURE`] stops, and never brightens the
//!   brightest per cent past white;
//! - the whites put the 99.5th percentile, encoded, on white, and the
//!   blacks the 0.5th on black, as a levels tool's automatic setting does,
//!   the blacks only ever deepened;
//! - the highlights are lowered until the 90th percentile, after those,
//!   lies at [`HIGHLIGHTS_HELD`] or below: no more than a tenth of the
//!   photo in the top tenth of its tones, as an even histogram has.
//!
//! The suggestion is a pure function of the pixels, so the same photo
//! and framing always give the same correction, and a draft with
//! `auto 0.6` renders the same pixels whenever it is read.

use atomos_statistics::{Level, Refused, Sample};

use crate::colour::{self, Oklab};
use crate::edit::{Light, WhiteBalance};

/// What the automatic correction suggests: changes to the sliders, each
/// to be added at the correction's strength.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Suggestion {
    /// The white balance's change.
    pub white_balance: WhiteBalance,
    /// The light's change.
    pub light: Light,
}

/// The least alpha of a pixel that counts.
const OPAQUE: f32 = 0.5;

/// The linear value at and above which a channel counts as clipped.
const CLIPPED: f32 = 0.95;

/// The luminance below which a pixel is too dark for its colour to say
/// anything of the light.
const DARK: f32 = 0.005;

/// The bounds of chroma over lightness, in `OKLab`, under which a pixel
/// counts as nearly grey, one a round.
pub const GREY_BOUNDS: [f32; 4] = [0.2, 0.12, 0.08, 0.05];

/// The width of the band about a bound in which a pixel counts in part,
/// as a fraction of the bound: from fully at 0.8 of it to not at all at
/// 1.2, linearly.
pub const BOUND_WIDTH: f32 = 0.4;

/// The fewest nearly grey pixels a round needs, as a fraction of those
/// whose colour counts: below it the round's balance would be a guess.
pub const FEWEST_GREYS: f32 = 0.005;

/// The luminance of middle grey, the key the exposure aims at.
const MIDDLE_GREY: f32 = 0.18;

/// The most stops the exposure suggests either way.
pub const LARGEST_EXPOSURE: f32 = 3.0;

/// Where the highlights hold the 90th percentile, encoded and stretched
/// to the white and black points.
pub const HIGHLIGHTS_HELD: f32 = 0.9;

/// The suggestion for a photo's pixels: its linear, not premultiplied
/// `red`, `green` and `blue`, and its `alpha`, plane by plane. Pixels
/// under half opaque are left out; a photo with none left gets the
/// neutral suggestion.
#[must_use]
pub fn suggested(red: &[f32], green: &[f32], blue: &[f32], alpha: &[f32]) -> Suggestion {
    let pixels: Vec<[f32; 3]> = red
        .iter()
        .zip(green)
        .zip(blue)
        .zip(alpha)
        .filter(|(_, alpha)| **alpha >= OPAQUE)
        .map(|(((red, green), blue), _)| [*red, *green, *blue])
        .collect();
    if pixels.is_empty() {
        return Suggestion::default();
    }
    let white_balance = balanced(&pixels);
    Suggestion {
        white_balance,
        light: lit(&pixels, white_balance.gains()),
    }
}

/// The white balance that makes the nearly grey pixels of `pixels` grey.
fn balanced(pixels: &[[f32; 3]]) -> WhiteBalance {
    let usable: Vec<[f32; 3]> = pixels
        .iter()
        .filter(|[red, green, blue]| {
            red.max(*green).max(*blue) < CLIPPED && colour::luminance(*red, *green, *blue) > DARK
        })
        .copied()
        .collect();
    #[expect(clippy::cast_precision_loss, reason = "a count of pixels, as a share")]
    let fewest = (FEWEST_GREYS * usable.len() as f32).max(1.0);
    let mut balance = WhiteBalance::default();
    for bound in GREY_BOUNDS {
        let gains = balance.gains();
        let mut sum = [0.0_f64; 3];
        let mut count = 0.0_f64;
        for pixel in &usable {
            let lab = Oklab::of(
                pixel[0] * gains[0],
                pixel[1] * gains[1],
                pixel[2] * gains[2],
            );
            let weight = f64::from(
                ((bound * lab.l - lab.chroma()) / (BOUND_WIDTH * bound * lab.l) + 0.5)
                    .clamp(0.0, 1.0),
            );
            for (sum, value) in sum.iter_mut().zip(pixel) {
                *sum += weight * f64::from(*value);
            }
            count += weight;
        }
        if count < f64::from(fewest) {
            break;
        }
        // A mean of 0 to 1 is held by an `f32`.
        #[expect(clippy::cast_possible_truncation, reason = "a mean of 0 to 1")]
        let mean = sum.map(|sum| (sum / count) as f32);
        match WhiteBalance::neutralising(mean[0], mean[1], mean[2]) {
            Some(found) => balance = found,
            None => break,
        }
    }
    balance
}

/// The light suggested for `pixels` under the white balance's `gains`:
/// the neutral light where a tone of theirs is no finite number, which no
/// percentile reads.
fn lit(pixels: &[[f32; 3]], gains: [f32; 3]) -> Light {
    toned(pixels, gains).unwrap_or_default()
}

/// The quantile of `tones` at `level`, Hyndman and Fan's eighth by
/// selection ([`Sample::quantile_of_unordered`]), the tones reordered on the
/// way, as an `f32`.
fn percentile(tones: &mut [f64], level: Level) -> Result<f32, Refused> {
    let tone = Sample::quantile_of_unordered(tones, level)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a tone of `f32` luminances, which an `f32` holds to its precision"
    )]
    let tone = tone as f32;
    Ok(tone)
}

/// The light [`lit`] suggests, or why a percentile of the tones was
/// refused.
fn toned(pixels: &[[f32; 3]], gains: [f32; 3]) -> Result<Light, Refused> {
    let luminances: Vec<f32> = pixels
        .iter()
        .map(|[red, green, blue]| {
            colour::luminance(red * gains[0], green * gains[1], blue * gains[2]).max(0.0)
        })
        .collect();
    #[expect(clippy::cast_precision_loss, reason = "a count of pixels")]
    let count = luminances.len() as f64;
    let key = (luminances
        .iter()
        .map(|luminance| f64::from(luminance.max(1e-4)).ln())
        .sum::<f64>()
        / count)
        .exp();
    #[expect(clippy::cast_possible_truncation, reason = "a key of 1e-4 to 1")]
    let mut exposure = (MIDDLE_GREY / key as f32).log2();
    if exposure > 0.0 {
        // Brightening stops where the brightest per cent reaches white.
        let mut tones: Vec<f64> = luminances.iter().copied().map(f64::from).collect();
        let brightest = percentile(&mut tones, Level::percent::<99>())?;
        exposure = exposure.min((1.0 / brightest).log2().max(0.0));
    }
    let exposure = exposure.clamp(-LARGEST_EXPOSURE, LARGEST_EXPOSURE);
    let gain = exposure.exp2();
    let mut encoded: Vec<f64> = luminances
        .iter()
        .map(|luminance| f64::from(colour::encoded(luminance * gain)))
        .collect();
    let high = percentile(&mut encoded, Level::per_mille::<995>())?;
    let low = percentile(&mut encoded, Level::per_mille::<5>())?;
    let bright = percentile(&mut encoded, Level::percent::<90>())?;
    // The tone's white is 1 - whites / 4 and its black -blacks / 10.
    let whites = ((1.0 - high) / 0.25).clamp(-1.0, 1.0);
    let blacks = (-low / 0.1).clamp(-1.0, 0.0);
    let (white, black) = (1.0 - 0.25 * whites, -0.1 * blacks);
    let value = ((bright - black) / (white - black)).clamp(0.0, 1.0);
    // The highlights' bump adds 0.81 h v^2 (1 - v) to a value v.
    let bump = 0.81 * value * value * (1.0 - value);
    // At a value of 1 the bump is 0, and the quotient's negative infinity
    // is held to -1.
    let highlights = if value <= HIGHLIGHTS_HELD {
        0.0
    } else {
        ((HIGHLIGHTS_HELD - value) / bump).clamp(-1.0, 0.0)
    };
    Ok(Light {
        exposure,
        highlights,
        whites,
        blacks,
        ..Light::default()
    })
}

#[cfg(test)]
mod tests {
    use super::{GREY_BOUNDS, LARGEST_EXPOSURE, Suggestion, balanced, lit, suggested};
    use crate::colour::{decoded, encoded};
    use crate::edit::{Light, WhiteBalance};

    /// Planes of `pixels`, all opaque.
    fn planes(pixels: &[[f32; 3]]) -> Suggestion {
        let channel = |place: usize| pixels.iter().map(|pixel| pixel[place]).collect::<Vec<_>>();
        suggested(
            &channel(0),
            &channel(1),
            &channel(2),
            &vec![1.0; pixels.len()],
        )
    }

    /// A scene of greys from dark to light, and a few colours, each
    /// multiplied by `cast`.
    fn scene(cast: [f32; 3]) -> Vec<[f32; 3]> {
        let mut pixels = Vec::new();
        for step in 1..=40_u16 {
            let grey = decoded(f32::from(step) / 44.0);
            pixels.push([grey, grey, grey]);
        }
        for colour in [[0.6, 0.1, 0.05], [0.05, 0.4, 0.1], [0.1, 0.1, 0.5]] {
            pixels.extend(std::iter::repeat_n(colour, 4));
        }
        pixels
            .into_iter()
            .map(|pixel| [pixel[0] * cast[0], pixel[1] * cast[1], pixel[2] * cast[2]])
            .collect()
    }

    #[test]
    fn a_grey_scene_under_a_coloured_light_is_made_grey() {
        for cast in [
            [1.25, 1.0, 0.75],
            [0.8, 1.0, 1.3],
            [1.0, 1.2, 1.0],
            [1.1, 0.85, 1.05],
        ] {
            let balance = balanced(&scene(cast));
            let gains = balance.gains();
            let corrected = [gains[0] * cast[0], gains[1] * cast[1], gains[2] * cast[2]];
            for channel in [0, 2] {
                assert!(
                    (corrected[channel] / corrected[1] - 1.0).abs() < 0.02,
                    "{cast:?}: {corrected:?}"
                );
            }
        }
    }

    #[test]
    fn a_meadow_with_a_little_grey_is_left_as_it_is_where_grey_world_is_not() {
        let mut pixels = vec![[0.08, 0.3, 0.05]; 900];
        pixels.extend(vec![[0.12, 0.35, 0.1]; 400]);
        for step in 1..=20_u16 {
            let grey = decoded(f32::from(step) / 24.0);
            pixels.extend(std::iter::repeat_n([grey, grey, grey], 2));
        }
        let balance = balanced(&pixels);
        assert!(
            balance.temperature.abs() < 0.02 && balance.tint.abs() < 0.02,
            "{balance:?}"
        );
        // The mean of the meadow taken for grey would have turned it hard
        // towards magenta.
        let count = 1340.0;
        let mean = pixels.iter().fold([0.0; 3], |sum, pixel| {
            [
                sum[0] + pixel[0] / count,
                sum[1] + pixel[1] / count,
                sum[2] + pixel[2] / count,
            ]
        });
        let grey_world = WhiteBalance::neutralising(mean[0], mean[1], mean[2]).expect("a mean");
        assert!(grey_world.tint > 0.5, "{grey_world:?}");
    }

    #[test]
    fn a_scene_without_grey_keeps_the_balance_found_before_its_greys_ran_out() {
        // Vivid colours only: not one pixel is nearly grey at the first
        // bound, so nothing is changed.
        let vivid = [[0.6, 0.05, 0.05], [0.05, 0.5, 0.05], [0.05, 0.05, 0.6]].repeat(50);
        assert_eq!(balanced(&vivid), WhiteBalance::default());
        // Clipped and black pixels never count.
        assert_eq!(
            balanced(&[[1.0, 1.0, 0.98], [0.001, 0.002, 0.0]]),
            WhiteBalance::default()
        );
        assert!(GREY_BOUNDS.windows(2).all(|pair| pair[1] < pair[0]));
        // Greys whose blue rings below zero, as a sharp resampling leaves
        // it: no gain makes their mean grey, and nothing is changed.
        assert_eq!(
            balanced(&[[0.3, 0.3, -0.001], [0.4, 0.4, -0.002]].repeat(10)),
            WhiteBalance::default()
        );
    }

    #[test]
    fn a_photo_four_times_too_dark_is_brightened_by_two_stops() {
        let grey = |luminance: f32| [luminance; 3];
        let normal: Vec<[f32; 3]> = (1..=50_u16)
            .map(|step| grey(f32::from(step) / 100.0))
            .collect();
        let dark: Vec<[f32; 3]> = normal
            .iter()
            .map(|pixel| pixel.map(|value| value / 4.0))
            .collect();
        let neutral = WhiteBalance::default().gains();
        let (normal, dark) = (lit(&normal, neutral), lit(&dark, neutral));
        assert!(
            (dark.exposure - normal.exposure - 2.0).abs() < 1e-3,
            "{normal:?} {dark:?}"
        );
    }

    #[test]
    fn brightening_stops_where_the_brightest_reach_white() {
        // A dark room with a lamp in two per cent of it.
        let mut pixels = vec![[0.01_f32; 3]; 98];
        pixels.extend([[0.9; 3], [0.9; 3]]);
        let light = lit(&pixels, WhiteBalance::default().gains());
        assert!(
            (light.exposure - (1.0_f32 / 0.9).log2()).abs() < 1e-3,
            "{light:?}"
        );
        // A black photo is not brightened past the largest exposure.
        let black = lit(&[[0.0; 3]; 10], WhiteBalance::default().gains());
        assert!(black.exposure <= LARGEST_EXPOSURE);
    }

    #[test]
    fn the_whites_and_blacks_stretch_the_photo_to_both_ends() {
        // Luminances from encoded 0.2 to 0.7.
        let pixels: Vec<[f32; 3]> = (0..=100_u16)
            .map(|step| [decoded(0.2 + 0.5 * f32::from(step) / 100.0); 3])
            .collect();
        let light = lit(&pixels, WhiteBalance::default().gains());
        let gain = light.exposure.exp2();
        let high = encoded(decoded(0.7) * gain);
        assert!(
            (light.whites - ((1.0 - high) / 0.25).clamp(-1.0, 1.0)).abs() < 0.02,
            "{light:?}"
        );
        // Its darkest lie past the deepest black point.
        assert!((light.blacks + 1.0).abs() < f32::EPSILON, "{light:?}");
        assert!((-1.0..=0.0).contains(&light.highlights));
    }

    #[test]
    fn a_photo_with_a_bright_sky_has_its_highlights_lowered() {
        // Seven tenths of it from 0.03 to 0.25 and a sky from 0.6 to 0.95.
        let mut pixels: Vec<[f32; 3]> = (0..70_u16)
            .map(|step| [0.03 * (0.25_f32 / 0.03).powf(f32::from(step) / 69.0); 3])
            .collect();
        pixels.extend((0..30_u16).map(|step| [0.6 + 0.35 * f32::from(step) / 29.0; 3]));
        let light = lit(&pixels, WhiteBalance::default().gains());
        assert!(light.highlights < -0.5, "{light:?}");
        // A fifth of it one bright value, which the exposure takes to
        // white: the top tenth is all at white, the most the highlights do.
        let mut clipped: Vec<[f32; 3]> = (0..80_u16)
            .map(|step| [0.02 * 10.0_f32.powf(f32::from(step) / 79.0); 3])
            .collect();
        clipped.extend(vec![[0.9_f32; 3]; 20]);
        let light = lit(&clipped, WhiteBalance::default().gains());
        assert!((light.highlights + 1.0).abs() < f32::EPSILON, "{light:?}");
        // A photo of the middle tones alone keeps its highlights.
        let middle: Vec<[f32; 3]> = (0..=100_u16)
            .map(|step| [decoded(0.3 + 0.4 * f32::from(step) / 100.0); 3])
            .collect();
        let light = lit(&middle, WhiteBalance::default().gains());
        assert!(light.highlights.abs() < f32::EPSILON, "{light:?}");
    }

    #[test]
    fn a_photo_with_a_tone_of_no_finite_number_keeps_the_neutral_light() {
        let mut pixels = vec![[0.01_f32; 3]; 99];
        pixels.push([f32::INFINITY; 3]);
        assert_eq!(
            lit(&pixels, WhiteBalance::default().gains()),
            Light::default()
        );
    }

    #[test]
    fn a_transparent_photo_suggests_nothing() {
        assert_eq!(
            suggested(&[0.5], &[0.2], &[0.1], &[0.2]),
            Suggestion::default()
        );
        let suggestion = planes(&scene([1.0, 1.0, 1.0]));
        assert!(suggestion.white_balance.temperature.abs() < 0.02);
        assert_ne!(suggestion.light, Light::default());
    }
}
