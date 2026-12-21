// SPDX-License-Identifier: GPL-3.0-or-later

//! Step 4: saturation, vibrance and the colour mix, in `OKLCh`.
//!
//! `OKLab`'s lightness, chroma and hue are perceptually even (Ottosson,
//! 2020), so a change of chroma keeps the lightness a person sees and a
//! hue keeps its name, which a change in HSV or in linear RGB does not.
//! The mix's eight bands are centred on hues and weighted by a smooth step
//! between neighbours, so that the weights of every hue sum to one and a
//! slider of one band fades into the next without a seam.

use super::Planes;
use crate::colour::Oklab;
use crate::edit::{Band, Colour, Shift};

/// The most a band's hue turns, in degrees.
const LARGEST_TURN: f32 = 30.0;

/// The chroma at and above which a colour counts as vivid to vibrance.
const VIVID: f32 = 0.25;

/// The chroma below which a colour is greyish to the mix's lightness.
const GREYISH: f32 = 0.1;

/// The weights of the eight bands at `hue`, in degrees: two neighbours
/// share it, by a smooth step of where it lies between their centres.
#[must_use]
pub(super) fn weights(hue: f32) -> [f32; 8] {
    let hue = hue.rem_euclid(360.0);
    let mut weights = [0.0; 8];
    for place in 0..8 {
        let start = Band::ALL[place].hue();
        let next = (place + 1) % 8;
        let mut end = Band::ALL[next].hue();
        if end <= start {
            end += 360.0;
        }
        let mut position = hue;
        if position < start {
            position += 360.0;
        }
        if position < end {
            let fraction = (position - start) / (end - start);
            let step = fraction * fraction * (3.0 - 2.0 * fraction);
            weights[place] = 1.0 - step;
            weights[next] = step;
            break;
        }
    }
    weights
}

/// What the hue decides, at one hue: the turn of `a` and `b` as its
/// cosine and sine, the factor of the chroma, the lightness added to a
/// colourful pixel, and how much of the vibrance reaches it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct AtHue {
    cosine: f32,
    sine: f32,
    chroma: f32,
    lightness: f32,
    vibrance: f32,
}

/// The steps of the hue table a degree.
const STEPS_A_DEGREE: f32 = 10.0;

/// The hue table: [`AtHue`] at every tenth of a degree from 0 to 360,
/// both ends included, so that a pixel's values are read between two
/// entries rather than summed over the bands, raised to a power and
/// turned for every pixel. Between neighbours a tenth of a degree apart
/// the smooth step and the bell of [`skin`] are straight within a few
/// millionths.
fn table(colour: Colour, mix: &[Shift; 8]) -> Vec<AtHue> {
    (0..=3600_u16)
        .map(|step| {
            let hue = f32::from(step) / STEPS_A_DEGREE;
            let shift =
                weights(hue)
                    .iter()
                    .zip(mix)
                    .fold(Shift::default(), |total, (weight, shift)| Shift {
                        hue: total.hue + weight * shift.hue,
                        saturation: total.saturation + weight * shift.saturation,
                        luminance: total.luminance + weight * shift.luminance,
                    });
            let (sine, cosine) = (shift.hue * LARGEST_TURN).to_radians().sin_cos();
            AtHue {
                cosine,
                sine,
                chroma: 1.0 + shift.saturation,
                lightness: 0.2 * shift.luminance,
                vibrance: colour.vibrance * skin(hue, colour.vibrance),
            }
        })
        .collect()
}

/// The table's values at `hue`, 0 to 360, between its two nearest
/// entries.
fn at(table: &[AtHue], hue: f32) -> AtHue {
    let position = hue * STEPS_A_DEGREE;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a hue of 0 to 360, ten steps a degree, below the table's last entry"
    )]
    let below = (position as usize).min(table.len() - 2);
    #[expect(clippy::cast_precision_loss, reason = "an entry's number below 3601")]
    let fraction = position - below as f32;
    let (low, high) = (table[below], table[below + 1]);
    let between = |low: f32, high: f32| low + (high - low) * fraction;
    AtHue {
        cosine: between(low.cosine, high.cosine),
        sine: between(low.sine, high.sine),
        chroma: between(low.chroma, high.chroma),
        lightness: between(low.lightness, high.lightness),
        vibrance: between(low.vibrance, high.vibrance),
    }
}

/// `planes` with `colour` and `mix` applied.
pub(super) fn apply(planes: &mut Planes, colour: Colour, mix: &[Shift; 8]) {
    if colour == Colour::default() && mix.iter().all(|shift| *shift == Shift::default()) {
        return;
    }
    let saturation = 1.0 + colour.saturation;
    // The hue is needed only by vibrance, which spares skin, and by the
    // mix's bands; saturation alone scales the chroma, whatever its hue.
    let hued = colour.vibrance != 0.0 || mix.iter().any(|shift| *shift != Shift::default());
    let table = if hued { table(colour, mix) } else { Vec::new() };
    for ((red, green), blue) in planes
        .red
        .iter_mut()
        .zip(planes.green.iter_mut())
        .zip(planes.blue.iter_mut())
    {
        let lab = Oklab::of(*red, *green, *blue);
        let chroma = lab.chroma();
        if chroma < 1e-6 {
            continue;
        }
        let (mut factor, mut lightness, mut a, mut b) = (saturation, lab.l, lab.a, lab.b);
        if hued {
            let here = at(&table, lab.hue());
            let dullness = 1.0 - (chroma / VIVID).min(1.0);
            factor *= (1.0 + here.vibrance * dullness) * here.chroma;
            lightness += here.lightness * (chroma / GREYISH).min(1.0);
            (a, b) = (
                a * here.cosine - b * here.sine,
                a * here.sine + b * here.cosine,
            );
        }
        let factor = factor.max(0.0);
        let [new_red, new_green, new_blue] = Oklab {
            l: lightness.max(0.0),
            a: a * factor,
            b: b * factor,
        }
        .linear();
        *red = new_red.max(0.0);
        *green = new_green.max(0.0);
        *blue = new_blue.max(0.0);
    }
}

/// How much of a raised vibrance reaches `hue`: skin's hues, around 55
/// degrees, are spared half of it; a lowered vibrance reaches every hue.
fn skin(hue: f32, vibrance: f32) -> f32 {
    if vibrance <= 0.0 {
        return 1.0;
    }
    let distance = (hue - 55.0) / 20.0;
    1.0 - 0.5 * (-distance * distance).exp()
}

#[cfg(test)]
mod tests {
    use super::{at, skin, table, weights};
    use crate::edit::{Colour, Shift};

    #[test]
    fn the_weights_of_every_hue_sum_to_one() {
        for tenth in 0..3600_u16 {
            let sum: f32 = weights(f32::from(tenth) / 10.0).iter().sum();
            assert!((sum - 1.0).abs() < 1e-5, "at {tenth}");
        }
    }

    #[test]
    fn a_band_has_its_whole_weight_at_its_centre() {
        let red = weights(29.0);
        assert!((red[0] - 1.0).abs() < 1e-6);
        let magenta = weights(328.0);
        assert!((magenta[7] - 1.0).abs() < 1e-6);
        let between = weights(10.0);
        assert!(between[7] > 0.0 && between[0] > 0.0);
    }

    #[test]
    fn skin_is_spared_a_raised_vibrance_alone() {
        assert!((skin(55.0, 0.5) - 0.5).abs() < 1e-6);
        assert!((skin(200.0, 0.5) - 1.0).abs() < 1e-3);
        assert!((skin(55.0, -0.5) - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn the_hue_table_is_its_bands_and_skin_between_its_entries() {
        let colour = Colour {
            vibrance: 0.6,
            ..Colour::default()
        };
        let mut mix = [Shift::default(); 8];
        mix[1] = Shift {
            hue: 0.5,
            saturation: -0.4,
            luminance: 0.3,
        };
        let table = table(colour, &mix);
        assert_eq!(table.len(), 3601);
        for hundredth in 0..36_000_u16 {
            let hue = f32::from(hundredth) / 100.0;
            let here = at(&table, hue);
            let weight = weights(hue)[1];
            let turn = (0.5 * weight * 30.0_f32).to_radians();
            assert!((here.cosine - turn.cos()).abs() < 1e-4, "at {hue}");
            assert!((here.sine - turn.sin()).abs() < 1e-4, "at {hue}");
            assert!(
                (here.chroma - (1.0 - 0.4 * weight)).abs() < 1e-4,
                "at {hue}"
            );
            assert!((here.lightness - 0.06 * weight).abs() < 1e-4, "at {hue}");
            assert!(
                (here.vibrance - 0.6 * skin(hue, 0.6)).abs() < 1e-4,
                "at {hue}"
            );
        }
        let end = at(&table, 360.0);
        assert!((end.vibrance - table[3600].vibrance).abs() < 1e-6);
    }
}
