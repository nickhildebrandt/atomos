// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Step 4: saturation, vibrance and the colour mix, in `OKLCh`.
//!
//! `OKLab`'s lightness, chroma and hue are perceptually even (Ottosson,
//! 2020), so a change of chroma keeps the lightness a person sees and a
//! hue keeps its name, which a change in HSV or in linear RGB does not.
//! The mix's eight bands are centred on hues and weighted by a smooth step
//! between neighbours, so that the weights of every hue sum to one and a
//! slider of one band fades into the next without a seam.
//!
//! The step is the render's costliest per pixel, so it is written for the
//! processor's vector lanes ([`Step::coloured`]): no branch, no call that
//! is not inlined, no table read. The band a hue lies in is chosen by
//! comparisons that select rather than jump, the arctangent, the
//! exponential of the skin bell and the sine and cosine of a band's turn
//! are polynomials, and a grey is left as it was by a selection after the
//! arithmetic. The compiler then runs eight pixels at once on an
//! x86-64-v3 processor (measurement 0175).

use crate::colour::Oklab;
use crate::edit::{Band, Colour, Shift};

/// The most a band's hue turns, in degrees.
const LARGEST_TURN: f32 = 30.0;

/// The chroma at and above which a colour counts as vivid to vibrance.
const VIVID: f32 = 0.25;

/// The chroma below which a colour is greyish to the mix's lightness.
const GREYISH: f32 = 0.1;

/// The chroma below which a colour is grey, its hue undefined, and left
/// as it is.
const GREY: f32 = 1e-6;

/// The hue around which skin lies, in degrees.
const SKIN: f32 = 55.0;

/// The concentration of the circular bell that spares skin a raised
/// vibrance: a von Mises bell, `exp(k (cos d - 1))` of a hue's angle `d`
/// from skin's, which near skin is the Gaussian `exp(-(d / 20 degrees)^2)`
/// -- `k` is twice `(180 / pi)^2 / 400` -- and, being a function of the
/// angle's cosine, needs no hue and has no seam where the hue wraps from
/// 360 to 0 degrees.
const SKIN_CONCENTRATION: f32 = 16.414_032;

/// The colour step of an edit, made once a render: the saturation's
/// factor, the vibrance, and each band's span of hues with what the mix
/// shifts at both its ends.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Step {
    saturation: f32,
    /// Whether the saturation changes anything.
    saturating: bool,
    vibrance: f32,
    /// Whether a raised vibrance spares skin.
    sparing: bool,
    /// Skin's hue as a direction in `a` and `b`.
    skin: (f32, f32),
    /// Where each span between two neighbouring bands starts, in degrees,
    /// the last span's end beyond 360 degrees.
    starts: [f32; 8],
    /// The reciprocal of each span's width.
    reciprocals: [f32; 8],
    /// The shift at each span's start, and its change to the span's end.
    shifts: [Shift; 8],
    changes: [Shift; 8],
}

/// What the colour step does to a pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Nothing.
    Nothing,
    /// The chroma scaled alone, whatever the hue.
    Saturation,
    /// Vibrance without the mix, which needs no hue.
    Vibrance,
    /// The mix, without vibrance.
    Mix,
    /// The mix and vibrance.
    VibrantMix,
}

impl Step {
    /// The step of `colour` and `mix`.
    pub(super) fn new(colour: Colour, mix: &[Shift; 8]) -> Self {
        let mut starts = [0.0; 8];
        let mut reciprocals = [0.0; 8];
        let mut changes = [Shift::default(); 8];
        for place in 0..8 {
            let next = (place + 1) % 8;
            let start = Band::ALL[place].hue();
            let mut end = Band::ALL[next].hue();
            if end <= start {
                end += 360.0;
            }
            starts[place] = start;
            reciprocals[place] = 1.0 / (end - start);
            changes[place] = Shift {
                hue: mix[next].hue - mix[place].hue,
                saturation: mix[next].saturation - mix[place].saturation,
                luminance: mix[next].luminance - mix[place].luminance,
            };
        }
        Self {
            saturation: 1.0 + colour.saturation,
            saturating: colour.saturation != 0.0,
            vibrance: colour.vibrance,
            sparing: colour.vibrance > 0.0,
            skin: (SKIN.to_radians().cos(), SKIN.to_radians().sin()),
            starts,
            reciprocals,
            shifts: *mix,
            changes,
        }
    }

    /// What the step does: whether it needs the hue, or acts at all.
    pub(super) fn kind(&self) -> Kind {
        let mixed = self.shifts.iter().any(|shift| *shift != Shift::default());
        if mixed && self.vibrance != 0.0 {
            Kind::VibrantMix
        } else if mixed {
            Kind::Mix
        } else if self.vibrance != 0.0 {
            Kind::Vibrance
        } else if self.saturating {
            Kind::Saturation
        } else {
            Kind::Nothing
        }
    }

    /// The mix's shift at `hue`, 0 to 360 degrees: the two bands around it
    /// blended by a smooth step of where it lies between their centres.
    /// The span is chosen by selection, not by a jump.
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub(super) fn shift(&self, hue: f32) -> Shift {
        // Below the first band's centre a hue lies in the last span, which
        // wraps around 360 degrees.
        let hue = if hue < self.starts[0] {
            hue + 360.0
        } else {
            hue
        };
        let mut start = self.starts[0];
        let mut reciprocal = self.reciprocals[0];
        let mut shift = self.shifts[0];
        let mut change = self.changes[0];
        for place in 1..8 {
            let past = hue >= self.starts[place];
            start = if past { self.starts[place] } else { start };
            reciprocal = if past {
                self.reciprocals[place]
            } else {
                reciprocal
            };
            shift = Shift {
                hue: if past {
                    self.shifts[place].hue
                } else {
                    shift.hue
                },
                saturation: if past {
                    self.shifts[place].saturation
                } else {
                    shift.saturation
                },
                luminance: if past {
                    self.shifts[place].luminance
                } else {
                    shift.luminance
                },
            };
            change = Shift {
                hue: if past {
                    self.changes[place].hue
                } else {
                    change.hue
                },
                saturation: if past {
                    self.changes[place].saturation
                } else {
                    change.saturation
                },
                luminance: if past {
                    self.changes[place].luminance
                } else {
                    change.luminance
                },
            };
        }
        let fraction = ((hue - start) * reciprocal).clamp(0.0, 1.0);
        let step = fraction * fraction * (3.0 - 2.0 * fraction);
        Shift {
            hue: shift.hue + step * change.hue,
            saturation: shift.saturation + step * change.saturation,
            luminance: shift.luminance + step * change.luminance,
        }
    }

    /// How much of the vibrance reaches a colour of opponent axes `a`
    /// and `b` and their `chroma`, above 0: skin's hues, around 55
    /// degrees, are spared half of a raised vibrance by a circular bell
    /// ([`SKIN_CONCENTRATION`]); a lowered vibrance reaches every hue.
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub(super) fn reaching(&self, a: f32, b: f32, chroma: f32) -> f32 {
        let cosine = (a * self.skin.0 + b * self.skin.1) / chroma;
        let spared = 1.0 - 0.5 * exponential(SKIN_CONCENTRATION * (cosine - 1.0));
        self.vibrance * if self.sparing { spared } else { 1.0 }
    }

    /// The linear colour `red`, `green`, `blue` with the step applied;
    /// `VIBRANT` for a step whose vibrance acts, `MIXED` for one whose mix
    /// does.
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub(super) fn coloured<const VIBRANT: bool, const MIXED: bool>(
        &self,
        red: f32,
        green: f32,
        blue: f32,
    ) -> (f32, f32, f32) {
        let lab = Oklab::of(red, green, blue);
        let chroma = lab.chroma();
        let (mut factor, mut lightness, mut a, mut b) = (self.saturation, lab.l, lab.a, lab.b);
        if VIBRANT {
            let dullness = 1.0 - (chroma / VIVID).min(1.0);
            factor *= 1.0 + self.reaching(a, b, chroma) * dullness;
        }
        if MIXED {
            let shift = self.shift(lab.hue());
            factor *= 1.0 + shift.saturation;
            lightness += 0.2 * shift.luminance * (chroma / GREYISH).min(1.0);
            let (sine, cosine) = turned(shift.hue * LARGEST_TURN.to_radians());
            (a, b) = (a * cosine - b * sine, a * sine + b * cosine);
        }
        let factor = factor.max(0.0);
        let [new_red, new_green, new_blue] = Oklab {
            l: lightness.max(0.0),
            a: a * factor,
            b: b * factor,
        }
        .linear();
        let grey = chroma < GREY;
        (
            if grey { red } else { new_red.max(0.0) },
            if grey { green } else { new_green.max(0.0) },
            if grey { blue } else { new_blue.max(0.0) },
        )
    }
}

/// ln 2 as a number with a short mantissa, whose multiples are exact.
const LN_2_HIGH: f32 = 0.693_359_4;

/// What [`LN_2_HIGH`] lacks of ln 2.
const LN_2_LOW: f32 = -2.121_944_4e-4;

/// `e` to the power `exponent`, for an exponent of at most 0: two to the
/// power of `n`, its nearest whole number of halvings, put into the
/// exponent's bits, times `e` to the power of the rest -- the exponent
/// less `n` times ln 2, taken in two parts so that no digit is lost (Cody
/// and Waite) -- by its Taylor series to the sixth power, within 2e-7
/// relative; below -87 it is 0, as `f32` holds no smaller normal number.
#[expect(
    clippy::inline_always,
    reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
)]
#[inline(always)]
pub(super) fn exponential(exponent: f32) -> f32 {
    let bounded = exponent.clamp(-87.0, 0.0);
    let whole = (bounded * std::f32::consts::LOG2_E).round();
    let rest = (bounded - whole * LN_2_HIGH) - whole * LN_2_LOW;
    let fraction = 1.0
        + rest
            * (1.0
                + rest / 2.0
                    * (1.0
                        + rest / 3.0
                            * (1.0 + rest / 4.0 * (1.0 + rest / 5.0 * (1.0 + rest / 6.0)))));
    // The whole number is -126 to 0, so the biased exponent is 1 to 127.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number from -126 to 0, biased to 1 to 127"
    )]
    let scale = f32::from_bits(((whole as i32).wrapping_add(127) as u32) << 23);
    let value = fraction * scale;
    if exponent < -87.0 { 0.0 } else { value }
}

/// The sine and cosine of `angle`, at most 30 degrees either way, in
/// radians: their Taylor series to the ninth and tenth power, within
/// 1e-9 there.
#[expect(
    clippy::inline_always,
    reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
)]
#[inline(always)]
pub(super) fn turned(angle: f32) -> (f32, f32) {
    let square = angle * angle;
    let sine = angle
        * (1.0
            - square / 6.0 * (1.0 - square / 20.0 * (1.0 - square / 42.0 * (1.0 - square / 72.0))));
    let cosine = 1.0
        - square / 2.0
            * (1.0
                - square / 12.0
                    * (1.0 - square / 30.0 * (1.0 - square / 56.0 * (1.0 - square / 90.0))));
    (sine, cosine)
}

#[cfg(test)]
mod tests {
    use super::{Kind, Step, exponential, turned};
    use crate::edit::{Band, Colour, Shift};

    /// The weights of the eight bands at `hue`, from their definition: two
    /// neighbours share it, by a smooth step of where it lies between
    /// their centres.
    fn weights(hue: f32) -> [f32; 8] {
        let hue = hue.rem_euclid(360.0);
        let mut weights = [0.0; 8];
        for place in 0..8 {
            let start = Band::ALL[place].hue();
            let next = (place + 1) % 8;
            let mut end = Band::ALL[next].hue();
            if end <= start {
                end += 360.0;
            }
            let position = if hue < start { hue + 360.0 } else { hue };
            if position < end {
                let fraction = (position - start) / (end - start);
                let step = fraction * fraction * (3.0 - 2.0 * fraction);
                weights[place] = 1.0 - step;
                weights[next] = step;
                return weights;
            }
        }
        weights
    }

    #[test]
    fn the_weights_of_every_hue_sum_to_one() {
        let every = [Shift {
            hue: 1.0,
            saturation: 1.0,
            luminance: 1.0,
        }; 8];
        let step = Step::new(Colour::default(), &every);
        for tenth in 0..3600_u16 {
            let hue = f32::from(tenth) / 10.0;
            let shift = step.shift(hue);
            assert!((shift.hue - 1.0).abs() < 1e-5, "at {hue}");
            assert!((weights(hue).iter().sum::<f32>() - 1.0).abs() < 1e-5);
        }
    }

    #[test]
    fn a_band_s_shift_is_its_weight_at_every_hue() {
        for band in Band::ALL {
            let mut mix = [Shift::default(); 8];
            mix[band.place()] = Shift {
                hue: 0.5,
                saturation: -0.4,
                luminance: 0.3,
            };
            let step = Step::new(Colour::default(), &mix);
            for hundredth in 0..36_000_u16 {
                let hue = f32::from(hundredth) / 100.0;
                let weight = weights(hue)[band.place()];
                let shift = step.shift(hue);
                assert!((shift.hue - 0.5 * weight).abs() < 1e-5, "{band:?} at {hue}");
                assert!((shift.saturation + 0.4 * weight).abs() < 1e-5);
                assert!((shift.luminance - 0.3 * weight).abs() < 1e-5);
            }
            let centre = step.shift(band.hue());
            assert!((centre.hue - 0.5).abs() < 1e-6, "{band:?}");
        }
    }

    /// The opponent axes of a colour of chroma 0.1 at `hue` degrees.
    fn at(hue: f32) -> (f32, f32, f32) {
        let radians = hue.to_radians();
        (0.1 * radians.cos(), 0.1 * radians.sin(), 0.1)
    }

    #[test]
    fn skin_is_spared_a_raised_vibrance_alone() {
        let raised = Step::new(
            Colour {
                vibrance: 0.5,
                ..Colour::default()
            },
            &[Shift::default(); 8],
        );
        let (a, b, chroma) = at(55.0);
        assert!((raised.reaching(a, b, chroma) - 0.25).abs() < 1e-6);
        let (a, b, chroma) = at(200.0);
        assert!((raised.reaching(a, b, chroma) - 0.5).abs() < 1e-6);
        // Near skin, the bell is the Gaussian of 20 degrees; across 0 and
        // 360 degrees, it has no seam.
        for offset in [5.0_f32, 10.0, 20.0, 30.0] {
            let (a, b, chroma) = at(55.0 + offset);
            let gaussian = 0.5 * (1.0 - 0.5 * (-(offset / 20.0).powi(2)).exp());
            assert!(
                (raised.reaching(a, b, chroma) - gaussian).abs() < 3e-3,
                "{offset}"
            );
        }
        let (a, b, chroma) = at(359.99);
        let (c, d, _) = at(0.01);
        // A fiftieth of a degree apart; the Gaussian of the hue's number
        // jumped by 5e-4 there.
        assert!((raised.reaching(a, b, chroma) - raised.reaching(c, d, chroma)).abs() < 1e-5);
        let lowered = Step::new(
            Colour {
                vibrance: -0.5,
                ..Colour::default()
            },
            &[Shift::default(); 8],
        );
        let (a, b, chroma) = at(55.0);
        assert!((lowered.reaching(a, b, chroma) + 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn a_step_knows_what_it_needs() {
        let none = [Shift::default(); 8];
        assert_eq!(Step::new(Colour::default(), &none).kind(), Kind::Nothing);
        let saturated = Colour {
            saturation: -1.0,
            ..Colour::default()
        };
        assert_eq!(Step::new(saturated, &none).kind(), Kind::Saturation);
        let vibrant = Colour {
            vibrance: 0.1,
            ..Colour::default()
        };
        assert_eq!(Step::new(vibrant, &none).kind(), Kind::Vibrance);
        let mut mixed = none;
        mixed[3].luminance = 0.2;
        assert_eq!(Step::new(Colour::default(), &mixed).kind(), Kind::Mix);
        assert_eq!(Step::new(vibrant, &mixed).kind(), Kind::VibrantMix);
    }

    #[test]
    fn the_exponential_is_the_c_library_s_within_a_few_millionths() {
        let mut exponent = 0.0_f32;
        while exponent > -87.0 {
            let exact = exponent.exp();
            let fast = exponential(exponent);
            assert!(
                (fast - exact).abs() <= 1e-6 * exact + f32::MIN_POSITIVE,
                "{exponent}: {fast} against {exact}"
            );
            exponent -= 0.0137;
        }
        // Past -87, where `f32`'s normal numbers end, it is 0.
        assert!(exponential(-87.1).abs() < f32::MIN_POSITIVE);
        assert!(exponential(-100.0).abs() < f32::MIN_POSITIVE);
        assert!((exponential(0.0) - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn the_turn_is_the_sine_and_cosine_within_a_millionth() {
        for step in -300_i16..=300 {
            let angle = f32::from(step) / 10.0 * std::f32::consts::PI / 180.0;
            let (sine, cosine) = turned(angle);
            assert!((sine - angle.sin()).abs() < 1e-6, "{angle}");
            assert!((cosine - angle.cos()).abs() < 1e-6, "{angle}");
        }
    }

    #[test]
    fn a_grey_keeps_its_value_and_a_colour_loses_its_chroma() {
        let grey = Step::new(
            Colour {
                saturation: -1.0,
                ..Colour::default()
            },
            &[Shift::default(); 8],
        );
        assert_eq!(
            grey.coloured::<false, false>(0.3, 0.3, 0.3),
            (0.3, 0.3, 0.3)
        );
        let (red, green, blue) = grey.coloured::<false, false>(0.6, 0.2, 0.1);
        assert!((red - green).abs() < 1e-4 && (green - blue).abs() < 1e-4);
    }
}
