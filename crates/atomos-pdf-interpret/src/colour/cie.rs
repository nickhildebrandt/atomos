// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-interpret`: `hayro-interpret/src/color/cal_gray.rs`,
//! `hayro-interpret/src/color/cal_rgb.rs`, `hayro-interpret/src/color/lab.rs`;
//! each space a mapping of the display list into sRGB, its components held from
//! nought to one over their ranges, is atomos's own; hayro's conversion adapts
//! pdf.js's `CalRGB` and `CalGray` conversion (`ATTRIBUTION.md`).
//!
//! The CIE-based spaces `CalGray`, `CalRGB` and `Lab` (ISO 32000-2
//! sections 8.6.5.2 to 8.6.5.4), mapped into sRGB by the standard's own
//! formulas: a colour to CIE XYZ relative to the space's white point,
//! the white point carried to sRGB's D65 by the Bradford transform, and
//! XYZ to sRGB by IEC 61966-2-1 -- both by atomos-colour's one
//! adaptation, `Primaries::from_xyz_under`.
//!
//! Upstream took `CalRGB`'s conversion from pdf.js and `Lab` through an
//! ICC profile of its assets; here both are the formulas the standard
//! defines the spaces by, so that no asset and no foreign code is needed.
//! A black point is not compensated: section 8.6.5.3 makes the
//! compensation a reader's choice, and the formulas without it are the
//! spaces' definition.

use atomos_colour::gamut::{Chromaticity, Matrix, Primaries, apply};
use atomos_paint::list::colour::{Colour, Mapping};
use atomos_pdf_syntax::object::Dictionary;

/// A space's white point, read from `/WhitePoint`, which section 8.6.5.2
/// requires with `Y` one and `X` and `Z` positive and finite; a missing or
/// broken one is read as sRGB's own, D65, so that the colour is not
/// adapted.
fn white_point(dictionary: &Dictionary<'_>) -> [f64; 3] {
    dictionary
        .get::<[f64; 3]>(b"WhitePoint")
        .filter(|[x, y, z]| {
            x.is_finite() && z.is_finite() && *x > 0.0 && (*y - 1.0).abs() < 1e-9 && *z > 0.0
        })
        .unwrap_or_else(|| Primaries::SRGB.white.xyz())
}

/// The matrix of XYZ relative to the white point `white` to linear sRGB:
/// the white carried to sRGB's by the Bradford transform, by atomos's one
/// adaptation ([`Primaries::from_xyz_under`]). A white that leaves no
/// number -- a cone response of nought -- is not adapted.
fn to_srgb(white: [f64; 3]) -> Matrix {
    let srgb = Primaries::SRGB;
    Chromaticity::of_xyz(white)
        .and_then(|white| srgb.from_xyz_under(white).ok())
        .or_else(|| srgb.from_xyz_under(srgb.white).ok())
        .unwrap_or_default()
}

/// `xyz`, mixed into linear sRGB by `to_srgb` ([`to_srgb`]), in sRGB: red,
/// green and blue from nought to one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a component held to nought and one, which an f32 holds"
)]
fn srgb(to_srgb: &Matrix, xyz: [f64; 3]) -> [f32; 3] {
    apply(to_srgb, xyz).map(|value| {
        let value = if value.is_nan() {
            0.0
        } else {
            value.clamp(0.0, 1.0)
        };
        let encoded = if value <= 0.003_130_8 {
            12.92 * value
        } else {
            1.055 * value.powf(1.0 / 2.4) - 0.055
        };
        encoded.clamp(0.0, 1.0) as f32
    })
}

/// A component from nought to one, a value that is not a number nought.
fn unit(value: f32) -> f64 {
    if value.is_nan() {
        0.0
    } else {
        f64::from(value.clamp(0.0, 1.0))
    }
}

/// `CalGray` (section 8.6.5.2): `A` to the power of the gamma, times the
/// white point.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CalGrey {
    white: [f64; 3],
    /// Its XYZ to linear sRGB ([`to_srgb`]).
    to_srgb: Matrix,
    gamma: f64,
}

impl CalGrey {
    /// The space `dictionary` describes; a gamma that is not positive is
    /// one, the standard's default.
    pub(crate) fn read(dictionary: &Dictionary<'_>) -> Self {
        let white = white_point(dictionary);
        Self {
            white,
            to_srgb: to_srgb(white),
            gamma: dictionary
                .get::<f64>(b"Gamma")
                .filter(|gamma| *gamma > 0.0 && gamma.is_finite())
                .unwrap_or(1.0),
        }
    }
}

impl Mapping for CalGrey {
    fn components(&self) -> usize {
        1
    }

    fn mapped(&self, components: &[f32]) -> Colour {
        let luminance = unit(components.first().copied().unwrap_or(0.0)).powf(self.gamma);
        let [red, green, blue] = srgb(&self.to_srgb, self.white.map(|axis| axis * luminance));
        Colour::rgb(red, green, blue)
    }
}

/// `CalRGB` (section 8.6.5.3): each component to the power of its gamma,
/// mixed into XYZ by the matrix.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CalRgb {
    /// Its XYZ to linear sRGB ([`to_srgb`]).
    to_srgb: Matrix,
    gamma: [f64; 3],
    /// `[XA YA ZA XB YB ZB XC YC ZC]`.
    matrix: [f64; 9],
}

impl CalRgb {
    /// The space `dictionary` describes; a gamma that is not positive is
    /// one, a missing matrix the identity, the standard's defaults.
    pub(crate) fn read(dictionary: &Dictionary<'_>) -> Self {
        let gamma = dictionary
            .get::<[f64; 3]>(b"Gamma")
            .filter(|gamma| gamma.iter().all(|value| *value > 0.0 && value.is_finite()))
            .unwrap_or([1.0; 3]);
        let matrix = dictionary
            .get::<[f64; 9]>(b"Matrix")
            .filter(|matrix| matrix.iter().all(|value| value.is_finite()))
            .unwrap_or([1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0]);
        Self {
            to_srgb: to_srgb(white_point(dictionary)),
            gamma,
            matrix,
        }
    }
}

impl Mapping for CalRgb {
    fn components(&self) -> usize {
        3
    }

    fn mapped(&self, components: &[f32]) -> Colour {
        let powered = [0, 1, 2].map(|index| {
            unit(components.get(index).copied().unwrap_or(0.0)).powf(self.gamma[index])
        });
        let m = &self.matrix;
        let xyz = [
            m[0] * powered[0] + m[3] * powered[1] + m[6] * powered[2],
            m[1] * powered[0] + m[4] * powered[1] + m[7] * powered[2],
            m[2] * powered[0] + m[5] * powered[1] + m[8] * powered[2],
        ];
        let [red, green, blue] = srgb(&self.to_srgb, xyz);
        Colour::rgb(red, green, blue)
    }
}

/// `Lab` (section 8.6.5.4): CIE 1976 L*a*b* relative to the white point,
/// `a*` and `b*` within `/Range`. Its components are held from nought to
/// one: `L*` over 0 to 100, `a*` and `b*` over their ranges.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Lab {
    white: [f64; 3],
    /// Its XYZ to linear sRGB ([`to_srgb`]).
    to_srgb: Matrix,
    /// `[amin amax bmin bmax]`.
    range: [f64; 4],
}

impl Lab {
    /// The space `dictionary` describes; a range whose ends do not rise
    /// is the standard's default, -100 to 100 for both.
    pub(crate) fn read(dictionary: &Dictionary<'_>) -> Self {
        let range = dictionary
            .get::<[f64; 4]>(b"Range")
            .filter(|[a0, a1, b0, b1]| {
                a0 < a1 && b0 < b1 && [a0, a1, b0, b1].iter().all(|v| v.is_finite())
            })
            .unwrap_or([-100.0, 100.0, -100.0, 100.0]);
        let white = white_point(dictionary);
        Self {
            white,
            to_srgb: to_srgb(white),
            range,
        }
    }

    /// The ranges of its three components, as `sc` and an image's samples
    /// give them.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a range a file gives as reals, which f32 holds within its precision"
    )]
    pub(crate) fn ranges(&self) -> [(f32, f32); 3] {
        let [a0, a1, b0, b1] = self.range;
        [(0.0, 100.0), (a0 as f32, a1 as f32), (b0 as f32, b1 as f32)]
    }
}

impl Mapping for Lab {
    fn components(&self) -> usize {
        3
    }

    fn mapped(&self, components: &[f32]) -> Colour {
        let [a0, a1, b0, b1] = self.range;
        let component = |index: usize| unit(components.get(index).copied().unwrap_or(0.0));
        let lightness = component(0) * 100.0;
        let a = a0 + component(1) * (a1 - a0);
        let b = b0 + component(2) * (b1 - b0);
        let fy = (lightness + 16.0) / 116.0;
        let fx = fy + a / 500.0;
        let fz = fy - b / 200.0;
        // The inverse of CIE 1976's f.
        let inverse = |t: f64| {
            const DELTA: f64 = 6.0 / 29.0;
            if t > DELTA {
                t * t * t
            } else {
                3.0 * DELTA * DELTA * (t - 4.0 / 29.0)
            }
        };
        let xyz = [
            self.white[0] * inverse(fx),
            self.white[1] * inverse(fy),
            self.white[2] * inverse(fz),
        ];
        let [red, green, blue] = srgb(&self.to_srgb, xyz);
        Colour::rgb(red, green, blue)
    }
}
