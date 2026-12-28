// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `color::cal_gray`, `color::cal_rgb` and
// `color::lab` at upstream commit abc33a272 by Laurenz Stampfl and the
// hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md), which adapt
// pdf.js's CalRGB and CalGray conversion (Apache-2.0; hayro's NOTICE.md,
// in ATTRIBUTION.md); each space a mapping of the display list into sRGB,
// its components held from nought to one over their ranges, is atomos's
// own.

//! The CIE-based spaces `CalGray`, `CalRGB` and `Lab` (ISO 32000-2
//! sections 8.6.5.2 to 8.6.5.4), mapped into sRGB by the standard's own
//! formulas: a colour to CIE XYZ relative to the space's white point,
//! the white point carried to sRGB's D65 by the Bradford transform, and
//! XYZ to sRGB by IEC 61966-2-1.
//!
//! Upstream took `CalRGB`'s conversion from pdf.js and `Lab` through an
//! ICC profile of its assets; here both are the formulas the standard
//! defines the spaces by, so that no asset and no foreign code is needed.
//! A black point is not compensated: section 8.6.5.3 makes the
//! compensation a reader's choice, and the formulas without it are the
//! spaces' definition.

use atomos_paint::list::colour::{Colour, Mapping};
use atomos_pdf_syntax::object::Dictionary;

/// The Bradford transform's matrix from CIE XYZ into its cone responses.
const BRADFORD: [[f64; 3]; 3] = [
    [0.8951, 0.2664, -0.1614],
    [-0.7502, 1.7135, 0.0367],
    [0.0389, -0.0685, 1.0296],
];

/// The inverse of [`BRADFORD`].
const BRADFORD_INVERSE: [[f64; 3]; 3] = [
    [0.986_992_9, -0.147_054_3, 0.159_962_7],
    [0.432_305_3, 0.518_360_3, 0.049_291_2],
    [-0.008_528_7, 0.040_042_8, 0.968_486_7],
];

/// sRGB's white, D65, in CIE XYZ (IEC 61966-2-1).
const D65: [f64; 3] = [0.950_47, 1.0, 1.088_83];

/// CIE XYZ relative to D65 into linear sRGB (IEC 61966-2-1).
const XYZ_TO_SRGB: [[f64; 3]; 3] = [
    [3.240_454_2, -1.537_138_5, -0.498_531_4],
    [-0.969_266_0, 1.876_010_8, 0.041_556_0],
    [0.055_643_4, -0.204_025_9, 1.057_225_2],
];

/// `matrix` times `vector`.
fn product(matrix: &[[f64; 3]; 3], vector: [f64; 3]) -> [f64; 3] {
    matrix.map(|row| row[0] * vector[0] + row[1] * vector[1] + row[2] * vector[2])
}

/// A space's white point, read from `/WhitePoint`, which section 8.6.5.2
/// requires with `Y` one and `X` and `Z` positive and finite; a missing or
/// broken one is read as D65, sRGB's own, so that the colour is not adapted.
fn white_point(dictionary: &Dictionary<'_>) -> [f64; 3] {
    dictionary
        .get::<[f64; 3]>(b"WhitePoint")
        .filter(|[x, y, z]| {
            x.is_finite() && z.is_finite() && *x > 0.0 && (*y - 1.0).abs() < 1e-9 && *z > 0.0
        })
        .unwrap_or(D65)
}

/// `xyz`, relative to the white point `white`, in sRGB: red, green and
/// blue from nought to one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a component held to nought and one, which an f32 holds"
)]
pub(crate) fn srgb(white: [f64; 3], xyz: [f64; 3]) -> [f32; 3] {
    let cone = product(&BRADFORD, xyz);
    let from = product(&BRADFORD, white);
    let to = product(&BRADFORD, D65);
    // A white whose cone response is nought on an axis is not adapted on
    // it: a ratio that is no number is one.
    let adapted = [0, 1, 2].map(|axis| {
        cone[axis]
            * Some(to[axis] / from[axis])
                .filter(|ratio| ratio.is_finite())
                .unwrap_or(1.0)
    });
    let linear = product(&XYZ_TO_SRGB, product(&BRADFORD_INVERSE, adapted));
    linear.map(|value| {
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
    gamma: f64,
}

impl CalGrey {
    /// The space `dictionary` describes; a gamma that is not positive is
    /// one, the standard's default.
    pub(crate) fn read(dictionary: &Dictionary<'_>) -> Self {
        Self {
            white: white_point(dictionary),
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
        let [red, green, blue] = srgb(self.white, self.white.map(|axis| axis * luminance));
        Colour::rgb(red, green, blue)
    }
}

/// `CalRGB` (section 8.6.5.3): each component to the power of its gamma,
/// mixed into XYZ by the matrix.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CalRgb {
    white: [f64; 3],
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
            white: white_point(dictionary),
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
        let [red, green, blue] = srgb(self.white, xyz);
        Colour::rgb(red, green, blue)
    }
}

/// `Lab` (section 8.6.5.4): CIE 1976 L*a*b* relative to the white point,
/// `a*` and `b*` within `/Range`. Its components are held from nought to
/// one: `L*` over 0 to 100, `a*` and `b*` over their ranges.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Lab {
    white: [f64; 3],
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
        Self {
            white: white_point(dictionary),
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
        let [red, green, blue] = srgb(self.white, xyz);
        Colour::rgb(red, green, blue)
    }
}
