// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The colour arithmetic the adjustments are defined in: the sRGB transfer
//! function (IEC 61966-2-1), the luminance of linear Rec. 709 primaries,
//! and `OKLab` (Ottosson, 2020), whose lightness, chroma and hue the
//! colour mix works in.
//!
//! Every adjustment runs in linear light, where light adds as it does in
//! the world; the encoded values are only how a picture is stored and
//! shown. The transfer is extended beyond 1 by its own power law, so that
//! a value an exposure pushes above white keeps its order until the tone
//! curve brings it back.

/// The weights of linear Rec. 709 red, green and blue in luminance (ITU-R
/// BT.709, as sRGB's primaries are).
pub const LUMINANCE: [f32; 3] = [0.212_6, 0.715_2, 0.072_2];

/// The linear value of an encoded sRGB value, both 0 to 1 for black to
/// white; above 1 the power law goes on.
#[must_use]
pub fn decoded(encoded: f32) -> f32 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// The encoded sRGB value of a linear one, the inverse of [`decoded`].
#[must_use]
pub fn encoded(linear: f32) -> f32 {
    if linear <= 0.003_130_8 {
        linear * 12.92
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// The 256 linear values of the 8-bit encoded ones, which a sampler looks
/// a source's bytes up in.
#[must_use]
pub fn decoding_table() -> [f32; 256] {
    let mut table = [0.0; 256];
    for (byte, linear) in (0_u8..=255).zip(table.iter_mut()) {
        *linear = decoded(f32::from(byte) / 255.0);
    }
    table
}

/// An 8-bit encoded value of a linear one, rounded to the nearest and
/// clamped to black and white.
#[must_use]
pub fn byte(linear: f32) -> u8 {
    let value = (encoded(linear.clamp(0.0, 1.0)) * 255.0).round();
    // Clamped to 0 to 1 and scaled by 255, the value fits a byte; a NaN
    // clamps to nothing and is cast to 0, black.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the value is clamped to 0 to 255 above"
    )]
    let byte = value as u8;
    byte
}

/// The luminance of a linear colour.
#[must_use]
pub fn luminance(red: f32, green: f32, blue: f32) -> f32 {
    LUMINANCE[0] * red + LUMINANCE[1] * green + LUMINANCE[2] * blue
}

/// The cube root, by a first guess from the bits of the number and two
/// steps of Halley's method, which triple the correct digits each: within
/// a few units in the last place of the C library's `cbrtf`, at a fifth of
/// its time, the cost of `OKLab` in the colour step (measured at 24
/// megapixels). It has no branch -- zero, a subnormal, an infinity and
/// NaN are chosen after the arithmetic, not before it -- so that a loop
/// of it runs in vector lanes.
#[must_use]
#[expect(
    clippy::inline_always,
    reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
)]
#[inline(always)]
pub fn cube_root(value: f32) -> f32 {
    let magnitude = value.abs();
    // A third of the exponent, its bias restored (Kahan's estimate): within
    // about five per cent.
    let mut root = f32::from_bits((magnitude.to_bits() / 3).wrapping_add(0x2a51_4067));
    for _ in 0..2 {
        let cube = root * root * root;
        root *= (cube + 2.0 * magnitude) / (2.0 * cube + magnitude);
    }
    let ordinary = (f32::MIN_POSITIVE..f32::INFINITY).contains(&magnitude);
    if ordinary {
        root.copysign(value)
    } else {
        value
    }
}

/// A colour in `OKLab`: perceptual lightness `l`, and the opponent axes
/// green-red `a` and blue-yellow `b`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Oklab {
    /// The lightness, 0 for black and 1 for white.
    pub l: f32,
    /// Green (negative) to red (positive).
    pub a: f32,
    /// Blue (negative) to yellow (positive).
    pub b: f32,
}

impl Oklab {
    /// The `OKLab` colour of a linear sRGB one (Ottosson's matrices),
    /// the three channels not negative.
    #[must_use]
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub fn of(red: f32, green: f32, blue: f32) -> Self {
        let long = 0.412_221_47 * red + 0.536_332_55 * green + 0.051_445_995 * blue;
        let medium = 0.211_903_5 * red + 0.680_699_5 * green + 0.107_396_96 * blue;
        let short = 0.088_302_46 * red + 0.281_718_85 * green + 0.629_978_7 * blue;
        let (long, medium, short) = (cube_root(long), cube_root(medium), cube_root(short));
        Self {
            l: 0.210_454_26 * long + 0.793_617_8 * medium - 0.004_072_047 * short,
            a: 1.977_998_5 * long - 2.428_592_2 * medium + 0.450_593_7 * short,
            b: 0.025_904_037 * long + 0.782_771_77 * medium - 0.808_675_77 * short,
        }
    }

    /// The linear sRGB colour of this one, red, green and blue.
    #[must_use]
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub fn linear(self) -> [f32; 3] {
        let long = self.l + 0.396_337_78 * self.a + 0.215_803_76 * self.b;
        let medium = self.l - 0.105_561_346 * self.a - 0.063_854_17 * self.b;
        let short = self.l - 0.089_484_18 * self.a - 1.291_485_5 * self.b;
        let (long, medium, short) = (long.powi(3), medium.powi(3), short.powi(3));
        [
            4.076_741_7 * long - 3.307_711_6 * medium + 0.230_969_94 * short,
            -1.268_438 * long + 2.609_757_4 * medium - 0.341_319_38 * short,
            -0.004_196_086_3 * long - 0.703_418_6 * medium + 1.707_614_7 * short,
        ]
    }

    /// The chroma, the distance from grey. `a` and `b` stay below 1, so
    /// the square root of their squares needs no guard against overflow
    /// that `hypot` pays for.
    #[must_use]
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub fn chroma(self) -> f32 {
        (self.a * self.a + self.b * self.b).sqrt()
    }

    /// The hue in degrees, 0 to 360, counter-clockwise from the red end of
    /// `a`; a grey's is 0.
    ///
    /// The arctangent of the smaller of `|a|` and `|b|` over the larger, a
    /// ratio of 0 to 1, is a minimax polynomial of degree 11 within 1e-5
    /// radians -- under a thousandth of a degree -- and the octant puts it
    /// in place: a third of the time of `atan2`, which the colour step
    /// takes for every pixel, and without a branch, so that it runs in
    /// vector lanes.
    #[must_use]
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub fn hue(self) -> f32 {
        let (across, up) = (self.a.abs(), self.b.abs());
        let (smaller, larger) = (across.min(up), across.max(up));
        let ratio = if larger > 0.0 { smaller / larger } else { 0.0 };
        let square = ratio * ratio;
        let mut angle = ratio
            * (0.999_977_3
                + square
                    * (-0.332_623_5
                        + square
                            * (0.193_543_5
                                + square
                                    * (-0.116_432_87
                                        + square * (0.052_653_32 - square * 0.011_721_2)))));
        angle = if up > across {
            std::f32::consts::FRAC_PI_2 - angle
        } else {
            angle
        };
        angle = if self.a < 0.0 {
            std::f32::consts::PI - angle
        } else {
            angle
        };
        angle = if self.b < 0.0 {
            std::f32::consts::TAU - angle
        } else {
            angle
        };
        let degrees = angle.to_degrees();
        if larger > 0.0 { degrees } else { 0.0 }
    }
}

#[cfg(test)]
mod tests {
    use super::{Oklab, byte, cube_root, decoded, decoding_table, encoded, luminance};

    #[test]
    fn the_transfer_round_trips_every_byte() {
        let table = decoding_table();
        for value in 0_u8..=255 {
            assert_eq!(byte(table[usize::from(value)]), value);
        }
        assert!((encoded(decoded(0.5)) - 0.5).abs() < 1e-6);
        assert!(decoded(0.02) < 0.002);
    }

    #[test]
    fn a_byte_is_clamped_to_black_and_white() {
        assert_eq!(byte(-1.0), 0);
        assert_eq!(byte(7.0), 255);
        assert_eq!(byte(f32::NAN), 0);
    }

    #[test]
    fn the_cube_root_is_the_c_librarys_within_a_few_units() {
        let mut value = 1e-30_f32;
        while value < 1e30 {
            for sign in [1.0, -1.0] {
                let exact = (sign * value).cbrt();
                let fast = cube_root(sign * value);
                assert!(
                    (fast - exact).abs() <= 4.0 * f32::EPSILON * exact.abs(),
                    "{value}: {fast} against {exact}"
                );
            }
            value *= 1.37;
        }
        assert!(cube_root(0.0).abs() < f32::MIN_POSITIVE);
        assert!(cube_root(f32::INFINITY).is_infinite());
        assert!(cube_root(f32::NAN).is_nan());
    }

    #[test]
    fn white_has_unit_luminance_and_lightness() {
        assert!((luminance(1.0, 1.0, 1.0) - 1.0).abs() < 1e-6);
        let white = Oklab::of(1.0, 1.0, 1.0);
        assert!((white.l - 1.0).abs() < 1e-3);
        assert!(white.chroma() < 1e-3);
    }

    #[test]
    fn oklab_round_trips_a_colour() {
        let colour = Oklab::of(0.8, 0.2, 0.05);
        let [red, green, blue] = colour.linear();
        assert!((red - 0.8).abs() < 1e-4);
        assert!((green - 0.2).abs() < 1e-4);
        assert!((blue - 0.05).abs() < 1e-4);
        assert!((0.0..60.0).contains(&colour.hue()));
        assert!(Oklab::of(0.0, 0.0, 1.0).hue() > 180.0);
    }

    #[test]
    fn the_hue_is_atan2_within_a_thousandth_of_a_degree() {
        for step in 0..=7200_u16 {
            let radians = (f32::from(step) / 20.0).to_radians();
            for length in [1e-4_f32, 0.05, 0.4] {
                let colour = Oklab {
                    l: 0.5,
                    a: length * radians.cos(),
                    b: length * radians.sin(),
                };
                let wanted = colour.b.atan2(colour.a).to_degrees().rem_euclid(360.0);
                let difference = (colour.hue() - wanted).abs();
                assert!(
                    difference.min(360.0 - difference) < 1e-3,
                    "{} against {wanted}",
                    colour.hue()
                );
            }
        }
        let grey = Oklab {
            l: 0.5,
            a: 0.0,
            b: 0.0,
        };
        assert_eq!(grey.hue().to_bits(), 0.0_f32.to_bits());
    }
}
