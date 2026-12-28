// SPDX-License-Identifier: Apache-2.0

//! sRGB's transfer function (IEC 61966-2-1:1999, as WCAG 2.2's "relative
//! luminance" restates it): [`linear`] decodes a colour's component into
//! the linear light it stands for. The one home of the curve (CONTRIBUTING
//! §5d rule 28); 05-srgbonce adds its encoding and moves the copies onto it.
//!
//! On the decoding stands WCAG 2.2's contrast ratio, [`ratio`] and
//! [`of_bytes`], which the manual's build and the desktop's test harness
//! still check colours by; the block accessremoval (M22.630) removes those
//! checks by the owner's D-20261226-1638, and whoever meets it takes
//! `ratio` and `of_bytes` out with their last caller. The crate depends on
//! nothing, so that a build tool and a test harness, neither of which may
//! depend on the other, both reach it.
//!
//! ```
//! // sRGB's middle grey, #808080, is a little over a fifth of white's light.
//! let light = atomos_srgb::linear(128.0 / 255.0);
//! assert!(light > 0.2158 && light < 0.2159);
//! ```

#![forbid(unsafe_code)]

/// The linear light an sRGB component `encoded`, from 0 to 1, stands for,
/// from 0 to 1: the straight segment below 0.04045, the curve of exponent
/// 2.4 above it (IEC 61966-2-1:1999, 5.2).
#[must_use]
pub fn linear(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG 2.2's relative luminance of an sRGB colour whose components run
/// from 0 to 1.
fn luminance(colour: [f64; 3]) -> f64 {
    let [red, green, blue] = colour.map(linear);
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/// WCAG 2.2's contrast ratio of two sRGB colours whose components run from
/// 0 to 1: the lighter's relative luminance and 0.05 over the darker's and
/// 0.05, whichever is given first.
#[must_use]
pub fn ratio(one: [f64; 3], two: [f64; 3]) -> f64 {
    let (one, two) = (luminance(one), luminance(two));
    (one.max(two) + 0.05) / (one.min(two) + 0.05)
}

/// [`ratio`] of two sRGB colours given a byte a component, as a sheet's
/// hexadecimal colour and a screen's picture hold them.
#[must_use]
pub fn of_bytes(one: [u8; 3], two: [u8; 3]) -> f64 {
    let scaled = |colour: [u8; 3]| colour.map(|component| f64::from(component) / 255.0);
    ratio(scaled(one), scaled(two))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{linear, of_bytes, ratio};

    /// Boundary (oracle: IEC 61966-2-1:1999's decoding and its published
    /// values): black and white are themselves, the segment's end 0.04045
    /// is 0.04045 / 12.92 from either side within the curve's join, and
    /// mid grey #808080 is 0.21586 of white's light.
    #[test]
    fn black_white_the_segment_s_end_and_mid_grey_decode_as_the_standard_says() {
        assert!(linear(0.0).abs() < 1e-15);
        assert!((linear(1.0) - 1.0).abs() < 1e-12);
        assert!((linear(0.040_45) - 0.040_45 / 12.92).abs() < 1e-15);
        assert!((linear(0.040_450_001) - 0.040_45 / 12.92).abs() < 1e-6);
        assert!((linear(128.0 / 255.0) - 0.215_861).abs() < 1e-6);
    }

    /// Boundary (oracle: WCAG 2.2's definition of the contrast ratio and its
    /// understanding document's worked values): black on white is 21:1
    /// either way round, a colour on itself 1:1, and #767676 on white the
    /// lightest grey at 4.5:1, #777777 the first below it.
    #[test]
    fn black_on_white_is_21_a_colour_on_itself_1_and_767676_the_last_grey_at_4_5() {
        assert!((of_bytes([0; 3], [255; 3]) - 21.0).abs() < 1e-9);
        assert!((of_bytes([255; 3], [0; 3]) - 21.0).abs() < 1e-9);
        assert!((of_bytes([118; 3], [118; 3]) - 1.0).abs() < 1e-12);
        assert!(of_bytes([0x76; 3], [255; 3]) >= 4.5);
        assert!(of_bytes([0x77; 3], [255; 3]) < 4.5);
        assert!((ratio([0.0; 3], [1.0; 3]) - 21.0).abs() < 1e-9);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property (oracle: the curve's form): the decoding rises with the
        /// component and stays within 0 and 1.
        #[test]
        fn the_decoding_rises_and_stays_within_light_s_bounds(
            one in atomos_testkit::floats::within(0.0_f64..=1.0),
            two in atomos_testkit::floats::within(0.0_f64..=1.0),
        ) {
            let (low, high) = (one.min(two), one.max(two));
            prop_assert!(linear(low) <= linear(high));
            prop_assert!((0.0..=1.0).contains(&linear(one)), "{}", linear(one));
        }

        /// Property (oracle: the definition's form, the lighter over the
        /// darker): for any two colours the ratio is the same either way
        /// round, between 1 and 21, 1 for a colour on itself, and no lower
        /// on black for a colour made lighter in every component.
        #[test]
        fn the_ratio_is_symmetric_bounded_and_grows_with_lightness(
            one in any::<[u8; 3]>(),
            two in any::<[u8; 3]>(),
        ) {
            let measured = of_bytes(one, two);
            prop_assert!((measured - of_bytes(two, one)).abs() < 1e-12);
            prop_assert!((1.0..=21.0 + 1e-9).contains(&measured), "{}", measured);
            prop_assert!((of_bytes(one, one) - 1.0).abs() < 1e-12);
            let lighter = [0, 1, 2].map(|at| one[at].max(two[at]));
            prop_assert!(of_bytes(lighter, [0; 3]) >= of_bytes(one, [0; 3]));
        }
    }
}
