// SPDX-License-Identifier: Apache-2.0

//! WCAG 2.2's contrast ratio of two sRGB colours (its definitions of
//! "relative luminance" and "contrast ratio"): from 1 for two colours alike
//! to 21 for black on white, against which success criteria 1.4.3 (text,
//! 4.5:1) and 1.4.11 (shapes, 3:1) are judged.
//!
//! Written once (CONTRIBUTING §5d rule 28): the manual's build checks its
//! themes' colours by it, the desktop's test harness the colours a widget
//! is drawn in, and the release document's tests the page's sheet. It
//! depends on nothing, so that a build tool and the test harnesses, none of
//! which may depend on another, all reach it.

#![forbid(unsafe_code)]

/// WCAG 2.2's relative luminance of an sRGB colour whose components run
/// from 0 to 1.
fn luminance(colour: [f64; 3]) -> f64 {
    let [red, green, blue] = colour.map(|channel| {
        if channel <= 0.040_45 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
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

    use super::{of_bytes, ratio};

    /// Verifies: REQ-DOCUMENT-20. Technique: boundary. Oracle: specification.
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

        /// Verifies: REQ-DOCUMENT-20. Technique: property. Oracle: invariant.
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
