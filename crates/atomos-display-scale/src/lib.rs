// SPDX-License-Identifier: Apache-2.0

//! The scale a monitor is shown at
//! ([decision 0341](../../../docs/decisions/0341-every-set-of-monitors-remembered.md),
//! REQ-DISPLAY-12): [`Scale`], in 120ths, as `wp_fractional_scale_v1` says
//! a scale -- 120 is one logical pixel a pixel, 150 is one and a quarter.
//!
//! It is the one type of a scale, from where it is decided to where it is
//! drawn: `atomos-monitor` chooses it for a monitor no person set one for
//! and keeps the one a person set; the compositor gives it to the output's
//! state in `atomos-wayland`, which tells it to every client --
//! `wp_fractional_scale_v1` as it is, `wl_output.scale` and
//! `wl_surface.preferred_buffer_scale` as its ceiling --; and the
//! compositor draws the scene at it; an application's user interface
//! snaps its scene's edges, glyph places and radii by it
//! ([`Scale::physical_in_parts`], `atomos-scene`, decision 0393). So no
//! part of the desktop holds a scale of another kind, and none rounds it
//! differently.
//!
//! It depends on nothing, and is Apache-2.0 (CONTRIBUTING §11), so that
//! the GPL `atomos-monitor` and compositor and the Apache `atomos-wayland`
//! all reach it: a leaf, as `atomos-motion` and `atomos-palette` are.
//!
//! ```
//! use atomos_display_scale::Scale;
//!
//! let scale = Scale::from_120ths(150).expect("one and a quarter lies within 1 to 4");
//! assert_eq!(scale.integer(), 2);
//! assert_eq!(scale.physical(100), 125);
//! assert_eq!(scale.logical((2560, 1600)), Some((2048, 1280)));
//! assert_eq!(Scale::from_120ths(100), None);
//! ```

#![forbid(unsafe_code)]

/// The scale a monitor shows the logical space at, in 120ths, as
/// `wp_fractional_scale_v1` says a scale: 120 is one logical pixel a pixel,
/// 150 is one and a quarter. None is below 1 ([`Scale::ONE`]) or above 4
/// ([`Scale::LARGEST`]): no scale outside is chosen, offered, remembered or
/// drawn.
///
/// Smithay's `output::Scale` keeps a fractional scale as an `f64`, which
/// the protocol's 120ths round; here the 120ths are the scale itself, so
/// what a client is told is what the compositor draws at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scale(u32);

impl Scale {
    /// Scale 1: one logical pixel a pixel.
    pub const ONE: Self = Self(120);

    /// The largest scale, 4: Mutter's largest too.
    pub const LARGEST: Self = Self(480);

    /// The scale of `value` 120ths, from 1 ([`Scale::ONE`]) to 4
    /// ([`Scale::LARGEST`]); none outside.
    #[must_use]
    pub const fn from_120ths(value: u32) -> Option<Self> {
        if value >= Self::ONE.0 && value <= Self::LARGEST.0 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The scale in 120ths, as `wp_fractional_scale_v1` says it.
    #[must_use]
    pub const fn in_120ths(self) -> u32 {
        self.0
    }

    /// The whole scale a client without fractional scaling is told: the
    /// ceiling, so that it draws at least as many pixels as are shown --
    /// as Mutter tells `wl_output.scale` (`ceilf` of the logical monitor's
    /// scale, `meta-wayland-outputs.c`) and `KWin` and Mutter tell
    /// `wl_surface.preferred_buffer_scale` (`std::ceil`, `ceil`). The
    /// protocol's text sets no rounding. From 1 to 4.
    #[must_use]
    pub const fn integer(self) -> i32 {
        self.0.div_ceil(120).cast_signed()
    }

    /// A logical length or coordinate in pixels at this scale, rounded to
    /// the nearest, a half away from zero -- Smithay's
    /// `to_physical_precise_round`, in exact integers: `logical * scale /
    /// 120`. Held to what `i32` says.
    #[must_use]
    pub fn physical(self, logical: i32) -> i32 {
        let product = i128::from(logical) * i128::from(self.0);
        let rounded = if product >= 0 {
            (product + 60) / 120
        } else {
            -((-product + 60) / 120)
        };
        i32::try_from(rounded.clamp(i128::from(i32::MIN), i128::from(i32::MAX))).unwrap_or_default()
    }

    /// A logical coordinate or length, whole or fractional, in `parts`ths
    /// of a pixel at this scale, the nearest, a half away from zero as
    /// [`Scale::physical`] rounds: with `parts` 1 an edge on its pixel -- a
    /// whole `logical` on [`Scale::physical`]'s --, with 4 a glyph's place
    /// across at a quarter pixel, with 64 a corner's radius, as the user
    /// interface's scene holds them (decision 0393). The whole product is
    /// taken before the one division by 120, so a half is exactly a half
    /// for every `parts` up to 2^20. None where `logical` is no finite
    /// number, `parts` is 0 or the result lies beyond `i32`.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a whole number within the range of i32, checked before it is cast"
    )]
    pub fn physical_in_parts(self, logical: f32, parts: u32) -> Option<i32> {
        let product = f64::from(logical) * f64::from(self.0) * f64::from(parts);
        let rounded = (product / 120.0).round();
        let within = rounded >= f64::from(i32::MIN) && rounded <= f64::from(i32::MAX);
        (parts > 0 && within).then_some(rounded as i32)
    }

    /// The logical length of `pixels` shown at this scale, rounded to the
    /// nearest, never below nought: exact for every scale a monitor is
    /// given, which divides its mode into whole logical pixels
    /// ([`Scale::logical`]). Never more than `pixels.max(0)`, since no
    /// scale is below 1.
    #[must_use]
    pub fn logical_length(self, pixels: i32) -> i32 {
        let product = i64::from(pixels.max(0)) * 120;
        let scale = i64::from(self.0);
        i32::try_from((product + scale / 2) / scale).unwrap_or(i32::MAX)
    }

    /// The logical size `size` pixels make at this scale, where both of its
    /// sides come out whole; none where one does not, which no scale shown
    /// may leave.
    #[must_use]
    pub fn logical(self, size: (u32, u32)) -> Option<(u32, u32)> {
        let (width, height) = (size.0.checked_mul(120)?, size.1.checked_mul(120)?);
        (width % self.0 == 0 && height % self.0 == 0).then(|| (width / self.0, height / self.0))
    }
}

impl std::fmt::Display for Scale {
    /// The scale as a person reads it, to three decimals at the most:
    /// `1`, `1.25`, `1.333`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let thousandths = (self.0 * 1000 + 60) / 120;
        let (whole, fraction) = (thousandths / 1000, thousandths % 1000);
        if fraction == 0 {
            return write!(formatter, "{whole}");
        }
        let digits = format!("{fraction:03}");
        write!(formatter, "{whole}.{}", digits.trim_end_matches('0'))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::Scale;

    fn in_120ths(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale")
    }

    /// Verifies: REQ-DISPLAY-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_scale_is_one_of_the_120ths_from_1_to_4() {
        let made: Vec<Option<u32>> = [0, 119, 120, 121, 479, 480, 481, u32::MAX]
            .into_iter()
            .map(|value| Scale::from_120ths(value).map(Scale::in_120ths))
            .collect();
        assert_eq!(
            made,
            [
                None,
                None,
                Some(120),
                Some(121),
                Some(479),
                Some(480),
                None,
                None
            ]
        );
        assert_eq!(Scale::from_120ths(120), Some(Scale::ONE));
        assert_eq!(Scale::from_120ths(480), Some(Scale::LARGEST));
    }

    /// Verifies: REQ-DISPLAY-12. Technique: partition. Oracle: specification.
    #[test]
    fn a_scale_reads_as_a_person_reads_it() {
        let said: Vec<String> = [120, 144, 150, 160, 200, 216, 240, 121, 480]
            .into_iter()
            .map(|value| in_120ths(value).to_string())
            .collect();
        assert_eq!(
            said,
            [
                "1", "1.2", "1.25", "1.333", "1.667", "1.8", "2", "1.008", "4"
            ]
        );
    }

    /// Verifies: REQ-DISPLAY-12. Technique: boundary. Oracle: specification.
    #[test]
    fn the_whole_scale_is_the_ceiling() {
        // Boundaries: each whole scale, a 120th either side of it.
        let ceilings: Vec<i32> = [120, 121, 239, 240, 241, 359, 360, 361, 480]
            .into_iter()
            .map(|value| in_120ths(value).integer())
            .collect();
        assert_eq!(ceilings, [1, 2, 2, 2, 3, 3, 3, 4, 4]);
    }

    /// Verifies: REQ-DISPLAY-12. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_logical_length_is_rounded_to_the_nearest_pixel_a_half_away_from_zero() {
        // 1.25: 1 is 1.25, 2 is 2.5 (up), -2 is -2.5 (down), 4 is 5.
        let quarter = in_120ths(150);
        let mapped: Vec<i32> = [0, 1, 2, 3, 4, -1, -2, -3]
            .into_iter()
            .map(|logical| quarter.physical(logical))
            .collect();
        assert_eq!(mapped, [0, 1, 3, 4, 5, -1, -3, -4]);
        // At its ends, held to i32.
        assert_eq!(Scale::LARGEST.physical(i32::MAX), i32::MAX);
        assert_eq!(Scale::LARGEST.physical(i32::MIN), i32::MIN);
        assert_eq!(Scale::ONE.physical(i32::MIN), i32::MIN);
    }

    /// Verifies: REQ-DISPLAY-12. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_fractional_coordinate_is_rounded_to_the_nearest_part_of_a_pixel() {
        // 1.25: 2 is 2.5 pixels, up; -2 is -2.5, down; 0.4 is half a pixel.
        let quarter = in_120ths(150);
        let edges: Vec<Option<i32>> = [2.0, -2.0, 0.4, -0.4, 0.39, 1.0]
            .into_iter()
            .map(|logical| quarter.physical_in_parts(logical, 1))
            .collect();
        assert_eq!(
            edges,
            [Some(3), Some(-3), Some(1), Some(-1), Some(0), Some(1)]
        );
        // Quarter pixels: 10.375 is 41.5 quarters, away from zero.
        assert_eq!(Scale::ONE.physical_in_parts(10.375, 4), Some(42));
        assert_eq!(Scale::ONE.physical_in_parts(-10.375, 4), Some(-42));
        assert_eq!(Scale::ONE.physical_in_parts(10.3, 4), Some(41));
        // Sixty-fourths: 6 at 1.75 are 10.5 pixels.
        assert_eq!(in_120ths(210).physical_in_parts(6.0, 64), Some(672));
        // No part, no number, or past i32: none.
        assert_eq!(Scale::ONE.physical_in_parts(1.0, 0), None);
        assert_eq!(Scale::ONE.physical_in_parts(f32::NAN, 1), None);
        assert_eq!(Scale::ONE.physical_in_parts(f32::INFINITY, 1), None);
        assert_eq!(Scale::ONE.physical_in_parts(f32::NEG_INFINITY, 1), None);
        assert_eq!(
            Scale::ONE.physical_in_parts(2_147_483_520.0, 1),
            Some(2_147_483_520)
        );
        assert_eq!(Scale::ONE.physical_in_parts(2_147_483_648.0, 1), None);
        assert_eq!(
            Scale::ONE.physical_in_parts(-2_147_483_648.0, 1),
            Some(i32::MIN)
        );
        assert_eq!(in_120ths(240).physical_in_parts(-2_147_483_648.0, 1), None);
    }

    /// Verifies: REQ-DISPLAY-12. Technique: differential, exhaustive. Oracle: reference.
    #[test]
    fn a_whole_coordinate_in_whole_pixels_is_the_physical_pixel() {
        // Every scale, over two cycles of 120 each side of nought: every
        // tie each scale has.
        for value in 120..=480 {
            let scale = in_120ths(value);
            for logical in -240_i16..=240 {
                assert_eq!(
                    scale.physical_in_parts(f32::from(logical), 1),
                    Some(scale.physical(logical.into())),
                    "{logical} at {value}/120"
                );
            }
        }
    }

    /// Verifies: REQ-DISPLAY-12. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_mode_s_logical_length_is_exact_where_the_scale_divides_it() {
        let lengths = |scale: Scale, (width, height): (i32, i32)| {
            (scale.logical_length(width), scale.logical_length(height))
        };
        assert_eq!(lengths(in_120ths(200), (2560, 1600)), (1536, 960));
        assert_eq!(lengths(in_120ths(144), (1920, 1080)), (1600, 900));
        // Where it does not, the nearest; never below nought, never above
        // the pixels where they are any.
        assert_eq!(lengths(in_120ths(150), (1366, -5)), (1093, 0));
        assert_eq!(Scale::ONE.logical_length(i32::MAX), i32::MAX);
        // The exact size where it is whole, and none where it is not.
        assert_eq!(in_120ths(144).logical((1920, 1080)), Some((1600, 900)));
        assert_eq!(in_120ths(150).logical((1366, 768)), None);
        assert_eq!(Scale::ONE.logical((u32::MAX, 1)), None);
        assert_eq!(Scale::ONE.logical((1, u32::MAX)), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DISPLAY-12. Technique: property. Oracle: invariant.
        #[test]
        fn a_logical_coordinate_maps_onto_a_pixel_and_back_without_loss(
            value in 120_u32..=480,
            logical in -100_000_i32..100_000,
        ) {
            // Invariant: at a scale of 1 or more, a pixel is at most half a
            // pixel from where the coordinate lies -- half a logical pixel
            // or less -- so the nearest logical pixel to it is the
            // coordinate itself.
            let scale = in_120ths(value);
            let physical = i64::from(scale.physical(logical));
            let exact = i64::from(logical) * i64::from(value);
            prop_assert!((physical * 120 - exact).abs() <= 60);
            let back = (physical * 120 * 2 + i64::from(value)).div_euclid(2 * i64::from(value));
            prop_assert_eq!(back, i64::from(logical));
        }

        /// Verifies: REQ-DISPLAY-12. Technique: differential, property. Oracle: reference.
        #[test]
        fn any_whole_coordinate_in_parts_is_the_physical_pixel_in_parts(
            value in 120_u32..=480,
            logical in -4_194_304_i32..=4_194_304,
            parts in proptest::sample::select(vec![1_i32, 2, 4, 64]),
        ) {
            // A whole coordinate in parts of a pixel at a scale is that
            // coordinate times the parts in whole pixels at it: so
            // `physical`, in exact integers, is the oracle. Below 2^22
            // times 64 at a scale of 4 the pixels stay below 2^30.
            let scale = in_120ths(value);
            #[expect(clippy::cast_precision_loss, reason = "a whole number no larger than 2^22, exact in a float")]
            let exactly = logical as f32;
            prop_assert_eq!(
                scale.physical_in_parts(exactly, parts.unsigned_abs()),
                Some(scale.physical(logical * parts))
            );
        }

        /// Verifies: REQ-DISPLAY-12. Technique: property. Oracle: invariant.
        #[test]
        fn mapping_keeps_the_order_of_coordinates(
            value in 120_u32..=480,
            one in -100_000_i32..100_000,
            other in -100_000_i32..100_000,
        ) {
            let scale = in_120ths(value);
            let (low, high) = (one.min(other), one.max(other));
            prop_assert!(scale.physical(low) <= scale.physical(high));
        }

        /// Verifies: REQ-DISPLAY-12. Technique: property. Oracle: invariant.
        #[test]
        fn a_mode_whole_at_its_scale_is_measured_alike_exactly_and_rounded(
            value in 120_u32..=480,
            across in 0_u32..4000,
            down in 0_u32..4000,
        ) {
            // A mode the scale divides, built from its logical size: the
            // pixels are a whole number of the scale's smallest step,
            // `value / gcd(value, 120)` pixels for every `120 / gcd`
            // logical ones. The exact size and the rounded length agree
            // on it, so the painter and the configuration measure a
            // monitor alike.
            let scale = in_120ths(value);
            let common = (1..=120_u32)
                .rev()
                .find(|d| value % d == 0 && 120 % d == 0)
                .expect("1 divides both");
            let (step, logical_step) = (value / common, 120 / common);
            let (width, height) = (across * step, down * step);
            let expected = (across * logical_step, down * logical_step);
            prop_assert_eq!(scale.logical((width, height)), Some(expected));
            let pixels = |length: u32| i32::try_from(length).expect("small");
            prop_assert_eq!(
                (scale.logical_length(pixels(width)), scale.logical_length(pixels(height))),
                (pixels(expected.0), pixels(expected.1))
            );
        }
    }
}
