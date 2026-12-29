// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Step 3: white balance, exposure, the light and the curves.
//!
//! Every one of them maps a channel's value to a new one without looking
//! at its neighbours, so together they are one function per channel,
//! [`toned`], which the render looks up in a table rather than computes:
//! [`ENTRIES`] values a channel, indexed by the square root of the linear
//! input -- the coding of the kept planes ([`super::Coded`]), which spends
//! the table's resolution on the shadows where the eye sees steps -- and
//! interpolated between, once for each of the 65,536 codes, so that a
//! pixel's channel is one load. The gains of white balance and exposure are
//! applied in linear light; the white and black points, highlights,
//! shadows, contrast and curves on the sRGB-encoded value, where their
//! middle is the eye's middle grey. A style's curves come before the
//! person's, each set blended with the identity by its intensity.

use std::f32::consts::TAU;
use std::sync::LazyLock;

use crate::colour::{decoded, encoded};
use crate::edit::{Adjustments, Curves, Light, WhiteBalance};

/// The intervals of a channel's table.
const STEPS: usize = 4096;

/// The entries of a channel's table: both ends of every interval.
pub(super) const ENTRIES: usize = STEPS + 1;

/// The largest square-root code of a kept value ([`super::Coded`]).
pub(super) const CODES: f32 = 65_535.0;

/// The 8-bit encoding of every linear value a 16-bit step apart, which
/// the render looks its output up in: within one step of the exact
/// rounding, at a table lookup's cost instead of a power's (an encoding
/// computed in vector lanes, a logarithm and a power of two, was measured
/// at more than twice the table's time; measurement 0175).
pub(super) static ENCODING: LazyLock<Vec<u8>> = LazyLock::new(|| {
    (0..=u16::MAX)
        .map(|step| crate::colour::byte(f32::from(step) / 65_535.0))
        .collect()
});

/// The 8-bit encoding of a linear value, from [`ENCODING`]: the index
/// computed in 32-bit integers, which a processor converts eight lanes at
/// a time, and only the table's load left to each lane.
#[expect(
    clippy::inline_always,
    reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
)]
#[inline(always)]
pub(super) fn encoded_byte(table: &[u8], linear: f32) -> u8 {
    // Clamped to 0 to 1 and scaled, the index is within the table; a NaN
    // is cast to 0, black.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to 0 to 65,535.5, the cast saturating"
    )]
    let place = (linear.clamp(0.0, 1.0) * 65_535.0 + 0.5) as i32;
    #[expect(clippy::cast_sign_loss, reason = "held to 0 to 65,535")]
    let place = place.clamp(0, 65_535) as usize;
    table[place]
}

/// An alpha from 0 to 1 as a byte.
pub(super) fn alpha_byte(alpha: f32) -> u8 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0 to 255 above"
    )]
    let byte = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    byte
}

/// A set of curves at an intensity: what a channel's value passes through
/// after the light.
#[derive(Debug, Clone, Copy)]
pub(super) struct Curving<'a> {
    /// The curves.
    pub(super) curves: &'a Curves,
    /// How much of them, 0 to 1.
    pub(super) intensity: f32,
}

/// One channel's tone, as a function: `linear` multiplied by `gain`, then
/// the light, then each set of `curves` -- its master curve and then the
/// curve of `channel`, 0 to 2 for red to blue -- blended with the identity
/// by its intensity, back in linear light. The definition the tables are
/// made from, and a test's reference.
#[must_use]
pub(super) fn toned(
    light: &Light,
    curves: &[Curving<'_>],
    channel: usize,
    gain: f32,
    linear: f32,
) -> f32 {
    let white = 1.0 - 0.25 * light.whites;
    let black = -0.1 * light.blacks;
    let mut value = ((encoded(linear * gain) - black) / (white - black)).clamp(0.0, 1.0);
    // Shadows and highlights: a cubic bump each, peaking at a third and at
    // two thirds, zero at black and white; their amplitude keeps the
    // function rising.
    let shadows = value * (1.0 - value) * (1.0 - value) * 6.75;
    let highlights = value * value * (1.0 - value) * 6.75;
    value += 0.12 * (light.shadows * shadows + light.highlights * highlights);
    // Contrast: an S around the middle, rising wherever its strength is
    // below one.
    value -= 0.75 * light.contrast * (TAU * value).sin() / TAU;
    value = value.clamp(0.0, 1.0);
    for curving in curves {
        let own = [
            &curving.curves.red,
            &curving.curves.green,
            &curving.curves.blue,
        ][channel.min(2)];
        let through = own.at(curving.curves.master.at(value));
        value += curving.intensity * (through - value);
    }
    decoded(value)
}

/// The number of square-root codes of a kept value.
pub(super) const CODE_COUNT: usize = 65_536;

/// The tone of every code of the three channels; none where the tone
/// changes nothing.
pub(super) struct Tone {
    tables: Option<[Vec<f32>; 3]>,
}

impl Tone {
    /// The tables of `adjustments`' white balance, light and curves, with
    /// `style`'s curves, at its intensity, before them.
    pub(super) fn new(adjustments: &Adjustments, style: Option<Curving<'_>>) -> Self {
        let style =
            style.filter(|curving| curving.intensity > 0.0 && curving.curves != &Curves::default());
        if adjustments.light == Light::default()
            && adjustments.white_balance == WhiteBalance::default()
            && adjustments.curves == Curves::default()
            && style.is_none()
        {
            return Self { tables: None };
        }
        let exposure = adjustments.light.exposure.exp2();
        let gains = adjustments
            .white_balance
            .gains()
            .map(|gain| gain * exposure);
        let curves: Vec<Curving<'_>> = style
            .into_iter()
            .chain([Curving {
                curves: &adjustments.curves,
                intensity: 1.0,
            }])
            .collect();
        let table = |channel: usize| {
            #[expect(
                clippy::large_stack_arrays,
                reason = "16 KiB, boxed, so that the loop indexes an array whose length the compiler knows"
            )]
            let mut table = Box::new([0.0; ENTRIES]);
            for (step, entry) in table.iter_mut().enumerate() {
                #[expect(clippy::cast_precision_loss, reason = "at most 4,096")]
                let root = step as f32 / STEPS as f32;
                *entry = toned(
                    &adjustments.light,
                    &curves,
                    channel,
                    gains[channel],
                    root * root,
                );
            }
            (0..=u16::MAX)
                .map(|code| looked_up(&table, code))
                .collect::<Vec<f32>>()
        };
        Self {
            tables: Some([table(0), table(1), table(2)]),
        }
    }

    /// The three channels' tables of [`CODE_COUNT`] values, each the
    /// tone of a code, if the tone changes anything.
    pub(super) fn tables(&self) -> Option<&[Vec<f32>; 3]> {
        self.tables.as_ref()
    }
}

/// A table's value at a kept value's square-root code, interpolated.
pub(super) fn looked_up(table: &[f32; ENTRIES], code: u16) -> f32 {
    #[expect(clippy::cast_precision_loss, reason = "at most 4,096")]
    let position = f32::from(code) * (STEPS as f32 / CODES);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "from 0 to 4,096"
    )]
    let lower = (position as usize).min(STEPS - 1);
    #[expect(clippy::cast_precision_loss, reason = "at most 4,096")]
    let fraction = position - lower as f32;
    table[lower] + fraction * (table[lower + 1] - table[lower])
}

/// The linear value of a kept value's square-root code, where the tone
/// changes nothing.
#[expect(
    clippy::inline_always,
    reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
)]
#[inline(always)]
pub(super) fn decoded_code(code: u16) -> f32 {
    let root = f32::from(code) / CODES;
    root * root
}

#[cfg(test)]
mod tests {
    use super::{
        CODE_COUNT, Curving, ENCODING, Tone, alpha_byte, decoded_code, encoded_byte, looked_up,
        toned,
    };
    use crate::colour::byte;
    use crate::curve::{Curve, Point};
    use crate::edit::{Adjustments, Curves, Light};

    #[test]
    fn the_encoding_table_rounds_as_the_transfer_does() {
        for step in 0..=1000_u16 {
            let linear = f32::from(step) / 1000.0;
            let exact = i32::from(byte(linear));
            let table = i32::from(encoded_byte(&ENCODING, linear));
            assert!((exact - table).abs() <= 1, "at {linear}");
        }
        assert_eq!(encoded_byte(&ENCODING, f32::NAN), 0);
        assert_eq!(encoded_byte(&ENCODING, 2.0), 255);
        assert_eq!(encoded_byte(&ENCODING, -1.0), 0);
    }

    #[test]
    fn an_alpha_is_clamped_to_a_byte() {
        assert_eq!(alpha_byte(2.0), 255);
        assert_eq!(alpha_byte(-1.0), 0);
        assert_eq!(alpha_byte(0.5), 128);
    }

    #[test]
    fn neutral_light_leaves_a_value_as_it_is() {
        for step in 0..=100_u16 {
            let linear = f32::from(step) / 100.0;
            let value = toned(&Light::default(), &[], 0, 1.0, linear);
            assert!((value - linear).abs() < 1e-5);
        }
    }

    #[test]
    fn one_stop_of_exposure_doubles_the_light() {
        let doubled = toned(&Light::default(), &[], 1, 2.0, 0.1);
        assert!((doubled - 0.2).abs() < 1e-5);
    }

    #[test]
    fn every_light_keeps_the_tones_in_order() {
        for extreme in [-1.0, 1.0] {
            let light = Light {
                exposure: 0.0,
                contrast: extreme,
                highlights: extreme,
                shadows: -extreme,
                whites: extreme,
                blacks: -extreme,
            };
            let mut previous = -1.0;
            for step in 0..=2000_u16 {
                let value = toned(&light, &[], 2, 1.0, f32::from(step) / 2000.0);
                assert!(value >= previous - 1e-6);
                previous = value;
            }
        }
    }

    #[test]
    fn a_curve_set_is_blended_with_the_identity_by_its_intensity() {
        let curves = Curves {
            master: Curve::new(&[Point { x: 0.0, y: 0.2 }, Point { x: 1.0, y: 1.0 }])
                .expect("a curve"),
            ..Curves::default()
        };
        let black = |intensity: f32| {
            toned(
                &Light::default(),
                &[Curving {
                    curves: &curves,
                    intensity,
                }],
                0,
                1.0,
                0.0,
            )
        };
        assert!(black(0.0).abs() < 1e-6);
        // Half of a lift to 0.2, encoded: 0.1, decoded.
        assert!((black(0.5) - crate::colour::decoded(0.1)).abs() < 1e-5);
        assert!((black(1.0) - crate::colour::decoded(0.2)).abs() < 1e-5);
    }

    #[test]
    fn a_style_s_curves_alone_make_tables_and_none_make_none() {
        let curves = Curves {
            red: Curve::new(&[Point { x: 0.5, y: 0.6 }]).expect("a curve"),
            ..Curves::default()
        };
        let neutral = Adjustments::default();
        assert!(Tone::new(&neutral, None).tables().is_none());
        let off = Curving {
            curves: &curves,
            intensity: 0.0,
        };
        assert!(Tone::new(&neutral, Some(off)).tables().is_none());
        let on = Curving {
            curves: &curves,
            intensity: 1.0,
        };
        let tone = Tone::new(&neutral, Some(on));
        let tables = tone.tables().expect("tables");
        // Red is raised at its middle, green and blue are not.
        let middle = usize::from(u16::MAX / 2);
        assert!(tables[0][middle] > decoded_code(u16::MAX / 2) + 0.01);
        assert!((tables[1][middle] - decoded_code(u16::MAX / 2)).abs() < 1e-4);
    }

    #[test]
    fn a_code_is_looked_up_between_the_table_s_entries() {
        let tone = Tone::new(
            &Adjustments {
                light: Light {
                    exposure: 1.0,
                    ..Light::default()
                },
                ..Adjustments::default()
            },
            None,
        );
        let tables = tone.tables().expect("tables");
        assert!(tables.iter().all(|table| table.len() == CODE_COUNT));
        for code in (0..=u16::MAX).step_by(97) {
            let linear = decoded_code(code);
            let exact = (2.0 * linear).min(1.0);
            let value = tables[1][usize::from(code)];
            assert!((value - exact).abs() < 2e-3 * exact.max(1e-3), "at {code}");
        }
        assert!((tables[1][CODE_COUNT - 1] - 1.0).abs() < 1e-6);
        assert!(tables[1][0].abs() < 1e-9);
        // Between two entries of the definition's table, a code is the
        // straight line between them.
        let table: Box<[f32; super::ENTRIES]> = (0..super::ENTRIES)
            .map(|step| f32::from(u16::try_from(step).expect("a step")))
            .collect::<Vec<f32>>()
            .try_into()
            .expect("a table");
        assert!((looked_up(&table, 8) - 0.5).abs() < 1e-3);
    }
}
