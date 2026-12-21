// SPDX-License-Identifier: GPL-3.0-or-later

//! Step 3: white balance, exposure, the light and the curves.
//!
//! Every one of them maps a channel's value to a new one without looking
//! at its neighbours, so together they are one function per channel,
//! [`toned`], which the render looks up in a table rather than computes:
//! 4,097 values a channel, indexed by the square root of the linear
//! input, which spends the table's resolution on the shadows where the
//! eye sees steps, and interpolated between. The gains of white balance
//! and exposure are applied in linear light; the white and black points,
//! highlights, shadows, contrast and curves on the sRGB-encoded value,
//! where their middle is the eye's middle grey.

use std::f32::consts::TAU;
use std::sync::LazyLock;

use super::Planes;
use crate::colour::{decoded, encoded};
use crate::curve::Curve;
use crate::edit::{Curves, Edit, Light, WhiteBalance};

/// The intervals of a channel's table.
const STEPS: usize = 4096;

/// The 8-bit encoding of every linear value a 16-bit step apart, which
/// the render looks its output up in: within one step of the exact
/// rounding, at a table lookup's cost instead of a power's.
pub(super) static ENCODING: LazyLock<Vec<u8>> = LazyLock::new(|| {
    (0..=u16::MAX)
        .map(|step| crate::colour::byte(f32::from(step) / 65_535.0))
        .collect()
});

/// The 8-bit encoding of a linear value, from [`ENCODING`].
pub(super) fn encoded_byte(table: &[u8], linear: f32) -> u8 {
    // Clamped to 0 to 1 and scaled, the index is within the table; a NaN
    // is cast to 0, black.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to the table's length above"
    )]
    let place = (linear.clamp(0.0, 1.0) * 65_535.0 + 0.5) as usize;
    table[place.min(table.len() - 1)]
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

/// One channel's tone, as a function: `linear` multiplied by `gain`, then
/// the light and the master and channel curves, back in linear light.
/// The definition the tables are made from, and a test's reference.
#[must_use]
pub(super) fn toned(light: &Light, master: &Curve, channel: &Curve, gain: f32, linear: f32) -> f32 {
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
    decoded(channel.at(master.at(value.clamp(0.0, 1.0))))
}

/// The tables of the three channels; none where the tone changes nothing.
pub(super) struct Tone {
    tables: Option<[Vec<f32>; 3]>,
}

impl Tone {
    /// The tables of `edit`'s white balance, light and curves.
    pub(super) fn new(edit: &Edit) -> Self {
        if edit.light == Light::default()
            && edit.white_balance == WhiteBalance::default()
            && edit.curves == Curves::default()
        {
            return Self { tables: None };
        }
        let exposure = edit.light.exposure.exp2();
        let gains = edit.white_balance.gains().map(|gain| gain * exposure);
        let curves = [&edit.curves.red, &edit.curves.green, &edit.curves.blue];
        let table = |channel: usize| -> Vec<f32> {
            (0..=STEPS)
                .map(|step| {
                    #[expect(clippy::cast_precision_loss, reason = "at most 4,096")]
                    let root = step as f32 / STEPS as f32;
                    toned(
                        &edit.light,
                        &edit.curves.master,
                        curves[channel],
                        gains[channel],
                        root * root,
                    )
                })
                .collect()
        };
        Self {
            tables: Some([table(0), table(1), table(2)]),
        }
    }

    /// `planes` toned.
    pub(super) fn apply(&self, planes: &mut Planes) {
        let Some([red, green, blue]) = &self.tables else {
            return;
        };
        for (plane, table) in [
            (&mut planes.red, red),
            (&mut planes.green, green),
            (&mut planes.blue, blue),
        ] {
            for value in plane.iter_mut() {
                *value = looked_up(table, *value);
            }
        }
    }
}

/// A table's value at `linear`, interpolated.
fn looked_up(table: &[f32], linear: f32) -> f32 {
    #[expect(clippy::cast_precision_loss, reason = "at most 4,096")]
    let position = linear.clamp(0.0, 1.0).sqrt() * STEPS as f32;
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

#[cfg(test)]
mod tests {
    use super::{ENCODING, alpha_byte, encoded_byte, toned};
    use crate::colour::byte;
    use crate::curve::Curve;
    use crate::edit::Light;

    #[test]
    fn the_encoding_table_rounds_as_the_transfer_does() {
        for step in 0..=1000_u16 {
            let linear = f32::from(step) / 1000.0;
            let exact = i32::from(byte(linear));
            let table = i32::from(encoded_byte(&ENCODING, linear));
            assert!((exact - table).abs() <= 1, "at {linear}");
        }
        assert_eq!(encoded_byte(&ENCODING, f32::NAN), 0);
        assert_eq!(alpha_byte(2.0), 255);
    }

    #[test]
    fn neutral_light_leaves_a_value_as_it_is() {
        let identity = Curve::identity();
        for step in 0..=100_u16 {
            let linear = f32::from(step) / 100.0;
            let value = toned(&Light::default(), &identity, &identity, 1.0, linear);
            assert!((value - linear).abs() < 1e-5);
        }
    }

    #[test]
    fn one_stop_of_exposure_doubles_the_light() {
        let identity = Curve::identity();
        let doubled = toned(&Light::default(), &identity, &identity, 2.0, 0.1);
        assert!((doubled - 0.2).abs() < 1e-5);
    }

    #[test]
    fn every_light_keeps_the_tones_in_order() {
        let identity = Curve::identity();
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
                let value = toned(&light, &identity, &identity, 1.0, f32::from(step) / 2000.0);
                assert!(value >= previous - 1e-6);
                previous = value;
            }
        }
    }
}
