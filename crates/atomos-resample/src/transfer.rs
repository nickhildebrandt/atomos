// SPDX-License-Identifier: Apache-2.0

//! sRGB's transfer (IEC 61966-2-1) taken off a sample and put back on,
//! by tables of the samples' values each way.

/// The steps of the table that puts linear light back into the transfer,
/// for samples of eight bits where not `sixteen`, of sixteen where: fine
/// enough that a step is less than a sample's value where sRGB's transfer
/// is steepest, by black, at 12.92 times linear light's slope: 2^16 steps
/// make the first value of an eight-bit sample above black 19.9 steps
/// wide, 2^20 make a sixteen-bit sample's 1.24 -- where 2^16 would make
/// it a thirteenth of a step, and twelve of every thirteen values by black
/// would never be written.
pub(crate) const fn steps(sixteen: bool) -> usize {
    if sixteen { 1 << 20 } else { 1 << 16 }
}

/// sRGB's transfer taken off an encoded value from nought to one.
fn linear_light(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// Samples taken out of sRGB's transfer and put back into it, by tables.
pub(crate) struct Transfer {
    /// The linear light of each value a sample may take.
    pub(crate) linear: Vec<f32>,
    /// The sample each step of linear light, of [`steps`], is put back as.
    pub(crate) encoded: Vec<u16>,
}

impl Transfer {
    /// The tables for samples of sixteen bits where `sixteen`, of eight
    /// where not.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a sample's value and a step of the table, each within its range by the clamps"
    )]
    pub(crate) fn new(sixteen: bool) -> Self {
        let top: u32 = if sixteen { 65_535 } else { 255 };
        let light = (0..=top)
            .map(|value| linear_light(f64::from(value) / f64::from(top)) as f32)
            .collect();
        // Each value of the sample from the step at which linear light
        // rounds to it on: the first step past the mid-point below it. A
        // step is finer than a value everywhere (`steps`), so each value's
        // first step lies past the one before's, and the table only grows.
        let steps = steps(sixteen);
        let mut encoded = Vec::with_capacity(steps);
        for value in 1..=top {
            let middle = linear_light((f64::from(value) - 0.5) / f64::from(top));
            let step = ((middle * (steps - 1) as f64).ceil() as usize).min(steps);
            encoded.resize(step, (value - 1) as u16);
        }
        encoded.resize(steps, top as u16);
        Self {
            linear: light,
            encoded,
        }
    }
}
