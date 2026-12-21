// SPDX-License-Identifier: GPL-3.0-or-later

//! Step 5: sharpening, an unsharp mask of the luminance.
//!
//! The square root of the luminance -- near enough the eye's lightness --
//! is blurred by a Gaussian of the radius asked, and the difference
//! between it and its blur is added back, scaled by the amount. Each
//! pixel's three channels are then scaled together by the change of its
//! luminance, so sharpening adds no colour fringes. The radius is the
//! full-size picture's: a proxy at half the scale blurs by half as many of
//! its own pixels.

use super::Planes;
use super::convolution::convolved;
use crate::colour;
use crate::edit::{Scalar, Sharpening};

/// The reach of the widest sharpening at `scale`: the margin a renderer
/// samples with, so that a change of the sharpening never samples again.
pub(super) fn widest_reach(scale: f64) -> u32 {
    reach(
        Sharpening {
            amount: 1.0,
            radius: *Scalar::SharpenRadius.range().end(),
        },
        scale,
    )
}

/// How far the blur reaches from a pixel, in pixels of the canvas at
/// `scale`: three standard deviations.
pub(super) fn reach(sharpening: Sharpening, scale: f64) -> u32 {
    if sharpening.amount == 0.0 {
        return 0;
    }
    let deviation = f64::from(sharpening.radius) * scale;
    // At most three times a radius of 3 pixels, rounded up.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "from 0 to 9"
    )]
    let reach = (3.0 * deviation).ceil() as u32;
    reach
}

/// `planes` sharpened as `sharpening` asks, at a render's `scale`.
pub(super) fn apply(planes: &mut Planes, sharpening: Sharpening, scale: f64) {
    let reach = reach(sharpening, scale);
    if reach == 0 {
        return;
    }
    #[expect(clippy::cast_possible_truncation, reason = "a radius from 0 to 3")]
    let deviation = (f64::from(sharpening.radius) * scale) as f32;
    let kernel = gaussian(deviation, reach);
    let lightness: Vec<f32> = planes
        .red
        .iter()
        .zip(&planes.green)
        .zip(&planes.blue)
        .map(|((red, green), blue)| colour::luminance(*red, *green, *blue).max(0.0).sqrt())
        .collect();
    let blurred = blurred(&lightness, planes.width, planes.height, &kernel);
    for (place, (sharp, soft)) in lightness.iter().zip(&blurred).enumerate() {
        if *sharp <= 1e-4 {
            continue;
        }
        let raised = (sharp + sharpening.amount * (sharp - soft)).max(0.0);
        let ratio = (raised / sharp).powi(2);
        planes.red[place] *= ratio;
        planes.green[place] *= ratio;
        planes.blue[place] *= ratio;
    }
}

/// The weights of a Gaussian of standard deviation `deviation`, `reach`
/// either side of its centre, summing to one.
fn gaussian(deviation: f32, reach: u32) -> Vec<f32> {
    let reach = i64::from(reach);
    let weights: Vec<f32> = (-reach..=reach)
        .map(|offset| {
            #[expect(clippy::cast_precision_loss, reason = "at most 9")]
            let offset = offset as f32;
            (-(offset * offset) / (2.0 * deviation * deviation)).exp()
        })
        .collect();
    let sum: f32 = weights.iter().sum();
    weights.iter().map(|weight| weight / sum).collect()
}

/// `plane` blurred by `kernel` along rows, then columns, the edges
/// extended.
fn blurred(plane: &[f32], width: usize, height: usize, kernel: &[f32]) -> Vec<f32> {
    let (mut down, mut across) = (vec![0.0_f32; plane.len()], vec![0.0_f32; plane.len()]);
    convolved(plane, &mut down, &mut across, (width, height), kernel, 1);
    down
}

#[cfg(test)]
mod tests {
    use super::{blurred, gaussian, reach};
    use crate::edit::Sharpening;

    #[test]
    fn the_reach_follows_the_radius_and_the_scale() {
        assert_eq!(reach(Sharpening::default(), 1.0), 0);
        let sharpening = Sharpening {
            amount: 1.0,
            radius: 2.0,
        };
        assert_eq!(reach(sharpening, 1.0), 6);
        assert_eq!(reach(sharpening, 0.25), 2);
    }

    #[test]
    fn a_gaussian_sums_to_one_and_a_flat_plane_stays_flat() {
        let kernel = gaussian(1.0, 3);
        assert_eq!(kernel.len(), 7);
        assert!((kernel.iter().sum::<f32>() - 1.0).abs() < 1e-6);
        let flat = vec![0.5_f32; 30];
        assert!(
            blurred(&flat, 6, 5, &kernel)
                .iter()
                .all(|value| (value - 0.5).abs() < 1e-6)
        );
    }
}
