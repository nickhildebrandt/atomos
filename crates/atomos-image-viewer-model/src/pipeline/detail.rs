// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Step 5: sharpening, an unsharp mask of the luminance.
//!
//! The square root of the luminance -- near enough the eye's lightness --
//! is blurred by a Gaussian of the radius asked, and the difference
//! between it and its blur is added back, scaled by the amount. Each
//! pixel's three channels are then scaled together by the change of its
//! luminance, so sharpening adds no colour fringes. The radius is the
//! full-size picture's: a proxy at half the scale blurs by half as many of
//! its own pixels.
//!
//! The planes it needs on the way -- the lightness, the blur and the
//! blur's first pass -- are a renderer's [`Scratch`], kept between frames,
//! so that a slider's drag does not ask the system for fresh memory, and
//! pay for its first touch, at every frame.

use super::ColourPlanes;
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

/// The planes the sharpening works in, kept by a renderer.
#[derive(Debug, Clone, Default)]
pub(super) struct Scratch {
    lightness: Vec<f32>,
    blurred: Vec<f32>,
    across: Vec<f32>,
}

/// `planes` sharpened as `sharpening` asks, at a render's `scale`, in
/// `scratch`'s planes, over the sharpening's `reach` ([`reach`]), which
/// the caller has found above 0: where it is 0 the render streams its rows
/// past this step.
pub(super) fn apply(
    planes: &mut ColourPlanes,
    (sharpening, reach): (Sharpening, u32),
    scale: f64,
    scratch: &mut Scratch,
) {
    #[expect(clippy::cast_possible_truncation, reason = "a radius from 0 to 3")]
    let deviation = (f64::from(sharpening.radius) * scale) as f32;
    let kernel = gaussian(deviation, reach);
    let length = planes.red.len();
    for plane in [
        &mut scratch.lightness,
        &mut scratch.blurred,
        &mut scratch.across,
    ] {
        plane.resize(length, 0.0);
    }
    for (((lightness, red), green), blue) in scratch
        .lightness
        .iter_mut()
        .zip(&planes.red)
        .zip(&planes.green)
        .zip(&planes.blue)
    {
        *lightness = colour::luminance(*red, *green, *blue).max(0.0).sqrt();
    }
    convolved(
        &scratch.lightness,
        &mut scratch.blurred,
        &mut scratch.across,
        (planes.width, planes.height),
        &kernel,
        1,
    );
    let amount = sharpening.amount;
    for ((((sharp, soft), red), green), blue) in scratch
        .lightness
        .iter()
        .zip(&scratch.blurred)
        .zip(planes.red.iter_mut())
        .zip(planes.green.iter_mut())
        .zip(planes.blue.iter_mut())
    {
        // A black pixel has no lightness to raise; its ratio is one.
        let raised = (sharp + amount * (sharp - soft)).max(0.0);
        let ratio = if *sharp > 1e-4 {
            (raised / sharp) * (raised / sharp)
        } else {
            1.0
        };
        *red *= ratio;
        *green *= ratio;
        *blue *= ratio;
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

#[cfg(test)]
mod tests {
    use super::{Scratch, apply, gaussian, reach};
    use crate::edit::Sharpening;
    use crate::pipeline::ColourPlanes;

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
        let mut flat = ColourPlanes::new(6, 5);
        for plane in [&mut flat.red, &mut flat.green, &mut flat.blue] {
            plane.fill(0.25);
        }
        let mut scratch = Scratch::default();
        let sharpening = Sharpening {
            amount: 2.0,
            radius: 1.0,
        };
        apply(
            &mut flat,
            (sharpening, reach(sharpening, 1.0)),
            1.0,
            &mut scratch,
        );
        assert!(flat.red.iter().all(|value| (value - 0.25).abs() < 1e-6));
        // An edge is raised on its bright side and lowered on its dark.
        let mut edge = ColourPlanes::new(8, 1);
        for (place, value) in edge.green.iter_mut().enumerate() {
            *value = if place < 4 { 0.1 } else { 0.6 };
        }
        apply(
            &mut edge,
            (sharpening, reach(sharpening, 1.0)),
            1.0,
            &mut scratch,
        );
        assert!(edge.green[3] < 0.1 && edge.green[4] > 0.6);
        // A black pixel stays black.
        let mut black = ColourPlanes::new(3, 1);
        apply(
            &mut black,
            (sharpening, reach(sharpening, 1.0)),
            1.0,
            &mut scratch,
        );
        assert!(black.red.iter().all(|value| value.abs() < f32::EPSILON));
    }
}
