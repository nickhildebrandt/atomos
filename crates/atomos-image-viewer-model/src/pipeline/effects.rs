// SPDX-License-Identifier: GPL-3.0-or-later

//! Step 6: the vignette, on the cropped canvas.
//!
//! A pixel's distance from the canvas's centre is measured in halves of
//! the canvas's sides, so that 1 reaches the middle of every edge, or --
//! as the roundness grows -- in halves of the shorter side, which makes
//! the shape a circle. Past the midpoint the edges darken towards black,
//! or lighten towards white, over a smooth step.

use super::Planes;
use crate::edit::Vignette;
use crate::picture::Rectangle;

/// `planes` of the `region` of a canvas of `canvas` pixels, with the
/// vignette applied.
pub(super) fn vignette(
    planes: &mut Planes,
    vignette: &Vignette,
    region: Rectangle,
    canvas: (u32, u32),
) {
    if vignette.amount == 0.0 {
        return;
    }
    let (width, height) = (f64::from(canvas.0), f64::from(canvas.1));
    let shorter = width.min(height);
    let roundness = f64::from(vignette.roundness);
    // Each half-side's reciprocal, stretched towards the shorter side's as
    // the roundness grows: the distance of a corner of a square is root 2.
    let across = (1.0 + roundness * (width / shorter - 1.0)) / (width / 2.0);
    let down = (1.0 + roundness * (height / shorter - 1.0)) / (height / 2.0);
    let start = f64::from(vignette.midpoint);
    let mut strengths = Vec::with_capacity(planes.width * planes.height);
    for row in region.y..region.y + region.height {
        let y = (f64::from(row) + 0.5 - height / 2.0) * down;
        for column in region.x..region.x + region.width {
            let x = (f64::from(column) + 0.5 - width / 2.0) * across;
            let fraction = ((x.hypot(y) - start) / 0.8).clamp(0.0, 1.0);
            #[expect(clippy::cast_possible_truncation, reason = "a fraction from 0 to 1")]
            let step = (fraction * fraction * (3.0 - 2.0 * fraction)) as f32;
            strengths.push(step * vignette.amount);
        }
    }
    for plane in [&mut planes.red, &mut planes.green, &mut planes.blue] {
        for (value, strength) in plane.iter_mut().zip(&strengths) {
            *value = if *strength < 0.0 {
                *value * (1.0 + strength)
            } else {
                *value + (1.0 - *value).max(0.0) * strength
            };
        }
    }
}
