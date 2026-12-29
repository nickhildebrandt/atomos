// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Step 6: the vignette, on the cropped canvas.
//!
//! A pixel's distance from the canvas's centre is measured in halves of
//! the canvas's sides, so that 1 reaches the middle of every edge, or --
//! as the roundness grows -- in halves of the shorter side, which makes
//! the shape a circle. Past the midpoint the edges darken towards black,
//! or lighten towards white, over a smooth step. It is worked out a row
//! at a time, as the render writes its rows, with no branch in the loop.

use crate::edit;

/// The vignette of an edit on a canvas: its strength and the scales of
/// the distance across and down.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Vignette {
    amount: f32,
    start: f32,
    across: f32,
    down: f32,
    centre: (f32, f32),
}

impl Vignette {
    /// The vignette `vignette` asks for on a canvas of `canvas` pixels;
    /// `None` for one that changes nothing.
    pub(super) fn new(vignette: &edit::Vignette, canvas: (u32, u32)) -> Option<Self> {
        if vignette.amount == 0.0 {
            return None;
        }
        let (width, height) = (f64::from(canvas.0), f64::from(canvas.1));
        let shorter = width.min(height);
        let roundness = f64::from(vignette.roundness);
        // Each half-side's reciprocal, stretched towards the shorter side's
        // as the roundness grows: the distance of a corner of a square is
        // root 2.
        let across = (1.0 + roundness * (width / shorter - 1.0)) / (width / 2.0);
        let down = (1.0 + roundness * (height / shorter - 1.0)) / (height / 2.0);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a scale of at most 2 over a side, and half a side of at most 32,768"
        )]
        Some(Self {
            amount: vignette.amount,
            start: vignette.midpoint,
            across: across as f32,
            down: down as f32,
            centre: ((width / 2.0) as f32, (height / 2.0) as f32),
        })
    }

    /// The pixels of canvas row `row` from column `first` on, the vignette
    /// applied.
    #[expect(
        clippy::inline_always,
        reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
    )]
    #[inline(always)]
    pub(super) fn row(
        &self,
        row: u32,
        first: u32,
        (red, green, blue): (&mut [f32], &mut [f32], &mut [f32]),
    ) {
        #[expect(clippy::cast_precision_loss, reason = "a row of at most 65,535")]
        let y = (row as f32 + 0.5 - self.centre.1) * self.down;
        #[expect(clippy::cast_precision_loss, reason = "a column of at most 65,535")]
        let left = first as f32 + 0.5 - self.centre.0;
        let darkening = self.amount < 0.0;
        // The column counted in whole numbers, not by adding ones to a
        // float, whose sums the compiler may not reorder into lanes.
        for (column, ((red, green), blue)) in
            (0_i32..).zip(red.iter_mut().zip(green.iter_mut()).zip(blue.iter_mut()))
        {
            #[expect(clippy::cast_precision_loss, reason = "a column of at most 65,535")]
            let x = (left + column as f32) * self.across;
            let fraction = (((x * x + y * y).sqrt() - self.start) / 0.8).clamp(0.0, 1.0);
            let strength = fraction * fraction * (3.0 - 2.0 * fraction) * self.amount;
            for value in [red, green, blue] {
                *value = if darkening {
                    *value * (1.0 + strength)
                } else {
                    *value + (1.0 - *value).max(0.0) * strength
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Vignette;
    use crate::edit;

    #[test]
    fn a_vignette_of_nothing_is_none() {
        assert_eq!(Vignette::new(&edit::Vignette::default(), (10, 10)), None);
    }

    #[test]
    fn the_centre_is_untouched_and_the_corners_darken_or_lighten() {
        for (amount, corner) in [(-1.0_f32, 0.0_f32), (1.0, 1.0)] {
            let vignette = Vignette::new(
                &edit::Vignette {
                    amount,
                    midpoint: 0.2,
                    roundness: 0.0,
                },
                (101, 51),
            )
            .expect("a vignette");
            let (mut red, mut green, mut blue) = (vec![0.5; 101], vec![0.5; 101], vec![0.5; 101]);
            vignette.row(25, 0, (&mut red, &mut green, &mut blue));
            assert!((red[50] - 0.5).abs() < 1e-6, "{amount}: the centre");
            let (mut red, mut green, mut blue) = (vec![0.5; 1], vec![0.5; 1], vec![0.5; 1]);
            vignette.row(0, 0, (&mut red, &mut green, &mut blue));
            assert!((red[0] - corner).abs() < 1e-6, "{amount}: the corner");
            assert!((blue[0] - green[0]).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn a_round_vignette_measures_by_the_shorter_side() {
        let round = Vignette::new(
            &edit::Vignette {
                amount: -1.0,
                midpoint: 0.5,
                roundness: 1.0,
            },
            (200, 100),
        )
        .expect("a vignette");
        // 70 pixels from the centre along the row: 1.4 halves of the
        // shorter side, past the midpoint and its fade; by the frame's
        // shape it would be 0.7 halves of the width, and darkened by less
        // than half.
        let (mut red, mut green, mut blue) = (vec![0.5; 1], vec![0.5; 1], vec![0.5; 1]);
        round.row(49, 170, (&mut red, &mut green, &mut blue));
        assert!(red[0] < 1e-6, "{}", red[0]);
        let framed = Vignette::new(
            &edit::Vignette {
                amount: -1.0,
                midpoint: 0.5,
                roundness: 0.0,
            },
            (200, 100),
        )
        .expect("a vignette");
        let (mut red, mut green, mut blue) = (vec![0.5; 1], vec![0.5; 1], vec![0.5; 1]);
        framed.row(49, 170, (&mut red, &mut green, &mut blue));
        assert!(red[0] > 0.25, "{}", red[0]);
    }
}
