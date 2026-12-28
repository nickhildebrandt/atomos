// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `shading` (its function-based shading) at
// upstream commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the function sampled once over its
// domain and interpolated between instead of evaluated at each pixel is
// atomos's own.

//! Function-based shadings (type 1, ISO 32000-2 section 8.7.4.5.2): a
//! function of two inputs, x and y over the shading's `/Domain`, the
//! domain taken into the shading space by its `/Matrix`; nothing is
//! painted outside the domain.

use std::sync::Arc;

use atomos_budget::Reservation;
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::paint::{Paint, Shading};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::Dictionary;

use super::{Frame, Functions, GRID, Unusable, bytes, colour, inverse, within};
use crate::colour::Space;

/// A function-based shading, its function sampled at [`GRID`] by [`GRID`]
/// points over its domain.
#[derive(Debug)]
struct Surface {
    /// The list's space into the domain's.
    back: Option<Affine>,
    /// The domain.
    domain: Rect,
    /// The components of a colour.
    width: usize,
    /// The samples, a row of [`GRID`] at each y from the domain's least,
    /// each a colour's components held from nought to one.
    samples: Vec<f32>,
    /// The source space of its colours.
    space: ColourSpace,
    /// Its `/BBox`.
    frame: Frame,
    /// Its domain within its `/BBox`, in the list's space.
    bounds: Rect,
    /// The bytes of the budget the samples hold.
    _held: Reservation,
}

/// The function-based shading `dictionary`.
#[expect(
    clippy::cast_precision_loss,
    reason = "a sample's place, below GRID, which an f64 holds exactly"
)]
pub(super) fn read(
    dictionary: &Dictionary<'_>,
    space: &Space,
    transform: Affine,
    frame: Frame,
    context: &Context,
) -> Result<Paint, Unusable> {
    let [x0, x1, y0, y1] = dictionary
        .get::<[f64; 4]>(b"Domain")
        .unwrap_or([0.0, 1.0, 0.0, 1.0]);
    if ![x0, x1, y0, y1].iter().all(|value| value.is_finite()) {
        return Err(Unusable::Unreadable);
    }
    let domain = Rect::new(x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1));
    let matrix = dictionary
        .get::<[f64; 6]>(b"Matrix")
        .filter(|matrix| matrix.iter().all(|value| value.is_finite()))
        .map_or(Affine::IDENTITY, Affine::new);
    let width = space.components();
    let functions = Functions::read(dictionary, 2, width, context)?.ok_or(Unusable::Unreadable)?;
    let budget = context.budget();
    let held = budget.reserve(bytes(GRID * GRID * width))?;
    let mut samples = Vec::with_capacity(GRID * GRID * width);
    let mut output = vec![0.0; functions.outputs()];
    for row in 0..GRID {
        let y = domain.y0 + domain.height() * row as f64 / (GRID - 1) as f64;
        for column in 0..GRID {
            let x = domain.x0 + domain.width() * column as f64 / (GRID - 1) as f64;
            functions.evaluate(&[narrow(x), narrow(y)], &mut output, budget)?;
            samples.extend_from_slice(&space.normalise(&output));
        }
    }
    let placed = transform * matrix;
    let bounds = frame
        .bound(Some(placed.transform_rect_bbox(domain)))
        .unwrap_or(Rect::ZERO);
    Ok(Paint::Shading(Arc::new(Surface {
        back: inverse(placed),
        domain,
        width,
        samples,
        space: space.paint().ok_or(Unusable::Unreadable)?.clone(),
        frame,
        bounds,
        _held: held,
    })))
}

/// `value` as an input of a function.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a function's input is an f32; a point of a finite domain is one"
)]
fn narrow(value: f64) -> f32 {
    value as f32
}

impl Surface {
    /// The sample at `column` and `row`.
    fn sample(&self, column: usize, row: usize) -> &[f32] {
        let start = (row * GRID + column) * self.width;
        self.samples
            .get(start..start + self.width)
            .unwrap_or_default()
    }
}

impl Shading for Surface {
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a place below GRID from a fraction held to nought and one"
    )]
    fn colour(&self, point: Point) -> Option<Colour> {
        if !self.frame.admits(point) {
            return None;
        }
        let inside = self.back? * point;
        if !within(self.domain, inside) {
            return None;
        }
        let along = |value: f64, low: f64, span: f64| {
            if span > 0.0 {
                ((value - low) / span).clamp(0.0, 1.0) * (GRID - 1) as f64
            } else {
                0.0
            }
        };
        let x = along(inside.x, self.domain.x0, self.domain.width());
        let y = along(inside.y, self.domain.y0, self.domain.height());
        let (left, top) = ((x as usize).min(GRID - 1), (y as usize).min(GRID - 1));
        let (right, bottom) = ((left + 1).min(GRID - 1), (top + 1).min(GRID - 1));
        let (across, down) = (narrow(x - left as f64), narrow(y - top as f64));
        let components: Arc<[f32]> = self
            .sample(left, top)
            .iter()
            .zip(self.sample(right, top))
            .zip(
                self.sample(left, bottom)
                    .iter()
                    .zip(self.sample(right, bottom)),
            )
            .map(|((first, second), (third, fourth))| {
                let upper = first + (second - first) * across;
                let lower = third + (fourth - third) * across;
                upper + (lower - upper) * down
            })
            .collect();
        Some(colour(&self.space, components))
    }

    fn bounds(&self) -> Option<Rect> {
        Some(self.bounds)
    }
}
