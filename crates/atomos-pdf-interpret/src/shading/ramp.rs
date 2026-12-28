// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `shading` and `shading::gradient` (its axial and
// radial shadings, and their native gradients) at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the parameter of a point found by the standard's
// rule for its circles, the gradient's stops thinned from the table within
// a tolerance, and a gradient only where it paints what the shading does
// are atomos's own.

//! Axial and radial shadings (types 2 and 3, ISO 32000-2 sections
//! 8.7.4.5.3 and 8.7.4.5.4): a parameter s from nought at the start to one
//! at the end -- along the axis, or from the first circle to the second --
//! mapped onto t over the shading's `/Domain`, its function's input; past
//! an end the end's colour continues where `/Extend` says, and nothing is
//! painted where it does not.
//!
//! A radial shading paints its circles from the first to the last, each
//! over those before it, the extension before the start, from s far
//! below nought up, and the one past the end, up from one; a point takes
//! the colour of the greatest s whose circle passes through it, a circle
//! of no negative radius. Extended at both ends and without a `/BBox`,
//! the shading is a gradient the rasteriser draws, padded at both ends:
//! the canvas's two-point conical gradient takes the very same rule.

use std::sync::Arc;

use atomos_paint::kurbo::{Affine, Point, Rect, Vec2};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint, Shading};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::Dictionary;

use super::{Frame, Functions, SAMPLES, Table, Unusable, colour};
use crate::colour::Space;

/// The most a gradient's colour strays from the table between its stops,
/// a component held from nought to one: half a step of an eight-bit
/// colour's.
const TOLERANCE: f32 = 0.5 / 255.0;

/// Where an axial or radial shading's colours run, in its shading space.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Course {
    /// Along the axis from `start` to `start + direction` (type 2).
    Axial { start: Point, direction: Vec2 },
    /// From the circle about `start` of radius `radius` to the one about
    /// `start + direction` of `radius + growth` (type 3).
    Radial {
        start: Point,
        direction: Vec2,
        radius: f64,
        growth: f64,
    },
}

impl Course {
    /// The parameter s of `point` of the shading space, the end its
    /// `extend` does not extend past bounding it; `None` where no s paints
    /// it.
    fn parameter(&self, point: Point, extend: [bool; 2]) -> Option<f64> {
        let admitted = |s: f64| (s >= 0.0 || extend[0]) && (s <= 1.0 || extend[1]);
        match *self {
            Self::Axial { start, direction } => {
                let s = (point - start).dot(direction) / direction.hypot2();
                (s.is_finite() && admitted(s)).then_some(s)
            }
            Self::Radial {
                start,
                direction,
                radius,
                growth,
            } => {
                // |point - centre(s)| = radius(s), a quadratic in s:
                // a s^2 - 2 b s + c = 0.
                let offset = point - start;
                let a = direction.hypot2() - growth * growth;
                let b = offset.dot(direction) + radius * growth;
                let c = offset.hypot2() - radius * radius;
                let roots = if a.abs() <= 1e-12 * (direction.hypot2() + growth * growth) {
                    [(b != 0.0).then_some(c / (2.0 * b)), None]
                } else {
                    let discriminant = b * b - a * c;
                    if discriminant < 0.0 {
                        return None;
                    }
                    let root = discriminant.sqrt();
                    let (first, second) = ((b + root) / a, (b - root) / a);
                    [Some(first.max(second)), Some(first.min(second))]
                };
                roots
                    .into_iter()
                    .flatten()
                    .find(|s| s.is_finite() && admitted(*s) && radius + s * growth >= 0.0)
            }
        }
    }
}

/// An axial or radial shading the producer evaluates.
#[derive(Debug)]
struct Ramp {
    /// Where its colours run.
    course: Course,
    /// Whether it continues past its start and its end.
    extend: [bool; 2],
    /// Its colours from s nought to one.
    table: Table,
    /// The source space of its colours.
    space: ColourSpace,
    /// Its `/BBox`, and the list's space into the shading space.
    frame: Frame,
    /// Its bounds in the list's space; `None` where it covers the plane.
    bounds: Option<Rect>,
}

/// The axial (`kind` 2) or radial (3) shading `dictionary`.
pub(super) fn read(
    dictionary: &Dictionary<'_>,
    kind: u8,
    space: &Space,
    transform: Affine,
    frame: Frame,
    context: &Context,
) -> Result<Paint, Unusable> {
    let course = course(dictionary, kind)?;
    let [first, last] = dictionary.get::<[f32; 2]>(b"Domain").unwrap_or([0.0, 1.0]);
    if !first.is_finite() || !last.is_finite() {
        return Err(Unusable::Unreadable);
    }
    let extend = dictionary
        .get::<[bool; 2]>(b"Extend")
        .unwrap_or([false, false]);
    let functions =
        Functions::read(dictionary, 1, space.components(), context)?.ok_or(Unusable::Unreadable)?;
    let table = Table::sample(&functions, (first, last), space, context.budget())?;
    let paint_space = space.paint().ok_or(Unusable::Unreadable)?.clone();
    if extend == [true, true] && frame.bounding.is_none() && frame.back.is_some() {
        return Ok(Paint::Gradient(Gradient {
            geometry: geometry(course),
            stops: stops(&table, &paint_space),
            extend: Extend::Pad,
            transform,
        }));
    }
    let area = match course {
        Course::Radial {
            start,
            direction,
            radius,
            growth,
        } if extend == [false, false] => {
            let circle = |centre: Point, radius: f64| {
                Rect::new(
                    centre.x - radius,
                    centre.y - radius,
                    centre.x + radius,
                    centre.y + radius,
                )
            };
            let both = circle(start, radius).union(circle(start + direction, radius + growth));
            Some(transform.transform_rect_bbox(both))
        }
        _ => None,
    };
    Ok(Paint::Shading(Arc::new(Ramp {
        course,
        extend,
        table,
        space: paint_space,
        frame,
        bounds: frame.bound(area),
    })))
}

/// The `/Coords` of the axial (`kind` 2) or radial (3) shading
/// `dictionary`: two distinct points, or two distinct circles of no
/// negative radius.
fn course(dictionary: &Dictionary<'_>, kind: u8) -> Result<Course, Unusable> {
    let course = if kind == 2 {
        let [x0, y0, x1, y1] = dictionary
            .get::<[f64; 4]>(b"Coords")
            .ok_or(Unusable::Unreadable)?;
        Course::Axial {
            start: Point::new(x0, y0),
            direction: Vec2::new(x1 - x0, y1 - y0),
        }
    } else {
        let [x0, y0, r0, x1, y1, r1] = dictionary
            .get::<[f64; 6]>(b"Coords")
            .ok_or(Unusable::Unreadable)?;
        if r0 < 0.0 || r1 < 0.0 {
            return Err(Unusable::Unreadable);
        }
        Course::Radial {
            start: Point::new(x0, y0),
            direction: Vec2::new(x1 - x0, y1 - y0),
            radius: r0,
            growth: r1 - r0,
        }
    };
    let (start, direction, radius, growth) = match course {
        Course::Axial { start, direction } => (start, direction, 0.0, 0.0),
        Course::Radial {
            start,
            direction,
            radius,
            growth,
        } => (start, direction, radius, growth),
    };
    let finite = [start.x, start.y, direction.x, direction.y, radius, growth]
        .iter()
        .all(|value| value.is_finite());
    if !finite || (direction.hypot2() == 0.0 && growth == 0.0) {
        return Err(Unusable::Unreadable);
    }
    Ok(course)
}

/// The gradient's geometry of `course`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a gradient's radius is an f32; a finite shading's circle is one"
)]
fn geometry(course: Course) -> Geometry {
    match course {
        Course::Axial { start, direction } => Geometry::Linear {
            start,
            end: start + direction,
        },
        Course::Radial {
            start,
            direction,
            radius,
            growth,
        } => Geometry::Radial {
            start,
            start_radius: radius as f32,
            end: start + direction,
            end_radius: (radius + growth) as f32,
        },
    }
}

/// The stops of a gradient of `table`'s colours: its first and last
/// entries, and between them as few as keep every entry within
/// [`TOLERANCE`] of the straight line between the stops either side.
#[expect(
    clippy::cast_precision_loss,
    reason = "an entry's place, below SAMPLES, which an f32 holds exactly"
)]
fn stops(table: &Table, space: &ColourSpace) -> Vec<(f32, Colour)> {
    let straight = |from: usize, to: usize| {
        (from + 1..to).all(|place| {
            let along = (place - from) as f32 / (to - from) as f32;
            table
                .entry(place)
                .iter()
                .zip(table.entry(from).iter().zip(table.entry(to)))
                .all(|(value, (low, high))| {
                    (value - (low + (high - low) * along)).abs() <= TOLERANCE
                })
        })
    };
    let mut kept = vec![0];
    let mut from = 0;
    let mut to = 1;
    while to < SAMPLES {
        if to + 1 < SAMPLES && straight(from, to + 1) {
            to += 1;
            continue;
        }
        kept.push(to);
        from = to;
        to = from + 1;
    }
    kept.into_iter()
        .map(|place| {
            let offset = place as f32 / (SAMPLES - 1) as f32;
            (offset, colour(space, Arc::from(table.entry(place))))
        })
        .collect()
}

impl Shading for Ramp {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a parameter held to nought and one, which an f32 holds"
    )]
    fn colour(&self, point: Point) -> Option<Colour> {
        if !self.frame.admits(point) {
            return None;
        }
        let inside = self.frame.back? * point;
        let s = self.course.parameter(inside, self.extend)?;
        Some(colour(&self.space, self.table.at(s.clamp(0.0, 1.0) as f32)))
    }

    fn bounds(&self) -> Option<Rect> {
        self.bounds
    }
}
