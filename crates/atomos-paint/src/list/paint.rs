// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What fills or strokes an item (ISO 32000-2 §8.7): a colour, a gradient
//! the rasteriser draws natively, a shading the producer evaluates, or a
//! tiling pattern whose cell is a list of its own.

use std::fmt;
use std::sync::Arc;

use vello_cpu::kurbo::{Affine, Point, Rect};

use super::DisplayList;
use super::colour::Colour;

/// What fills or strokes an item.
#[derive(Debug, Clone)]
pub enum Paint {
    /// One colour.
    Solid(Colour),
    /// A gradient between colour stops.
    Gradient(Gradient),
    /// A shading the producer evaluates point by point.
    Shading(Arc<dyn Shading>),
    /// A tiling pattern.
    Pattern(Arc<Pattern>),
}

/// How a gradient continues past its ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Extend {
    /// The end colours continue.
    #[default]
    Pad,
    /// The gradient repeats.
    Repeat,
    /// The gradient repeats, every other time mirrored.
    Reflect,
}

/// Where a gradient's colours run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Geometry {
    /// Along the line from `start` to `end` (an axial shading, type 2).
    Linear {
        /// Where the first stop lies.
        start: Point,
        /// Where the last stop lies.
        end: Point,
    },
    /// Between two circles (a radial shading, type 3).
    Radial {
        /// The first circle's centre.
        start: Point,
        /// The first circle's radius.
        start_radius: f32,
        /// The last circle's centre.
        end: Point,
        /// The last circle's radius.
        end_radius: f32,
    },
}

/// A gradient: its geometry in the pattern space, its stops, how it
/// continues past its ends and the pattern space into the list's. A
/// record.
#[derive(Debug, Clone)]
pub struct Gradient {
    /// Where its colours run.
    pub geometry: Geometry,
    /// Its stops: offsets from nought to one, rising, and their colours.
    pub stops: Vec<(f32, Colour)>,
    /// How it continues past its ends.
    pub extend: Extend,
    /// The pattern space into the list's.
    pub transform: Affine,
}

/// A shading the producer evaluates: a function-based, free-form,
/// lattice or patch mesh shading (types 1, 4 to 7), or an axial or radial
/// one whose function no stops express.
pub trait Shading: Send + Sync + fmt::Debug {
    /// The colour at `point` of the list's space, or `None` outside the
    /// shading.
    fn colour(&self, point: Point) -> Option<Colour>;

    /// The bounds of the shading in the list's space, or `None` where it
    /// covers the plane.
    fn bounds(&self) -> Option<Rect>;
}

/// A tiling pattern (ISO 32000-2 §8.7.3): its cell, repeated at its
/// steps. A record.
#[derive(Debug, Clone)]
pub struct Pattern {
    /// The cell's items, in the pattern space.
    pub cell: DisplayList,
    /// The cell's bounds in the pattern space (`/BBox`).
    pub bounds: Rect,
    /// The steps between cells along each axis of the pattern space
    /// (`/XStep`, `/YStep`).
    pub step: (f64, f64),
    /// The pattern space into the list's.
    pub transform: Affine,
}
