// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::rectangle` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md).

//! Rectangles (ISO 32000-2 section 7.9.5).
//!
//! A rectangle is an array of four numbers, the coordinates of two
//! diagonally opposite corners `[llx lly urx ury]`, which a reader
//! normalises: whichever corners the array names, the rectangle is the
//! same, its minimum coordinates first. An array of fewer than four
//! numbers is no rectangle; numbers after the fourth are ignored.

use crate::object::{Array, FromObject, Object};

/// A rectangle, its minimum coordinates first.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rectangle {
    /// The minimum x coordinate.
    pub x0: f64,
    /// The minimum y coordinate.
    pub y0: f64,
    /// The maximum x coordinate.
    pub x1: f64,
    /// The maximum y coordinate.
    pub y1: f64,
}

impl Rectangle {
    /// The empty rectangle at the origin.
    pub const ZERO: Self = Self::new(0.0, 0.0, 0.0, 0.0);

    /// The rectangle of these coordinates, as given.
    #[must_use]
    pub const fn new(x0: f64, y0: f64, x1: f64, y1: f64) -> Self {
        Self { x0, y0, x1, y1 }
    }

    /// The rectangle both rectangles cover; an empty one at the corner
    /// where they do not meet.
    #[must_use]
    pub fn intersect(&self, other: Self) -> Self {
        let x0 = self.x0.max(other.x0);
        let y0 = self.y0.max(other.y0);
        let x1 = self.x1.min(other.x1);
        let y1 = self.y1.min(other.y1);
        Self::new(x0, y0, x1.max(x0), y1.max(y0))
    }

    /// The width.
    #[must_use]
    pub const fn width(&self) -> f64 {
        self.x1 - self.x0
    }

    /// The height.
    #[must_use]
    pub const fn height(&self) -> f64 {
        self.y1 - self.y0
    }
}

impl<'a> FromObject<'a> for Rectangle {
    fn from_object(object: Object<'a>) -> Option<Self> {
        let mut numbers = Array::from_object(object)?.iter::<f64>();
        let (x0, y0, x1, y1) = (
            numbers.next()?,
            numbers.next()?,
            numbers.next()?,
            numbers.next()?,
        );
        Some(Self::new(x0.min(x1), y0.min(y1), x1.max(x0), y1.max(y0)))
    }
}
