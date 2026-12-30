// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/shape.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls,
// its iterator returned as `impl Iterator` rather than named.

//! What a shape answers: its outline as Bezier path elements, its area and
//! its bounds.

use crate::{BezPath, PathEl, Rect};

/// A shape of the plane, drawn as a [`BezPath`].
///
/// `tolerance` is the largest distance, in the shape's units, between the
/// shape and the path that stands for it; a shape of straight edges alone
/// meets any. Every shape's path is made of a bounded number of elements
/// whatever the tolerance -- a tolerance of nought, below nought or NaN
/// is met as closely as the bound allows -- so that no input makes it grow
/// without end.
pub trait Shape {
    /// The elements of the shape's outline, within `tolerance`.
    fn path_elements(&self, tolerance: f64) -> impl Iterator<Item = PathEl>;

    /// The outline as a path, within `tolerance`.
    fn to_path(&self, tolerance: f64) -> BezPath {
        self.path_elements(tolerance).collect()
    }

    /// The signed area, positive where the outline runs clockwise and y
    /// points down.
    fn area(&self) -> f64;

    /// The smallest rectangle that holds the shape, of no negative width or
    /// height.
    fn bounding_box(&self) -> Rect;
}
