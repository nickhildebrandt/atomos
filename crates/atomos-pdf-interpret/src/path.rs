// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `interpret::path` (its current path) at upstream
// commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the current point kept for `v` and
// the path's bytes counted as it grows are atomos's own.

//! The current path (ISO 32000-2 section 8.5.2): built in user space by
//! the path construction operators, painted or used as a clip by the
//! painting operators, and then begun anew.

use atomos_paint::kurbo::{BezPath, Point};

/// The current path and its current point.
#[derive(Debug, Clone, Default)]
pub(crate) struct CurrentPath {
    path: BezPath,
    /// The current point, none before the first `m` or `re`.
    point: Option<Point>,
    /// The start of the current subpath, where `h` returns to.
    start: Option<Point>,
}

impl CurrentPath {
    /// `m`: begins a new subpath at `point`.
    pub(crate) fn move_to(&mut self, point: Point) {
        self.path.move_to(point);
        self.point = Some(point);
        self.start = Some(point);
    }

    /// `l`: a line to `point`; without a current point, a subpath begun
    /// there, as readers draw it.
    pub(crate) fn line_to(&mut self, point: Point) {
        if self.point.is_none() {
            self.move_to(point);
            return;
        }
        self.path.line_to(point);
        self.point = Some(point);
    }

    /// `c`: a cubic Bezier curve to `end` by `first` and `second`.
    pub(crate) fn curve_to(&mut self, first: Point, second: Point, end: Point) {
        if self.point.is_none() {
            self.move_to(first);
        }
        self.path.curve_to(first, second, end);
        self.point = Some(end);
    }

    /// `v`: a curve whose first control point is the current point.
    pub(crate) fn curve_from_current(&mut self, second: Point, end: Point) {
        let first = self.point.unwrap_or(second);
        self.curve_to(first, second, end);
    }

    /// `y`: a curve whose second control point is its end.
    pub(crate) fn curve_to_end(&mut self, first: Point, end: Point) {
        self.curve_to(first, end, end);
    }

    /// `h`: closes the current subpath; the current point is its start.
    pub(crate) fn close(&mut self) {
        if self.point.is_some() {
            self.path.close_path();
            self.point = self.start;
        }
    }

    /// `re`: a rectangle as a complete subpath (section 8.5.2.1).
    pub(crate) fn rectangle(&mut self, x: f64, y: f64, width: f64, height: f64) {
        self.move_to(Point::new(x, y));
        self.path.line_to(Point::new(x + width, y));
        self.path.line_to(Point::new(x + width, y + height));
        self.path.line_to(Point::new(x, y + height));
        self.path.close_path();
        self.point = Some(Point::new(x, y));
    }

    /// The path, a new one begun.
    pub(crate) fn take(&mut self) -> BezPath {
        self.point = None;
        self.start = None;
        std::mem::take(&mut self.path)
    }
}
