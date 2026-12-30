// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/program/pen.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); unchanged but for its names and documentation.

//! The pen skrifa draws an outline with, into the path the display list
//! draws.

use atomos_geometry::BezPath;
use skrifa::PathSink;

/// A path drawn by skrifa: every segment before the first `move_to` is
/// dropped, since a path begins with one (a program that draws a line
/// first would otherwise make the path start without a point).
#[derive(Debug, Default)]
pub(crate) struct OutlinePath(BezPath);

impl OutlinePath {
    /// The path drawn.
    pub(crate) fn into_path(self) -> BezPath {
        self.0
    }

    /// Whether a contour has begun.
    fn begun(&self) -> bool {
        !self.0.elements().is_empty()
    }
}

impl PathSink for OutlinePath {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.move_to((f64::from(x), f64::from(y)));
    }

    fn line_to(&mut self, x: f32, y: f32) {
        if self.begun() {
            self.0.line_to((f64::from(x), f64::from(y)));
        }
    }

    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        if self.begun() {
            self.0
                .quad_to((f64::from(cx), f64::from(cy)), (f64::from(x), f64::from(y)));
        }
    }

    fn curve_to(&mut self, cx0: f32, cy0: f32, cx1: f32, cy1: f32, x: f32, y: f32) {
        if self.begun() {
            self.0.curve_to(
                (f64::from(cx0), f64::from(cy0)),
                (f64::from(cx1), f64::from(cy1)),
                (f64::from(x), f64::from(y)),
            );
        }
    }

    fn close(&mut self) {
        if self.begun() {
            self.0.close_path();
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_geometry::PathEl;
    use skrifa::PathSink;

    use super::OutlinePath;

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle:
    /// specification (a path begins with a move).
    #[test]
    fn segments_before_the_first_move_are_dropped_and_the_rest_kept() {
        let mut pen = OutlinePath::default();
        pen.line_to(1.0, 1.0);
        pen.quad_to(1.0, 1.0, 2.0, 2.0);
        pen.curve_to(1.0, 1.0, 2.0, 2.0, 3.0, 3.0);
        pen.close();
        pen.move_to(0.0, 0.0);
        pen.line_to(10.0, 0.0);
        pen.quad_to(10.0, 5.0, 5.0, 10.0);
        pen.curve_to(4.0, 10.0, 1.0, 8.0, 0.0, 5.0);
        pen.close();
        let path = pen.into_path();
        assert_eq!(
            path.elements(),
            [
                PathEl::MoveTo((0.0, 0.0).into()),
                PathEl::LineTo((10.0, 0.0).into()),
                PathEl::QuadTo((10.0, 5.0).into(), (5.0, 10.0).into()),
                PathEl::CurveTo((4.0, 10.0).into(), (1.0, 8.0).into(), (0.0, 5.0).into()),
                PathEl::ClosePath,
            ]
        );
    }
}
