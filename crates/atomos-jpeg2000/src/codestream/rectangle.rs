// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::rect` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the arithmetic that cannot overflow is atomos's own.

//! A rectangle of a grid: tiles, sub-bands, precincts and code-blocks,
//! from its left and top edges to (not including) its right and bottom.

/// A rectangle of the grid, `x0..x1` by `y0..y1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Rectangle {
    pub(crate) x0: u32,
    pub(crate) y0: u32,
    pub(crate) x1: u32,
    pub(crate) y1: u32,
}

impl Rectangle {
    /// The rectangle of these edges; a right or bottom edge before its
    /// left or top one is taken as the left or top one.
    pub(crate) fn from_edges(x0: u32, y0: u32, x1: u32, y1: u32) -> Self {
        Self {
            x0,
            y0,
            x1: x1.max(x0),
            y1: y1.max(y0),
        }
    }

    /// The rectangle of this corner and size, cut at the grid's end.
    pub(crate) fn from_corner(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self::from_edges(x, y, x.saturating_add(width), y.saturating_add(height))
    }

    /// The width.
    pub(crate) fn width(&self) -> u32 {
        self.x1 - self.x0
    }

    /// The height.
    pub(crate) fn height(&self) -> u32 {
        self.y1 - self.y0
    }

    /// The samples it covers.
    pub(crate) fn area(&self) -> u64 {
        u64::from(self.width()) * u64::from(self.height())
    }

    /// Where it and `other` overlap; an empty rectangle where they do
    /// not.
    pub(crate) fn intersect(&self, other: Self) -> Self {
        Self::from_edges(
            self.x0.max(other.x0),
            self.y0.max(other.y0),
            self.x1.min(other.x1),
            self.y1.min(other.y1),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::Rectangle;

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (Overlapping, touching and apart; and a corner and size past the
    /// grid's end cut at it.)
    #[test]
    fn rectangles_overlap_where_both_cover_the_grid() {
        let rectangle = Rectangle::from_edges(2, 3, 10, 8);
        let overlap = rectangle.intersect(Rectangle::from_corner(5, 0, 20, 4));
        assert_eq!(overlap, Rectangle::from_edges(5, 3, 10, 4));
        assert_eq!(overlap.area(), 5);
        let touching = rectangle.intersect(Rectangle::from_edges(10, 0, 12, 8));
        assert_eq!(touching.area(), 0);
        let apart = rectangle.intersect(Rectangle::from_edges(20, 20, 30, 30));
        assert_eq!((apart.width(), apart.height()), (0, 0));
        let cut = Rectangle::from_corner(u32::MAX - 1, 0, 5, 1);
        assert_eq!((cut.x1, cut.width()), (u32::MAX, 1));
    }
}
