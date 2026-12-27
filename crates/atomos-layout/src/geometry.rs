// SPDX-License-Identifier: Apache-2.0

//! The quantities a layout speaks in: sizes, rectangles, the bounds a
//! parent gives a child, the edges around it and how it is aligned in the
//! room it is given. Every length is a whole logical pixel, as GTK's are,
//! so that a layout is exact: mirrored twice it is what it was, and two
//! runs on any machine agree to the pixel.
//!
//! Nothing here says left or right. A horizontal edge is the start or the
//! end of a line in the reading direction ([`Direction`]); only a
//! [`Rectangle`] a layout returns, which the renderer draws, counts from
//! the parent's left edge.

/// One of the two axes of the plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Axis {
    /// Along a line of text in a horizontal script: widths.
    #[default]
    Horizontal,
    /// Across the lines: heights.
    Vertical,
}

/// The direction a line is read in, which decides where its start is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    /// The start is on the left: Latin, Cyrillic, Greek, the scripts of
    /// India and East Asia.
    #[default]
    LeftToRight,
    /// The start is on the right: Arabic, Hebrew, Persian, Urdu.
    RightToLeft,
}

/// A width and a height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Size {
    /// Across, in logical pixels.
    pub width: i32,
    /// Down, in logical pixels.
    pub height: i32,
}

impl Size {
    /// The size `width` by `height`.
    #[must_use]
    pub fn new(width: i32, height: i32) -> Self {
        Self { width, height }
    }
}

/// A rectangle in its parent: its origin from the parent's top left
/// corner, and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rectangle {
    /// From the parent's left edge to this one's.
    pub x: i32,
    /// From the parent's top edge to this one's.
    pub y: i32,
    /// Across.
    pub width: i32,
    /// Down.
    pub height: i32,
}

impl Rectangle {
    /// The rectangle seen in a mirror at the middle of a parent
    /// `parent_width` wide: its distance from the right edge becomes its
    /// distance from the left. Mirroring twice is the identity.
    #[must_use]
    pub fn mirrored(self, parent_width: i32) -> Self {
        Self {
            x: parent_width - self.x - self.width,
            ..self
        }
    }

    /// Whether `other` lies wholly inside this rectangle, both in the same
    /// parent.
    #[must_use]
    pub fn contains(self, other: Self) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.x + other.width <= self.x + self.width
            && other.y + other.height <= self.y + self.height
    }
}

/// The space around an item: its margin. The horizontal edges are its
/// start and its end, which a right-to-left line mirrors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Insets {
    /// Above.
    pub top: i32,
    /// After the item in the reading direction.
    pub end: i32,
    /// Below.
    pub bottom: i32,
    /// Before the item in the reading direction.
    pub start: i32,
}

impl Insets {
    /// The same space on every edge.
    #[must_use]
    pub fn uniform(length: i32) -> Self {
        Self {
            top: length,
            end: length,
            bottom: length,
            start: length,
        }
    }

    /// The space across a line: its start and its end together, which no
    /// direction changes. It saturates at `i32::MAX`.
    #[must_use]
    pub fn across(self) -> i32 {
        self.start.saturating_add(self.end)
    }

    /// The space above and below together. It saturates at `i32::MAX`.
    #[must_use]
    pub fn down(self) -> i32 {
        self.top.saturating_add(self.bottom)
    }
}

/// Where an item goes in the room its parent gives it along one axis, and
/// whether it takes all of it. The baseline alignments apply across a
/// line, vertically; along a line they are read as [`Alignment::Fill`]
/// and [`Alignment::Centre`], as GTK reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Alignment {
    /// All of the room.
    #[default]
    Fill,
    /// Its natural size, at the start: the reading direction's start
    /// across, the top down.
    Start,
    /// Its natural size, in the middle.
    Centre,
    /// Its natural size, at the end.
    End,
    /// All of the room, its first baseline on the line's.
    BaselineFill,
    /// Its natural size, its first baseline on the line's; in the middle
    /// where the line has none.
    BaselineCentre,
}

impl Alignment {
    /// Whether the item takes all the room along this axis.
    #[must_use]
    pub fn fills(self) -> bool {
        matches!(self, Self::Fill | Self::BaselineFill)
    }

    /// Whether the item's first baseline is set on its line's.
    #[must_use]
    pub fn on_baseline(self) -> bool {
        matches!(self, Self::BaselineFill | Self::BaselineCentre)
    }
}

/// The lengths a parent allows a child along one axis: at least
/// `minimum`, and at most `maximum` where there is one. A scrolled view
/// gives its content no maximum down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bounds {
    minimum: i32,
    maximum: Option<i32>,
}

impl Bounds {
    /// From `minimum` to `maximum`: a negative minimum is read as nothing,
    /// and a maximum below the minimum as the minimum, so that every
    /// bound holds at least one length.
    #[must_use]
    pub fn new(minimum: i32, maximum: Option<i32>) -> Self {
        let minimum = minimum.max(0);
        Self {
            minimum,
            maximum: maximum.map(|maximum| maximum.max(minimum)),
        }
    }

    /// Exactly `length`.
    #[must_use]
    pub fn exactly(length: i32) -> Self {
        Self::new(length, Some(length))
    }

    /// Anything from nothing to `length`.
    #[must_use]
    pub fn up_to(length: i32) -> Self {
        Self::new(0, Some(length))
    }

    /// Anything at all.
    #[must_use]
    pub fn unbounded() -> Self {
        Self::new(0, None)
    }

    /// The least length allowed.
    #[must_use]
    pub fn minimum(self) -> i32 {
        self.minimum
    }

    /// The greatest length allowed, where there is one.
    #[must_use]
    pub fn maximum(self) -> Option<i32> {
        self.maximum
    }

    /// The allowed length nearest to `length`.
    #[must_use]
    pub fn nearest(self, length: i32) -> i32 {
        let length = length.max(self.minimum);
        self.maximum.map_or(length, |maximum| length.min(maximum))
    }

    /// Whether `length` is allowed.
    #[must_use]
    pub fn allows(self, length: i32) -> bool {
        length >= self.minimum && self.maximum.is_none_or(|maximum| length <= maximum)
    }
}

/// What a parent allows a child: its bounds across and down. Constraints
/// go down the tree, and each child answers with a size they allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Constraints {
    /// The bounds of the width.
    pub width: Bounds,
    /// The bounds of the height.
    pub height: Bounds,
}

impl Constraints {
    /// Exactly `size`: a window's content, a child that fills its room.
    #[must_use]
    pub fn exactly(size: Size) -> Self {
        Self {
            width: Bounds::exactly(size.width),
            height: Bounds::exactly(size.height),
        }
    }

    /// Anything up to `size`.
    #[must_use]
    pub fn up_to(size: Size) -> Self {
        Self {
            width: Bounds::up_to(size.width),
            height: Bounds::up_to(size.height),
        }
    }

    /// Exactly `width` across and any height: what a vertically scrolled
    /// view gives its content.
    #[must_use]
    pub fn width(width: i32) -> Self {
        Self {
            width: Bounds::exactly(width),
            height: Bounds::unbounded(),
        }
    }

    /// Whether `size` is allowed.
    #[must_use]
    pub fn allow(self, size: Size) -> bool {
        self.width.allows(size.width) && self.height.allows(size.height)
    }
}

#[cfg(test)]
mod tests {
    use super::{Alignment, Bounds, Constraints, Insets, Rectangle, Size};

    #[test]
    fn a_rectangle_mirrored_keeps_its_distance_from_the_other_edge() {
        let rectangle = Rectangle {
            x: 10,
            y: 4,
            width: 30,
            height: 8,
        };
        let mirrored = rectangle.mirrored(100);
        assert_eq!(
            mirrored,
            Rectangle {
                x: 60,
                y: 4,
                width: 30,
                height: 8
            }
        );
        assert_eq!(mirrored.mirrored(100), rectangle);
    }

    #[test]
    fn a_rectangle_contains_itself_and_what_lies_inside_it_alone() {
        let outer = Rectangle {
            x: 0,
            y: 0,
            width: 10,
            height: 10,
        };
        assert!(outer.contains(outer));
        assert!(outer.contains(Rectangle {
            x: 2,
            y: 3,
            width: 8,
            height: 7
        }));
        assert!(!outer.contains(Rectangle {
            x: 3,
            y: 0,
            width: 8,
            height: 1
        }));
        assert!(!outer.contains(Rectangle {
            x: 0,
            y: -1,
            width: 1,
            height: 1
        }));
    }

    #[test]
    fn bounds_hold_at_least_one_length_whatever_they_are_given() {
        let crossed = Bounds::new(20, Some(10));
        assert_eq!((crossed.minimum(), crossed.maximum()), (20, Some(20)));
        let negative = Bounds::new(-5, Some(-9));
        assert_eq!((negative.minimum(), negative.maximum()), (0, Some(0)));
        assert_eq!(Bounds::unbounded().maximum(), None);
    }

    #[test]
    fn the_nearest_allowed_length_is_the_length_itself_or_a_bound() {
        let bounds = Bounds::new(10, Some(20));
        assert_eq!(bounds.nearest(5), 10);
        assert_eq!(bounds.nearest(15), 15);
        assert_eq!(bounds.nearest(25), 20);
        assert_eq!(Bounds::unbounded().nearest(1_000_000), 1_000_000);
        assert!(bounds.allows(10) && bounds.allows(20));
        assert!(!bounds.allows(9) && !bounds.allows(21));
        assert!(Bounds::unbounded().allows(i32::MAX));
    }

    #[test]
    fn constraints_allow_the_sizes_both_bounds_allow() {
        let exactly = Constraints::exactly(Size::new(40, 30));
        assert!(exactly.allow(Size::new(40, 30)));
        assert!(!exactly.allow(Size::new(39, 30)));
        let up_to = Constraints::up_to(Size::new(40, 30));
        assert!(up_to.allow(Size::new(0, 30)));
        assert!(!up_to.allow(Size::new(0, 31)));
        let scrolled = Constraints::width(40);
        assert!(scrolled.allow(Size::new(40, 100_000)));
        assert!(!scrolled.allow(Size::new(41, 1)));
    }

    #[test]
    fn a_margin_sums_its_edges_across_and_down_and_saturates() {
        let insets = Insets {
            top: 1,
            end: 2,
            bottom: 3,
            start: 4,
        };
        assert_eq!((insets.across(), insets.down()), (6, 4));
        assert_eq!(Insets::uniform(i32::MAX).across(), i32::MAX);
        assert_eq!(Insets::uniform(i32::MAX).down(), i32::MAX);
    }

    #[test]
    fn an_alignment_says_whether_it_fills_and_whether_it_reads_a_baseline() {
        let filling: Vec<bool> = [
            Alignment::Fill,
            Alignment::Start,
            Alignment::Centre,
            Alignment::End,
            Alignment::BaselineFill,
            Alignment::BaselineCentre,
        ]
        .iter()
        .map(|alignment| alignment.fills())
        .collect();
        assert_eq!(filling, [true, false, false, false, true, false]);
        assert!(Alignment::BaselineCentre.on_baseline());
        assert!(!Alignment::Centre.on_baseline());
    }
}
