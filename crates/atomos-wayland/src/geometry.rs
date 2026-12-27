// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; cut and changed for atomos as decision 0112 records.

//! Points, sizes and rectangles in the three coordinate spaces a surface is
//! drawn through: the [`Logical`] space windows are placed in, the
//! [`Buffer`] space a client's pixels are addressed in, and the
//! [`Physical`] space of an output's pixels -- each a type, so that a
//! buffer's rectangle is never added to a window's by mistake.
//!
//! Smithay's geometry is generic over seven kinds of number and three
//! spaces; atomos counts in whole pixels (`i32`), which is all the protocol
//! sends, and keeps only the conversions the compositor makes.

use std::fmt;
use std::marker::PhantomData;

use atomos_display_scale::Scale;
use atomos_wayland_protocols::wayland::server::wl_output;

/// The space windows are placed and sized in, before an output's scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Logical;

/// The space of a client's buffer: its own pixels, before its scale and
/// transform are undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Buffer;

/// The space of an output's pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Physical;

/// A point in the space `Kind`.
pub struct Point<Kind> {
    /// The horizontal coordinate, growing to the right.
    pub x: i32,
    /// The vertical coordinate, growing downwards.
    pub y: i32,
    /// The space, held in the type alone.
    pub space: PhantomData<Kind>,
}

/// A size in the space `Kind`; never negative where the protocol checked it.
pub struct Size<Kind> {
    /// The width.
    pub width: i32,
    /// The height.
    pub height: i32,
    /// The space, held in the type alone.
    pub space: PhantomData<Kind>,
}

/// A rectangle in the space `Kind`: its top left corner and its size.
pub struct Rectangle<Kind> {
    /// The top left corner.
    pub location: Point<Kind>,
    /// The size.
    pub size: Size<Kind>,
}

// The derives would ask `Kind` for each trait; a marker needs none.
impl<Kind> Clone for Point<Kind> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<Kind> Copy for Point<Kind> {}
impl<Kind> PartialEq for Point<Kind> {
    fn eq(&self, other: &Self) -> bool {
        (self.x, self.y) == (other.x, other.y)
    }
}
impl<Kind> Eq for Point<Kind> {}
impl<Kind> Default for Point<Kind> {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
impl<Kind> fmt::Debug for Point<Kind> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "({}, {})", self.x, self.y)
    }
}
impl<Kind> Clone for Size<Kind> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<Kind> Copy for Size<Kind> {}
impl<Kind> PartialEq for Size<Kind> {
    fn eq(&self, other: &Self) -> bool {
        (self.width, self.height) == (other.width, other.height)
    }
}
impl<Kind> Eq for Size<Kind> {}
impl<Kind> Default for Size<Kind> {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
impl<Kind> fmt::Debug for Size<Kind> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}x{}", self.width, self.height)
    }
}
impl<Kind> Clone for Rectangle<Kind> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<Kind> Copy for Rectangle<Kind> {}
impl<Kind> PartialEq for Rectangle<Kind> {
    fn eq(&self, other: &Self) -> bool {
        self.location == other.location && self.size == other.size
    }
}
impl<Kind> Eq for Rectangle<Kind> {}
impl<Kind> Default for Rectangle<Kind> {
    fn default() -> Self {
        Self::new(Point::default(), Size::default())
    }
}
impl<Kind> fmt::Debug for Rectangle<Kind> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?} at {:?}", self.size, self.location)
    }
}

impl<Kind> Point<Kind> {
    /// The point at `x`, `y`.
    #[must_use]
    pub const fn new(x: i32, y: i32) -> Self {
        Self {
            x,
            y,
            space: PhantomData,
        }
    }

    /// This point moved by `by`, saturating at the ends of `i32`.
    #[must_use]
    pub const fn offset(self, by: Self) -> Self {
        Self::new(self.x.saturating_add(by.x), self.y.saturating_add(by.y))
    }
}

impl<Kind> Size<Kind> {
    /// The size `width` by `height`.
    #[must_use]
    pub const fn new(width: i32, height: i32) -> Self {
        Self {
            width,
            height,
            space: PhantomData,
        }
    }

    /// Whether it covers no pixel.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width <= 0 || self.height <= 0
    }
}

impl Size<Physical> {
    /// The logical size these pixels make shown at `scale`, each side
    /// rounded to the nearest ([`Scale::logical_length`]): exact for every
    /// scale a monitor is given, which divides its mode into whole logical
    /// pixels.
    #[must_use]
    pub fn to_logical(self, scale: Scale) -> Size<Logical> {
        Size::new(
            scale.logical_length(self.width),
            scale.logical_length(self.height),
        )
    }
}

impl<Kind> Rectangle<Kind> {
    /// The rectangle of `size` with its top left corner at `location`.
    #[must_use]
    pub const fn new(location: Point<Kind>, size: Size<Kind>) -> Self {
        Self { location, size }
    }

    /// The rectangle of `size` at the origin.
    #[must_use]
    pub const fn from_size(size: Size<Kind>) -> Self {
        Self::new(Point::new(0, 0), size)
    }

    /// Whether `point` lies inside: the top and left edges are, the bottom
    /// and right ones are not.
    #[must_use]
    pub fn contains(self, point: Point<Kind>) -> bool {
        let right = i64::from(self.location.x) + i64::from(self.size.width);
        let bottom = i64::from(self.location.y) + i64::from(self.size.height);
        point.x >= self.location.x
            && point.y >= self.location.y
            && i64::from(point.x) < right
            && i64::from(point.y) < bottom
    }

    /// Where this rectangle and `other` overlap, if they do.
    #[must_use]
    pub fn intersection(self, other: Self) -> Option<Self> {
        let left = self.location.x.max(other.location.x);
        let top = self.location.y.max(other.location.y);
        let right =
            edge(self.location.x, self.size.width).min(edge(other.location.x, other.size.width));
        let bottom =
            edge(self.location.y, self.size.height).min(edge(other.location.y, other.size.height));
        let width = i32::try_from(right - i64::from(left)).ok()?;
        let height = i32::try_from(bottom - i64::from(top)).ok()?;
        (width > 0 && height > 0)
            .then(|| Self::new(Point::new(left, top), Size::new(width, height)))
    }

    /// The smallest rectangle that holds both.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        let left = self.location.x.min(other.location.x);
        let top = self.location.y.min(other.location.y);
        let right =
            edge(self.location.x, self.size.width).max(edge(other.location.x, other.size.width));
        let bottom =
            edge(self.location.y, self.size.height).max(edge(other.location.y, other.size.height));
        Self::new(
            Point::new(left, top),
            Size::new(
                clamped(right - i64::from(left)),
                clamped(bottom - i64::from(top)),
            ),
        )
    }
}

/// Where a span that begins at `start` ends, counted wide enough that no
/// pair of `i32` overflows it.
fn edge(start: i32, length: i32) -> i64 {
    i64::from(start) + i64::from(length)
}

/// A length counted in `i64`, held to what `i32` can say.
fn clamped(length: i64) -> i32 {
    i32::try_from(length.clamp(0, i64::from(i32::MAX))).unwrap_or(i32::MAX)
}

/// How a buffer's content is turned before it is shown: `wl_output`'s
/// transforms, a rotation counter-clockwise in steps of 90 degrees, each
/// optionally after a flip around the vertical axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Transform {
    /// As it is.
    #[default]
    Normal,
    /// Turned by 90 degrees.
    Rotated90,
    /// Turned by 180 degrees.
    Rotated180,
    /// Turned by 270 degrees.
    Rotated270,
    /// Flipped.
    Flipped,
    /// Flipped, then turned by 90 degrees.
    Flipped90,
    /// Flipped, then turned by 180 degrees.
    Flipped180,
    /// Flipped, then turned by 270 degrees.
    Flipped270,
}

impl Transform {
    /// Whether it swaps width and height.
    #[must_use]
    pub const fn is_quarter_turn(self) -> bool {
        matches!(
            self,
            Self::Rotated90 | Self::Rotated270 | Self::Flipped90 | Self::Flipped270
        )
    }

    /// The size `size` has once turned.
    #[must_use]
    pub const fn size<Kind>(self, size: Size<Kind>) -> Size<Kind> {
        if self.is_quarter_turn() {
            Size::new(size.height, size.width)
        } else {
            size
        }
    }
}

impl From<wl_output::Transform> for Transform {
    fn from(transform: wl_output::Transform) -> Self {
        match transform {
            wl_output::Transform::Transform90 => Self::Rotated90,
            wl_output::Transform::Transform180 => Self::Rotated180,
            wl_output::Transform::Transform270 => Self::Rotated270,
            wl_output::Transform::Flipped => Self::Flipped,
            wl_output::Transform::Flipped90 => Self::Flipped90,
            wl_output::Transform::Flipped180 => Self::Flipped180,
            wl_output::Transform::Flipped270 => Self::Flipped270,
            wl_output::Transform::Normal => Self::Normal,
        }
    }
}

impl From<Transform> for wl_output::Transform {
    fn from(transform: Transform) -> Self {
        match transform {
            Transform::Normal => Self::Normal,
            Transform::Rotated90 => Self::Transform90,
            Transform::Rotated180 => Self::Transform180,
            Transform::Rotated270 => Self::Transform270,
            Transform::Flipped => Self::Flipped,
            Transform::Flipped90 => Self::Flipped90,
            Transform::Flipped180 => Self::Flipped180,
            Transform::Flipped270 => Self::Flipped270,
        }
    }
}

/// The logical size of a buffer of `size` drawn at `scale` after
/// `transform`: what a surface measures in the window's space. A scale below
/// one is taken as one; the protocol refuses it before it gets here.
#[must_use]
pub fn surface_size(size: Size<Buffer>, scale: i32, transform: Transform) -> Size<Logical> {
    let scale = scale.max(1);
    let turned = transform.size(size);
    Size::new(turned.width / scale, turned.height / scale)
}

#[cfg(test)]
mod tests {
    use atomos_display_scale::Scale;
    use atomos_wayland_protocols::wayland::server::wl_output;

    use super::{Buffer, Logical, Physical, Point, Rectangle, Size, Transform, surface_size};

    fn scale(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale")
    }

    /// Verifies: REQ-DISPLAY-12. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_mode_s_logical_size_is_exact_where_the_scale_divides_it() {
        assert_eq!(
            Size::<Physical>::new(2560, 1600).to_logical(scale(200)),
            Size::new(1536, 960)
        );
        assert_eq!(
            Size::<Physical>::new(1920, 1080).to_logical(scale(144)),
            Size::new(1600, 900)
        );
        // Where it does not, the nearest; never below nought.
        assert_eq!(
            Size::<Physical>::new(1366, -5).to_logical(scale(150)),
            Size::new(1093, 0)
        );
    }

    fn rectangle(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    #[test]
    fn a_rectangle_contains_its_top_left_edges_and_not_its_bottom_right_ones() {
        let area = rectangle(10, 20, 5, 5);
        assert!(area.contains(Point::new(10, 20)));
        assert!(area.contains(Point::new(14, 24)));
        assert!(!area.contains(Point::new(15, 24)));
        assert!(!area.contains(Point::new(14, 25)));
        assert!(!area.contains(Point::new(9, 20)));
        assert!(!area.contains(Point::new(10, 19)));
        // At the far end of i32 the edge is counted wide, never wrapped.
        let far = rectangle(i32::MAX - 1, i32::MAX - 1, i32::MAX, i32::MAX);
        assert!(far.contains(Point::new(i32::MAX, i32::MAX)));
    }

    #[test]
    fn two_rectangles_overlap_where_both_are_and_join_into_their_hull() {
        let left = rectangle(0, 0, 10, 10);
        let right = rectangle(5, 5, 10, 10);
        assert_eq!(left.intersection(right), Some(rectangle(5, 5, 5, 5)));
        assert_eq!(left.intersection(rectangle(10, 0, 5, 5)), None);
        assert_eq!(left.intersection(rectangle(0, 10, 5, 5)), None);
        assert_eq!(left.union(right), rectangle(0, 0, 15, 15));
        // A hull wider than i32 is held to i32.
        let wide = rectangle(i32::MIN, 0, 1, 1).union(rectangle(i32::MAX - 1, 0, 1, 1));
        assert_eq!(wide.size.width, i32::MAX);
    }

    #[test]
    fn points_and_sizes_say_what_they_are() {
        let point: Point<Logical> = Point::new(3, 4);
        assert_eq!(point.offset(Point::new(1, -1)), Point::new(4, 3));
        assert_eq!(
            Point::<Logical>::new(i32::MAX, 0)
                .offset(Point::new(1, 0))
                .x,
            i32::MAX
        );
        assert_eq!(format!("{point:?}"), "(3, 4)");
        let size: Size<Logical> = Size::new(2, 0);
        assert!(size.is_empty());
        assert!(!Size::<Logical>::new(1, 1).is_empty());
        assert_eq!(format!("{size:?}"), "2x0");
        assert_eq!(
            format!("{:?}", Rectangle::from_size(Size::<Logical>::new(1, 2))),
            "1x2 at (0, 0)"
        );
        assert_eq!(Rectangle::<Logical>::default(), rectangle(0, 0, 0, 0));
        assert_eq!(Point::<Logical>::default(), Point::new(0, 0));
        assert_eq!(Size::<Logical>::default(), Size::new(0, 0));
    }

    #[test]
    fn every_transform_survives_the_protocol_and_back() {
        let all = [
            Transform::Normal,
            Transform::Rotated90,
            Transform::Rotated180,
            Transform::Rotated270,
            Transform::Flipped,
            Transform::Flipped90,
            Transform::Flipped180,
            Transform::Flipped270,
        ];
        for transform in all {
            let wire: wl_output::Transform = transform.into();
            assert_eq!(Transform::from(wire), transform);
        }
        let quarter: Vec<bool> = all
            .iter()
            .map(|transform| transform.is_quarter_turn())
            .collect();
        assert_eq!(
            quarter,
            [false, true, false, true, false, true, false, true]
        );
    }

    #[test]
    fn a_surface_measures_its_buffer_turned_and_divided_by_its_scale() {
        let buffer: Size<Buffer> = Size::new(400, 200);
        assert_eq!(
            surface_size(buffer, 1, Transform::Normal),
            Size::new(400, 200)
        );
        assert_eq!(
            surface_size(buffer, 2, Transform::Normal),
            Size::new(200, 100)
        );
        assert_eq!(
            surface_size(buffer, 2, Transform::Rotated90),
            Size::new(100, 200)
        );
        // A scale below one cannot divide by nought.
        assert_eq!(
            surface_size(buffer, 0, Transform::Flipped),
            Size::new(400, 200)
        );
    }

    mod properties {
        //! The laws of points in rectangles, their overlaps and their hulls,
        //! for any rectangles: within the span a protocol's numbers take,
        //! exactly; at the ends of `i32`, never a panic or a wrap.

        use proptest::prelude::*;

        use crate::geometry::{Logical, Point, Rectangle, Size};

        /// A rectangle of a span a screen takes, its size possibly empty.
        fn rectangle() -> impl Strategy<Value = Rectangle<Logical>> {
            (-1000..1000, -1000..1000, -10..1000, -10..1000).prop_map(|(x, y, width, height)| {
                Rectangle::new(Point::new(x, y), Size::new(width, height))
            })
        }

        fn point() -> impl Strategy<Value = Point<Logical>> {
            (-1100..2100, -1100..2100).prop_map(|(x, y)| Point::new(x, y))
        }

        /// Any rectangle the wire can carry.
        fn any_rectangle() -> impl Strategy<Value = Rectangle<Logical>> {
            any::<(i32, i32, i32, i32)>().prop_map(|(x, y, width, height)| {
                Rectangle::new(Point::new(x, y), Size::new(width, height))
            })
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_point_is_in_an_overlap_exactly_when_it_is_in_both(
                a in rectangle(),
                b in rectangle(),
                p in point(),
            ) {
                let overlap = a.intersection(b);
                prop_assert_eq!(overlap, b.intersection(a));
                prop_assert_eq!(
                    overlap.is_some_and(|overlap| overlap.contains(p)),
                    a.contains(p) && b.contains(p)
                );
                if let Some(overlap) = overlap {
                    prop_assert!(!overlap.size.is_empty());
                }
            }

            #[test]
            fn a_hull_holds_every_point_of_both(a in rectangle(), b in rectangle(), p in point()) {
                let hull = a.union(b);
                prop_assert_eq!(hull, b.union(a));
                if a.contains(p) || b.contains(p) {
                    prop_assert!(hull.contains(p));
                }
            }

            #[test]
            fn a_rectangle_holds_what_lies_from_its_corner_within_its_size(
                a in rectangle(),
                p in point(),
            ) {
                let inside = p.x >= a.location.x
                    && p.y >= a.location.y
                    && p.x - a.location.x < a.size.width
                    && p.y - a.location.y < a.size.height;
                prop_assert_eq!(a.contains(p), inside);
            }

            #[test]
            fn no_rectangle_of_the_wire_overflows(
                a in any_rectangle(),
                b in any_rectangle(),
                x in any::<i32>(),
                y in any::<i32>(),
            ) {
                let p = Point::new(x, y);
                let hull = a.union(b);
                prop_assert!(hull.size.width >= 0 && hull.size.height >= 0);
                if let Some(overlap) = a.intersection(b) {
                    prop_assert!(overlap.size.width > 0 && overlap.size.height > 0);
                    prop_assert_eq!(overlap.contains(p), a.contains(p) && b.contains(p));
                }
                let _ = p.offset(a.location);
            }
        }
    }
}
