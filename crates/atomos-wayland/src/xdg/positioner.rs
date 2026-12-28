// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0112 records.

//! `xdg_positioner`: how a popup is placed against its parent -- an anchor
//! rectangle on the parent, the edge or corner of it the popup hangs from,
//! the direction it grows in, and an offset -- and where that puts it.
//!
//! One departure from Smithay, which follows the protocol: an anchor
//! rectangle of no width or height is allowed (a popover pointing at a
//! point); Smithay refused it as invalid input, which the protocol reserves
//! for a negative size.

use std::sync::Mutex;

use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{
    self, Anchor, ConstraintAdjustment, Gravity, XdgPositioner,
};
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource};

use crate::geometry::{Logical, Point, Rectangle, Size};
use crate::locking::locked;
use crate::serial::Serial;
use crate::xdg::XdgShellState;

/// What a positioner says, as the popup's parent and the compositor read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Positioner {
    /// The popup's size; nought until the client sets it.
    pub size: Size<Logical>,
    /// The rectangle on the parent's window geometry the popup is placed
    /// against; `None` until the client sets it.
    pub anchor_rectangle: Option<Rectangle<Logical>>,
    /// The edge or corner of the anchor rectangle the popup hangs from.
    pub anchor: Anchor,
    /// The direction the popup grows in from there.
    pub gravity: Gravity,
    /// How the compositor may move the popup to keep it on screen.
    pub constraint_adjustment: ConstraintAdjustment,
    /// A move after the anchoring.
    pub offset: Point<Logical>,
    /// Whether the popup is placed again when its parent moves.
    pub reactive: bool,
    /// The parent's size the client assumed.
    pub parent_size: Option<Size<Logical>>,
    /// The parent's configure the client assumed.
    pub parent_configure: Option<Serial>,
}

impl Default for Positioner {
    fn default() -> Self {
        Self {
            size: Size::default(),
            anchor_rectangle: None,
            anchor: Anchor::None,
            gravity: Gravity::None,
            constraint_adjustment: ConstraintAdjustment::NONE,
            offset: Point::default(),
            reactive: false,
            parent_size: None,
            parent_configure: None,
        }
    }
}

impl Positioner {
    /// Whether the client set what a popup needs: its size and an anchor
    /// rectangle.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.size.is_empty() && self.anchor_rectangle.is_some()
    }

    /// Where the popup goes, relative to its parent's window geometry, before
    /// the compositor keeps it on screen. Every number is the client's, so
    /// the place is counted in `i64`, where no sum of them overflows, and
    /// held to the ends of `i32`.
    #[must_use]
    pub fn geometry(&self) -> Rectangle<Logical> {
        let anchor = self.anchor_rectangle.unwrap_or_default();
        let (horizontal, vertical) = anchor_sides(self.anchor);
        let x = i64::from(anchor.location.x) + anchored(horizontal, anchor.size.width);
        let y = i64::from(anchor.location.y) + anchored(vertical, anchor.size.height);
        let (horizontal, vertical) = gravity_sides(self.gravity);
        let x = x + i64::from(self.offset.x) - grown(horizontal, self.size.width);
        let y = y + i64::from(self.offset.y) - grown(vertical, self.size.height);
        Rectangle::new(Point::new(held(x), held(y)), self.size)
    }
}

/// How far into an anchor rectangle's span of `length` its `side` lies.
fn anchored(side: Side, length: i32) -> i64 {
    match side {
        Side::Start => 0,
        Side::End => i64::from(length),
        Side::Middle => i64::from(length) / 2,
    }
}

/// How far before the anchor point a popup of `length` begins, growing
/// towards `side`: a whole length towards the start, none towards the end.
fn grown(side: Side, length: i32) -> i64 {
    match side {
        Side::Start => i64::from(length),
        Side::End => 0,
        Side::Middle => i64::from(length) / 2,
    }
}

/// A place counted in `i64`, held to the ends of `i32`.
fn held(place: i64) -> i32 {
    i32::try_from(place.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or_default()
}

/// Which side of an axis: left or top, right or bottom, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Start,
    End,
    Middle,
}

/// The sides of the anchor rectangle `anchor` names, horizontal then
/// vertical.
fn anchor_sides(anchor: Anchor) -> (Side, Side) {
    match anchor {
        Anchor::Top => (Side::Middle, Side::Start),
        Anchor::Bottom => (Side::Middle, Side::End),
        Anchor::Left => (Side::Start, Side::Middle),
        Anchor::Right => (Side::End, Side::Middle),
        Anchor::TopLeft => (Side::Start, Side::Start),
        Anchor::BottomLeft => (Side::Start, Side::End),
        Anchor::TopRight => (Side::End, Side::Start),
        Anchor::BottomRight => (Side::End, Side::End),
        Anchor::None => (Side::Middle, Side::Middle),
    }
}

/// The directions `gravity` grows in: towards the start (left, up), the end
/// (right, down), or centred.
fn gravity_sides(gravity: Gravity) -> (Side, Side) {
    match gravity {
        Gravity::Top => (Side::Middle, Side::Start),
        Gravity::Bottom => (Side::Middle, Side::End),
        Gravity::Left => (Side::Start, Side::Middle),
        Gravity::Right => (Side::End, Side::Middle),
        Gravity::TopLeft => (Side::Start, Side::Start),
        Gravity::BottomLeft => (Side::Start, Side::End),
        Gravity::TopRight => (Side::End, Side::Start),
        Gravity::BottomRight => (Side::End, Side::End),
        Gravity::None => (Side::Middle, Side::Middle),
    }
}

/// What an `xdg_positioner` carries while the client sets it.
#[derive(Debug, Default)]
pub struct PositionerData {
    positioner: Mutex<Positioner>,
}

impl PositionerData {
    /// What the positioner says now.
    #[must_use]
    pub fn positioner(&self) -> Positioner {
        *locked(&self.positioner)
    }
}

impl<D> Dispatch<XdgPositioner, PositionerData, D> for XdgShellState
where
    D: Dispatch<XdgPositioner, PositionerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        resource: &XdgPositioner,
        request: xdg_positioner::Request,
        data: &PositionerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let mut positioner = locked(&data.positioner);
        let invalid =
            |why: &str| resource.post_error(xdg_positioner::Error::InvalidInput, why.to_owned());
        match request {
            xdg_positioner::Request::SetSize { width, height } => {
                if width < 1 || height < 1 {
                    invalid("a popup's size must be positive");
                } else {
                    positioner.size = Size::new(width, height);
                }
            }
            xdg_positioner::Request::SetAnchorRect {
                x,
                y,
                width,
                height,
            } => {
                if width < 0 || height < 0 {
                    invalid("an anchor rectangle's size must not be negative");
                } else {
                    positioner.anchor_rectangle =
                        Some(Rectangle::new(Point::new(x, y), Size::new(width, height)));
                }
            }
            xdg_positioner::Request::SetAnchor { anchor } => match anchor {
                WEnum::Value(anchor) => positioner.anchor = anchor,
                WEnum::Unknown(_) => invalid("the anchor is none of the protocol's"),
            },
            xdg_positioner::Request::SetGravity { gravity } => match gravity {
                WEnum::Value(gravity) => positioner.gravity = gravity,
                WEnum::Unknown(_) => invalid("the gravity is none of the protocol's"),
            },
            xdg_positioner::Request::SetConstraintAdjustment {
                constraint_adjustment,
            } => {
                positioner.constraint_adjustment = match constraint_adjustment {
                    WEnum::Value(adjustment) => adjustment,
                    // Bits a newer protocol may add are ignored.
                    WEnum::Unknown(bits) => ConstraintAdjustment::from_bits_truncate(bits),
                };
            }
            xdg_positioner::Request::SetOffset { x, y } => positioner.offset = Point::new(x, y),
            xdg_positioner::Request::SetReactive => positioner.reactive = true,
            xdg_positioner::Request::SetParentSize {
                parent_width,
                parent_height,
            } => {
                if parent_width < 0 || parent_height < 0 {
                    invalid("a parent's size must not be negative");
                } else {
                    positioner.parent_size = Some(Size::new(parent_width, parent_height));
                }
            }
            xdg_positioner::Request::SetParentConfigure { serial } => {
                positioner.parent_configure = Some(Serial::from(serial));
            }
            // What a popup took stays its own.
            xdg_positioner::Request::Destroy => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{Anchor, Gravity};

    use super::Positioner;
    use crate::geometry::{Point, Rectangle, Size};

    fn positioned(anchor: Anchor, gravity: Gravity) -> Rectangle<crate::geometry::Logical> {
        Positioner {
            size: Size::new(20, 10),
            anchor_rectangle: Some(Rectangle::new(Point::new(100, 100), Size::new(40, 30))),
            anchor,
            gravity,
            offset: Point::new(1, 2),
            ..Positioner::default()
        }
        .geometry()
    }

    #[test]
    fn a_popup_hangs_from_its_anchor_and_grows_with_its_gravity() {
        // Below the anchor's bottom right corner, growing down and right.
        assert_eq!(
            positioned(Anchor::BottomRight, Gravity::BottomRight),
            Rectangle::new(Point::new(141, 132), Size::new(20, 10))
        );
        // Above its top left corner, growing up and left.
        assert_eq!(
            positioned(Anchor::TopLeft, Gravity::TopLeft),
            Rectangle::new(Point::new(81, 92), Size::new(20, 10))
        );
        // Centred on the centre.
        assert_eq!(
            positioned(Anchor::None, Gravity::None),
            Rectangle::new(Point::new(111, 112), Size::new(20, 10))
        );
        for (anchor, gravity, location) in [
            (Anchor::Top, Gravity::Top, Point::new(111, 92)),
            (Anchor::Bottom, Gravity::Bottom, Point::new(111, 132)),
            (Anchor::Left, Gravity::Left, Point::new(81, 112)),
            (Anchor::Right, Gravity::Right, Point::new(141, 112)),
            (Anchor::BottomLeft, Gravity::BottomLeft, Point::new(81, 132)),
            (Anchor::TopRight, Gravity::TopRight, Point::new(141, 92)),
        ] {
            assert_eq!(positioned(anchor, gravity).location, location, "{anchor:?}");
        }
    }

    #[test]
    fn a_positioner_is_complete_with_a_size_and_an_anchor_rectangle() {
        let mut positioner = Positioner::default();
        assert!(!positioner.is_complete());
        positioner.size = Size::new(1, 1);
        assert!(!positioner.is_complete());
        positioner.anchor_rectangle = Some(Rectangle::default());
        assert!(positioner.is_complete());
    }

    #[test]
    fn a_popup_placed_past_the_ends_of_the_numbers_is_held_at_them() {
        // Hung from the right edge of an anchor rectangle at the largest x.
        let right = Positioner {
            size: Size::new(1, 1),
            anchor_rectangle: Some(Rectangle::new(Point::new(i32::MAX, 0), Size::new(1, 1))),
            anchor: Anchor::Right,
            ..Positioner::default()
        };
        assert_eq!(
            right.geometry(),
            Rectangle::new(Point::new(i32::MAX, 0), Size::new(1, 1))
        );
        // Grown up and left of the smallest place, and moved further still.
        let left = Positioner {
            size: Size::new(i32::MAX, i32::MAX),
            anchor_rectangle: Some(Rectangle::new(
                Point::new(i32::MIN, i32::MIN),
                Size::default(),
            )),
            gravity: Gravity::TopLeft,
            offset: Point::new(i32::MIN, i32::MIN),
            ..Positioner::default()
        };
        assert_eq!(left.geometry().location, Point::new(i32::MIN, i32::MIN));
    }

    mod properties {
        //! A popup's place is defined for every positioner a client can
        //! send: it keeps the popup's size, and an offset one further moves
        //! it one further, or not at all where it is held at the end.

        use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{Anchor, Gravity};
        use proptest::prelude::*;

        use crate::geometry::{Point, Rectangle, Size};
        use crate::xdg::Positioner;

        fn anchors() -> impl Strategy<Value = Anchor> {
            prop::sample::select(vec![
                Anchor::None,
                Anchor::Top,
                Anchor::Bottom,
                Anchor::Left,
                Anchor::Right,
                Anchor::TopLeft,
                Anchor::BottomLeft,
                Anchor::TopRight,
                Anchor::BottomRight,
            ])
        }

        fn gravities() -> impl Strategy<Value = Gravity> {
            prop::sample::select(vec![
                Gravity::None,
                Gravity::Top,
                Gravity::Bottom,
                Gravity::Left,
                Gravity::Right,
                Gravity::TopLeft,
                Gravity::BottomLeft,
                Gravity::TopRight,
                Gravity::BottomRight,
            ])
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_popup_s_place_is_defined_for_every_positioner(
                (x, y, width, height) in any::<(i32, i32, i32, i32)>(),
                (anchor_width, anchor_height) in any::<(i32, i32)>(),
                offset_x in i32::MIN..i32::MAX,
                offset_y in any::<i32>(),
                anchor in anchors(),
                gravity in gravities(),
            ) {
                let positioner = Positioner {
                    size: Size::new(width, height),
                    anchor_rectangle: Some(Rectangle::new(
                        Point::new(x, y),
                        Size::new(anchor_width, anchor_height),
                    )),
                    anchor,
                    gravity,
                    offset: Point::new(offset_x, offset_y),
                    ..Positioner::default()
                };
                let placed = positioner.geometry();
                prop_assert_eq!(placed.size, positioner.size);
                let further = Positioner {
                    offset: Point::new(offset_x + 1, offset_y),
                    ..positioner
                }
                .geometry();
                let moved = i64::from(further.location.x) - i64::from(placed.location.x);
                prop_assert!(moved == 0 || moved == 1, "moved by {}", moved);
                prop_assert_eq!(further.location.y, placed.location.y);
            }
        }
    }
}
