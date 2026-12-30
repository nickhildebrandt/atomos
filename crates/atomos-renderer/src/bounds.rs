// SPDX-License-Identifier: Apache-2.0

//! An axis-aligned rectangle of whole device pixels on the target: what a
//! fragment covers there, what is damaged, and what a scissor lets through.

use atomos_graphics::Rect;
use atomos_scene::Area;

use crate::instance::Placement;

/// The pixels from `left` and `top` up to, not including, `right` and
/// `bottom`; empty where either side holds none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Bounds {
    pub(crate) left: i32,
    pub(crate) top: i32,
    pub(crate) right: i32,
    pub(crate) bottom: i32,
}

impl Bounds {
    /// The whole of a target `width` by `height`.
    pub(crate) fn whole(width: u32, height: u32) -> Self {
        Self {
            left: 0,
            top: 0,
            right: i32::try_from(width).unwrap_or(i32::MAX),
            bottom: i32::try_from(height).unwrap_or(i32::MAX),
        }
    }

    /// Whether it holds no pixel.
    pub(crate) fn is_empty(self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }

    /// The pixels both hold.
    pub(crate) fn intersection(self, other: Self) -> Self {
        Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }

    /// The smallest bounds that hold both.
    pub(crate) fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }

    /// Whether the two share a pixel.
    pub(crate) fn meets(self, other: Self) -> bool {
        !self.intersection(other).is_empty()
    }

    /// How many pixels it holds.
    pub(crate) fn area(self) -> u64 {
        if self.is_empty() {
            return 0;
        }
        u64::from(self.right.abs_diff(self.left)) * u64::from(self.bottom.abs_diff(self.top))
    }

    /// Its width and height, nought where empty.
    pub(crate) fn size(self) -> (u32, u32) {
        if self.is_empty() {
            return (0, 0);
        }
        (
            self.right.abs_diff(self.left),
            self.bottom.abs_diff(self.top),
        )
    }

    /// The device pixels that `area` of a space placed by `placement`
    /// touches: the smallest bounds holding its four corners' images,
    /// widened to whole pixels, and by `margin` of the space's own units
    /// first.
    pub(crate) fn of(placement: Placement, area: [f32; 4], margin: f32) -> Self {
        let [x, y, width, height] = area;
        let (left, top) = (x - margin, y - margin);
        let (right, bottom) = (x + width + margin, y + height + margin);
        let corners = [
            placement.apply([left, top]),
            placement.apply([right, top]),
            placement.apply([left, bottom]),
            placement.apply([right, bottom]),
        ];
        let mut lowest = [f32::INFINITY; 2];
        let mut highest = [f32::NEG_INFINITY; 2];
        for [across, down] in corners {
            lowest = [lowest[0].min(across), lowest[1].min(down)];
            highest = [highest[0].max(across), highest[1].max(down)];
        }
        Self {
            left: pixel(lowest[0].floor()),
            top: pixel(lowest[1].floor()),
            right: pixel(highest[0].ceil()),
            bottom: pixel(highest[1].ceil()),
        }
    }

    /// The device pixels wholly inside `area` of a space placed by
    /// `placement`, which turns nothing: its placed edges rounded inwards
    /// to whole pixels.
    pub(crate) fn inside(placement: Placement, area: [f32; 4]) -> Self {
        let [x, y, width, height] = area;
        let [first_across, first_down] = placement.apply([x, y]);
        let [last_across, last_down] = placement.apply([x + width, y + height]);
        Self {
            left: pixel(first_across.min(last_across).ceil()),
            top: pixel(first_down.min(last_down).ceil()),
            right: pixel(first_across.max(last_across).floor()),
            bottom: pixel(first_down.max(last_down).floor()),
        }
    }

    /// The same pixels moved `across` and `down`.
    pub(crate) fn moved(self, across: i32, down: i32) -> Self {
        Self {
            left: self.left.saturating_add(across),
            top: self.top.saturating_add(down),
            right: self.right.saturating_add(across),
            bottom: self.bottom.saturating_add(down),
        }
    }

    /// As GL's scissor takes it: from its top left, rows from the top.
    pub(crate) fn rect(self) -> Rect {
        let (width, height) = self.size();
        Rect {
            x: self.left,
            y: self.top,
            width,
            height,
        }
    }
}

/// A scene's area as a shader's rectangle: left, top, width, height.
#[expect(
    clippy::cast_precision_loss,
    reason = "a place on a target is far below 2^24, where f32 is exact"
)]
pub(crate) fn rectangle(area: Area) -> [f32; 4] {
    [
        area.left() as f32,
        area.top() as f32,
        area.width() as f32,
        area.height() as f32,
    ]
}

/// A float's whole number of device pixels, held within 32 bits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a float's cast saturates at the range of 32 bits, a NaN nought"
)]
fn pixel(value: f32) -> i32 {
    value as i32
}

#[cfg(test)]
mod tests {
    use atomos_scene::Area;

    use super::{Bounds, rectangle};
    use crate::instance::Placement;

    /// Technique: partition, boundary. Oracle: specification.
    #[test]
    fn bounds_meet_join_and_measure_whole_pixels() {
        let a = Bounds {
            left: 0,
            top: 0,
            right: 10,
            bottom: 10,
        };
        let b = Bounds {
            left: 5,
            top: 8,
            right: 20,
            bottom: 9,
        };
        assert_eq!(a.intersection(b).area(), 5);
        assert_eq!(a.union(b).size(), (20, 10));
        assert!(a.meets(b));
        let beside = Bounds { left: 10, ..a };
        assert!(!a.meets(Bounds {
            right: 15,
            ..beside
        }));
        assert!(beside.is_empty());
        assert_eq!(beside.area(), 0);
        assert_eq!(beside.size(), (0, 0));
        assert_eq!(Bounds::whole(4, 3).area(), 12);
        assert_eq!(Bounds::whole(u32::MAX, 1).right, i32::MAX);
        let rect = b.rect();
        assert_eq!((rect.x, rect.y, rect.width, rect.height), (5, 8, 15, 1));
    }

    /// Technique: partition. Oracle: specification.
    #[test]
    fn an_area_placed_covers_every_pixel_its_corners_touch() {
        let area = rectangle(Area::new(2, 3, 6, 5).expect("ordered"));
        assert_eq!(area, [2.0, 3.0, 4.0, 2.0]);
        assert_eq!(
            Bounds::of(Placement::IDENTITY, area, 0.0),
            Bounds {
                left: 2,
                top: 3,
                right: 6,
                bottom: 5
            }
        );
        assert_eq!(
            Bounds::of(Placement::IDENTITY, area, 1.0),
            Bounds {
                left: 1,
                top: 2,
                right: 7,
                bottom: 6
            }
        );
        let turned = Placement {
            linear: [0.0, 1.0, -1.0, 0.0],
            offset: [0.5, 0.0],
        };
        // (2, 3) .. (6, 5) turned a quarter: x' = -y + 0.5, y' = x.
        assert_eq!(
            Bounds::of(turned, area, 0.0),
            Bounds {
                left: -5,
                top: 2,
                right: -2,
                bottom: 6
            }
        );
        let far = Placement {
            linear: Placement::IDENTITY.linear,
            offset: [1e12, -1e12],
        };
        let clamped = Bounds::of(far, area, 0.0);
        assert_eq!((clamped.left, clamped.top), (i32::MAX, i32::MIN));
    }

    /// Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_pixels_wholly_inside_an_area_are_its_edges_rounded_inwards() {
        let halves = [1.5, 2.0, 4.0, 3.5];
        assert_eq!(
            Bounds::inside(Placement::IDENTITY, halves),
            Bounds {
                left: 2,
                top: 2,
                right: 5,
                bottom: 5
            }
        );
        let flipped = Placement {
            linear: [-2.0, 0.0, 0.0, 1.0],
            offset: [20.0, 0.0],
        };
        // x' = 20 - 2x: 1.5 .. 5.5 lands on 9 .. 17.
        assert_eq!(
            Bounds::inside(flipped, halves),
            Bounds {
                left: 9,
                top: 2,
                right: 17,
                bottom: 5
            }
        );
        assert!(Bounds::inside(Placement::IDENTITY, [0.2, 0.0, 0.6, 1.0]).is_empty());
        let moved = Bounds::whole(4, 3).moved(-2, 5);
        assert_eq!(
            moved,
            Bounds {
                left: -2,
                top: 5,
                right: 2,
                bottom: 8
            }
        );
        assert_eq!(Bounds::whole(4, 3).moved(i32::MAX, 0).right, i32::MAX);
    }
}
