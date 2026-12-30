// SPDX-License-Identifier: Apache-2.0

//! Where a scene draws: areas whose edges are whole device pixels,
//! outlines with their corners' radii fitted to them, and the affine
//! transform of a group.
//!
//! A view lays out in logical units; the scene holds device pixels. The
//! one way between them is the scale a window is drawn at,
//! `atomos-display-scale`'s [`Scale`], the one type of a scale in atomos
//! and the one home of its rounding (decision 0341; the coordinator's
//! ruling of 2026-12-26, D-20261226-2153: a core technology stands once).
//! [`Scale::physical_in_parts`] snaps each edge to the nearest device
//! pixel on its own, never a position and a size apart, so that two areas
//! that share a logical edge share its device pixel at every scale -- no
//! gap and no overlap between neighbours (drawing §3.8) --, a half away
//! from nought as the compositor rounds, so that an application's layer,
//! a subsurface, lands on the pixel the compositor places it on. With 4
//! parts it places a glyph at a quarter pixel across; with 64 it measures
//! a corner's radius or a shadow's blur. [`Area::snapped`] is an area
//! between four logical edges so snapped.

use atomos_display_scale::Scale;

use crate::Fault;

/// An axis-aligned area in whole device pixels, from its left and top edges
/// to its right and bottom ones; an area of no width or no height is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Area {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Area {
    /// The area between `left`, `top`, `right` and `bottom`, in device
    /// pixels.
    ///
    /// # Errors
    ///
    /// [`Fault::Unordered`] where `right` lies left of `left` or `bottom`
    /// above `top`.
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Result<Self, Fault> {
        if left > right || top > bottom {
            return Err(Fault::Unordered);
        }
        Ok(Self {
            left,
            top,
            right,
            bottom,
        })
    }

    /// The area between the logical edges `left`, `top`, `right` and
    /// `bottom` at `scale`, each snapped to its device pixel on its own
    /// ([`Scale::physical_in_parts`] in whole pixels).
    ///
    /// # Errors
    ///
    /// [`Fault::Unrepresentable`] where an edge is no finite number or
    /// lies beyond the 32 bits of a coordinate, and [`Fault::Unordered`]
    /// where `right` lies left of `left` or `bottom` above `top`.
    pub fn snapped(
        scale: Scale,
        left: f32,
        top: f32,
        right: f32,
        bottom: f32,
    ) -> Result<Self, Fault> {
        let edge = |logical: f32| {
            scale
                .physical_in_parts(logical, 1)
                .ok_or(Fault::Unrepresentable)
        };
        Self::new(edge(left)?, edge(top)?, edge(right)?, edge(bottom)?)
    }

    /// The area `width` across and `height` down from `left` and `top`, in
    /// device pixels.
    ///
    /// # Errors
    ///
    /// [`Fault::Unrepresentable`] where its right or bottom edge lies
    /// beyond the 32 bits of a coordinate.
    pub fn sized(left: i32, top: i32, width: u32, height: u32) -> Result<Self, Fault> {
        let edge = |from: i32, by: u32| {
            i32::try_from(i64::from(from) + i64::from(by)).map_err(|_| Fault::Unrepresentable)
        };
        Ok(Self {
            left,
            top,
            right: edge(left, width)?,
            bottom: edge(top, height)?,
        })
    }

    /// The area moved by `x` across and `y` down, in device pixels: with
    /// a node's origin taken away, an area of the window in the node's own
    /// coordinates (the crate's page, "A node's own coordinates").
    ///
    /// # Errors
    ///
    /// [`Fault::Unrepresentable`] where an edge moved lies beyond the 32
    /// bits of a coordinate.
    pub fn translated(self, x: i32, y: i32) -> Result<Self, Fault> {
        let moved = |edge: i32, by: i32| edge.checked_add(by).ok_or(Fault::Unrepresentable);
        Ok(Self {
            left: moved(self.left, x)?,
            top: moved(self.top, y)?,
            right: moved(self.right, x)?,
            bottom: moved(self.bottom, y)?,
        })
    }

    /// The left edge.
    #[must_use]
    pub const fn left(self) -> i32 {
        self.left
    }

    /// The top edge.
    #[must_use]
    pub const fn top(self) -> i32 {
        self.top
    }

    /// The right edge.
    #[must_use]
    pub const fn right(self) -> i32 {
        self.right
    }

    /// The bottom edge.
    #[must_use]
    pub const fn bottom(self) -> i32 {
        self.bottom
    }

    /// Its width in device pixels.
    #[must_use]
    pub const fn width(self) -> u32 {
        self.right.abs_diff(self.left)
    }

    /// Its height in device pixels.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.bottom.abs_diff(self.top)
    }
}

/// The radii of a rectangle's four corners, each a quarter circle, in
/// sixty-fourths of a device pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Radii {
    /// The top left corner's.
    pub top_left: u32,
    /// The top right corner's.
    pub top_right: u32,
    /// The bottom right corner's.
    pub bottom_right: u32,
    /// The bottom left corner's.
    pub bottom_left: u32,
}

impl Radii {
    /// Every corner square.
    pub const SQUARE: Self = Self::uniform(0);

    /// Every corner of the radius `sixty_fourths`.
    #[must_use]
    pub const fn uniform(sixty_fourths: u32) -> Self {
        Self {
            top_left: sixty_fourths,
            top_right: sixty_fourths,
            bottom_right: sixty_fourths,
            bottom_left: sixty_fourths,
        }
    }

    /// The radii in the order the serial form writes them: top left, top
    /// right, bottom right, bottom left.
    pub(crate) const fn clockwise(self) -> [u32; 4] {
        [
            self.top_left,
            self.top_right,
            self.bottom_right,
            self.bottom_left,
        ]
    }
}

/// A rectangle with rounded corners: its area and its radii, fitted to it.
///
/// Radii too large for their sides are scaled down together, by the one
/// factor that makes the two radii of the most crowded side fill it exactly,
/// as CSS Backgrounds and Borders Level 3 §5.5 ("Overlapping Curves")
/// scales a box's, so that every corner keeps its share and the shape is
/// the one a browser and GTK draw for the same values. libadwaita's pills,
/// whose radius is "as round as can be", are so written with any radius at
/// least half their height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Outline {
    area: Area,
    radii: Radii,
}

impl Outline {
    /// `area` with its corners rounded by `radii`, scaled down where two
    /// of them overlap along a side.
    #[must_use]
    pub fn new(area: Area, radii: Radii) -> Self {
        let width = u64::from(area.width()) * 64;
        let height = u64::from(area.height()) * 64;
        let sides = [
            (width, radii.top_left, radii.top_right),
            (height, radii.top_right, radii.bottom_right),
            (width, radii.bottom_right, radii.bottom_left),
            (height, radii.bottom_left, radii.top_left),
        ];
        // The smallest ratio of a side to the sum of its two radii, as a
        // fraction: the factor every radius is scaled by where it is below
        // one.
        let mut factor: Option<(u64, u64)> = None;
        for (side, first, second) in sides {
            let sum = u64::from(first) + u64::from(second);
            if sum > side
                && factor.is_none_or(|(numerator, denominator)| {
                    u128::from(side) * u128::from(denominator)
                        < u128::from(numerator) * u128::from(sum)
                })
            {
                factor = Some((side, sum));
            }
        }
        let Some((numerator, denominator)) = factor else {
            return Self { area, radii };
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the factor is below one, so the product is below the radius, a u32"
        )]
        let scaled = |radius: u32| {
            // A radius of 32 bits times a side of 38 bits: 70 bits.
            (u128::from(radius) * u128::from(numerator) / u128::from(denominator)) as u32
        };
        Self {
            area,
            radii: Radii {
                top_left: scaled(radii.top_left),
                top_right: scaled(radii.top_right),
                bottom_right: scaled(radii.bottom_right),
                bottom_left: scaled(radii.bottom_left),
            },
        }
    }

    /// `area` with `radii` exactly as they are, where they fit it.
    pub(crate) fn fitted(area: Area, radii: Radii) -> Result<Self, Fault> {
        let outline = Self::new(area, radii);
        if outline.radii == radii {
            Ok(outline)
        } else {
            Err(Fault::RadiiUnfitted)
        }
    }

    /// The rectangle.
    #[must_use]
    pub const fn area(self) -> Area {
        self.area
    }

    /// Its corners' radii, fitted.
    #[must_use]
    pub const fn radii(self) -> Radii {
        self.radii
    }
}

/// An affine transform of the plane, the matrix
///
/// ```text
/// | xx  xy  x |
/// | yx  yy  y |
/// ```
///
/// taking a point `(u, v)` of the group it transforms to `(xx u + xy v + x,
/// yx u + yy v + y)` in the space around the group. Its four linear
/// coefficients are fixed-point numbers of 16 fractional bits (65,536 is
/// one), its translation is in sixty-fourths of a device pixel: whole
/// numbers, so that a transform is equal to itself and its writing is
/// exact; a float the graphics card takes holds each exactly up to 2^24,
/// 256 times a scale or 262,144 pixels across, beyond any window's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Affine {
    /// How far a step across moves across, in 65,536ths.
    pub xx: i32,
    /// How far a step across moves down, in 65,536ths.
    pub yx: i32,
    /// How far a step down moves across, in 65,536ths.
    pub xy: i32,
    /// How far a step down moves down, in 65,536ths.
    pub yy: i32,
    /// The translation across, in sixty-fourths of a device pixel.
    pub x: i32,
    /// The translation down, in sixty-fourths of a device pixel.
    pub y: i32,
}

impl Affine {
    /// The transform that moves nothing.
    pub const IDENTITY: Self = Self::translation(0, 0);

    /// A move by `x` across and `y` down, in sixty-fourths of a device
    /// pixel: a scrolled view's offset, a sliding popover.
    #[must_use]
    pub const fn translation(x: i32, y: i32) -> Self {
        Self {
            xx: 1 << 16,
            yx: 0,
            xy: 0,
            yy: 1 << 16,
            x,
            y,
        }
    }

    /// The transform as the plane geometry's, `atomos-geometry`'s
    /// [`atomos_geometry::Affine`], in which a renderer draws a group's
    /// paths: each coefficient exactly, the translation in device pixels.
    #[must_use]
    pub fn geometry(self) -> atomos_geometry::Affine {
        atomos_geometry::Affine::from_fixed([self.xx, self.yx, self.xy, self.yy, self.x, self.y])
    }

    /// The plane geometry's transform `affine` in the scene's fixed point,
    /// each coefficient rounded to its nearest step, a half away from
    /// nought as the scene rounds its edges; [`Affine::geometry`] taken back
    /// exactly.
    ///
    /// # Errors
    ///
    /// [`Fault::TransformUnrepresentable`] where a coefficient is no finite
    /// number, or lies beyond what its 32 bits of fixed point hold: a
    /// linear one from -32,768 to just under 32,768, a translation from
    /// -2^25 to just under 2^25 device pixels.
    pub fn from_geometry(affine: atomos_geometry::Affine) -> Result<Self, Fault> {
        let [xx, yx, xy, yy, x, y] = affine.to_fixed().ok_or(Fault::TransformUnrepresentable)?;
        Ok(Self {
            xx,
            yx,
            xy,
            yy,
            x,
            y,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Affine, Area, Outline, Radii, Scale};
    use crate::Fault;

    /// The scale of `value` 120ths.
    fn scale(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale from 1 to 4")
    }

    /// Verifies: REQ-SCENE-2. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_area_is_snapped_edge_by_edge_a_half_away_from_nought() {
        // 1.25: 0.4 logical units are half a device pixel, 2 are 2.5, 1.2
        // are 1.5.
        let area = Area::snapped(scale(150), 0.4, 0.0, 2.0, 1.2).expect("ordered");
        assert_eq!(
            (area.left(), area.top(), area.right(), area.bottom()),
            (1, 0, 3, 2)
        );
        assert_eq!((area.width(), area.height()), (2, 2));
        let below = Area::snapped(scale(150), -2.0, -0.4, 0.0, 0.0).expect("ordered");
        assert_eq!((below.left(), below.top()), (-3, -1));
        // Two logical units at 1.5 are three pixels, but four across
        // nought, as the compositor rounds.
        let across = Area::snapped(scale(180), -1.0, 0.0, 1.0, 0.0).expect("ordered");
        let beside = Area::snapped(scale(180), 1.0, 0.0, 3.0, 0.0).expect("ordered");
        assert_eq!((across.width(), beside.width()), (4, 3));
    }

    /// Verifies: REQ-SCENE-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_area_reversed_or_beyond_a_coordinate_is_refused() {
        let snapped =
            |left, top, right, bottom| Area::snapped(Scale::ONE, left, top, right, bottom);
        assert_eq!(snapped(2.0, 0.0, 1.0, 0.0), Err(Fault::Unordered));
        assert_eq!(snapped(0.0, 2.0, 0.0, 1.0), Err(Fault::Unordered));
        assert_eq!(
            snapped(f32::NAN, 0.0, 1.0, 1.0),
            Err(Fault::Unrepresentable)
        );
        assert_eq!(
            snapped(0.0, f32::INFINITY, 1.0, 1.0),
            Err(Fault::Unrepresentable)
        );
        assert_eq!(
            snapped(0.0, 0.0, 2_147_483_648.0, 1.0),
            Err(Fault::Unrepresentable)
        );
        assert_eq!(
            snapped(0.0, 0.0, 1.0, 2_147_483_648.0),
            Err(Fault::Unrepresentable)
        );
        assert_eq!(
            snapped(-2_147_483_648.0, 0.0, 2_147_483_520.0, 0.0).map(Area::right),
            Ok(2_147_483_520)
        );
        let widest = Area::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX).expect("ordered");
        assert_eq!((widest.width(), widest.height()), (u32::MAX, u32::MAX));
    }

    /// Verifies: REQ-SCENE-2. Technique: boundary. Oracle: specification.
    #[test]
    fn an_area_of_a_size_ends_within_a_coordinate_or_is_unrepresentable() {
        assert_eq!(Area::sized(-10, 5, 30, 0), Area::new(-10, 5, 20, 5));
        assert_eq!(
            Area::sized(i32::MIN, i32::MIN, u32::MAX, u32::MAX),
            Area::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX)
        );
        assert_eq!(Area::sized(1, 0, u32::MAX, 0), Err(Fault::Unrepresentable));
        assert_eq!(Area::sized(0, 1, 0, u32::MAX), Err(Fault::Unrepresentable));
    }

    /// Verifies: REQ-SCENE-14. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_area_moves_edge_by_edge_within_a_coordinate() {
        let area = Area::new(-10, 5, 20, 40).expect("ordered");
        assert_eq!(area.translated(-12, 7), Area::new(-22, 12, 8, 47));
        assert_eq!(area.translated(0, 0), Ok(area));
        let widest = Area::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX).expect("ordered");
        // Each edge on its own: the left, the top, the right, the bottom.
        assert_eq!(widest.translated(-1, 0), Err(Fault::Unrepresentable));
        assert_eq!(widest.translated(0, -1), Err(Fault::Unrepresentable));
        assert_eq!(widest.translated(1, 0), Err(Fault::Unrepresentable));
        assert_eq!(widest.translated(0, 1), Err(Fault::Unrepresentable));
        let point = Area::new(5, 5, 5, 5).expect("ordered");
        assert_eq!(
            point.translated(i32::MAX - 5, i32::MIN + 1),
            Area::new(i32::MAX, i32::MIN + 6, i32::MAX, i32::MIN + 6)
        );
    }

    /// Verifies: REQ-SCENE-5. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn radii_that_fit_their_sides_are_kept() {
        let area = Area::new(0, 0, 100, 40).expect("ordered");
        let radii = Radii {
            top_left: 20 * 64,
            top_right: 20 * 64,
            bottom_right: 0,
            bottom_left: 5 * 64,
        };
        let outline = Outline::new(area, radii);
        assert_eq!((outline.area(), outline.radii()), (area, radii));
        assert_eq!(Outline::fitted(area, radii), Ok(outline));
        assert_eq!(Radii::SQUARE, Radii::default());
        assert_eq!(Radii::uniform(7).clockwise(), [7, 7, 7, 7]);
    }

    /// Verifies: REQ-SCENE-5. Technique: boundary, decision-table. Oracle: specification.
    #[test]
    fn radii_too_large_are_scaled_down_by_the_most_crowded_side() {
        // A pill 100 by 40 with a radius of 9,999: the short sides decide,
        // each radius becomes half the height.
        let pill = Outline::new(
            Area::new(0, 0, 100, 40).expect("ordered"),
            Radii::uniform(9_999 * 64),
        );
        assert_eq!(pill.radii(), Radii::uniform(20 * 64));
        // The top side holds 60 and 60 of 100: everything is scaled by
        // 100/120, the left side's 60 and 10 of 80 fit already.
        let crowded = Outline::new(
            Area::new(0, 0, 100, 80).expect("ordered"),
            Radii {
                top_left: 60 * 64,
                top_right: 60 * 64,
                bottom_right: 10 * 64,
                bottom_left: 10 * 64,
            },
        );
        assert_eq!(
            crowded.radii(),
            Radii {
                top_left: 3_200,
                top_right: 3_200,
                bottom_right: 533,
                bottom_left: 533,
            }
        );
        // Of two crowded sides the more crowded decides: the right side's
        // 30 and 30 of 40 before the top's 30 and 30 of 50.
        let both = Outline::new(
            Area::new(0, 0, 50, 40).expect("ordered"),
            Radii::uniform(30 * 64),
        );
        assert_eq!(both.radii(), Radii::uniform(20 * 64));
        let empty = Outline::new(Area::new(5, 5, 5, 5).expect("ordered"), Radii::uniform(64));
        assert_eq!(empty.radii(), Radii::SQUARE);
        let widest = Outline::new(
            Area::new(i32::MIN, 0, i32::MAX, 1).expect("ordered"),
            Radii {
                top_left: u32::MAX,
                top_right: 0,
                bottom_right: 0,
                bottom_left: 0,
            },
        );
        assert_eq!(widest.radii().top_left, 64);
        // The largest radii crowding the largest sides they can: a product
        // of 70 bits, each radius scaled to half the side.
        let largest = Outline::new(
            Area::sized(0, 0, (1 << 27) - 1, (1 << 27) - 1).expect("within a coordinate"),
            Radii::uniform(u32::MAX),
        );
        assert_eq!(largest.radii(), Radii::uniform(u32::MAX - 31));
        assert_eq!(
            Outline::fitted(
                Area::new(0, 0, 100, 40).expect("ordered"),
                Radii::uniform(9_999)
            ),
            Err(Fault::RadiiUnfitted)
        );
    }

    /// Verifies: REQ-SCENE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_translation_moves_and_scales_by_one() {
        let moved = Affine::translation(64, -128);
        assert_eq!(
            (moved.xx, moved.yx, moved.xy, moved.yy),
            (65_536, 0, 0, 65_536)
        );
        assert_eq!((moved.x, moved.y), (64, -128));
        assert_eq!(Affine::IDENTITY, Affine::translation(0, 0));
    }
}
