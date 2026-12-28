// SPDX-License-Identifier: Apache-2.0

//! One instance as every program reads it ([`crate::program::VERTEX`]):
//! its quad, its shapes, its parameters, where it lies and what clips it,
//! and its two colours, written in the bytes GL reads.

use crate::program::STRIDE;

/// A place of the plane as a shader takes it: an affine transform's two
/// columns of its linear part and its translation, in device pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Placement {
    /// The linear part's columns: across `[xx, yx]`, down `[xy, yy]`.
    pub(crate) linear: [f32; 4],
    /// The translation.
    pub(crate) offset: [f32; 2],
}

impl Placement {
    /// The placement that moves nothing.
    pub(crate) const IDENTITY: Self = Self {
        linear: [1.0, 0.0, 0.0, 1.0],
        offset: [0.0, 0.0],
    };

    /// `inner` applied first, then `self`.
    pub(crate) fn then(self, inner: Self) -> Self {
        let [across_x, across_y] = self.turned([inner.linear[0], inner.linear[1]]);
        let [down_x, down_y] = self.turned([inner.linear[2], inner.linear[3]]);
        Self {
            linear: [across_x, across_y, down_x, down_y],
            offset: self.apply(inner.offset),
        }
    }

    /// Where `point` lands.
    pub(crate) fn apply(self, point: [f32; 2]) -> [f32; 2] {
        let [across, down] = self.turned(point);
        [across + self.offset[0], down + self.offset[1]]
    }

    /// Where the linear part alone takes `point`.
    fn turned(self, [across, down]: [f32; 2]) -> [f32; 2] {
        let [xx, yx, xy, yy] = self.linear;
        [xx * across + xy * down, yx * across + yy * down]
    }

    /// The inverse placement, where the linear part has one.
    pub(crate) fn inverse(self) -> Option<Self> {
        let [xx, yx, xy, yy] = self.linear;
        let determinant = xx * yy - yx * xy;
        if determinant == 0.0 || !determinant.is_finite() {
            return None;
        }
        let inverse = Self {
            linear: [
                yy / determinant,
                -yx / determinant,
                -xy / determinant,
                xx / determinant,
            ],
            offset: [0.0, 0.0],
        };
        let [across, down] = inverse.turned(self.offset);
        Some(Self {
            offset: [-across, -down],
            ..inverse
        })
    }

    /// Whether it keeps rectangles axis-aligned: no turn and no shear.
    pub(crate) fn is_axis_aligned(self) -> bool {
        self.linear[1] == 0.0 && self.linear[2] == 0.0
    }

    /// Whether it only moves by whole pixels: the scene's own pixels land
    /// on the target's, so that a straight edge needs no smoothing.
    pub(crate) fn is_whole_move(self) -> bool {
        self.linear == Self::IDENTITY.linear
            && self.offset.iter().all(|offset| offset.fract() == 0.0)
    }

    /// The most of its own space a device pixel spans, in any direction:
    /// one over the linear part's smaller singular value, so that an edge's
    /// smoothing drawn a pixel past it is inside the quad however the
    /// placement stretches. One where the placement flattens the plane.
    pub(crate) fn pixel(self) -> f32 {
        let [xx, yx, xy, yy] = self.linear;
        let squares = (xx * xx + yx * yx + xy * xy + yy * yy) / 2.0;
        let determinant = (xx * yy - yx * xy).abs();
        let spread = (squares * squares - determinant * determinant)
            .max(0.0)
            .sqrt();
        let smallest = determinant / (squares + spread).sqrt().max(f32::MIN_POSITIVE);
        if smallest > 0.0 { 1.0 / smallest } else { 1.0 }
    }
}

/// One instance.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Instance {
    /// The quad drawn, in its own space: left, top, width, height.
    pub(crate) quad: [f32; 4],
    /// The shape: its rectangle.
    pub(crate) shape: [f32; 4],
    /// The shape's corners' radii, from the top left clockwise.
    pub(crate) radii: [f32; 4],
    /// A border's inner edge, a shadow's outline, or a texture's part.
    pub(crate) inner: [f32; 4],
    /// The inner edge's radii, or the outline's.
    pub(crate) inner_radii: [f32; 4],
    /// Each program's own numbers; z one where a shape clips it, nought
    /// where none does.
    pub(crate) parameters: [f32; 4],
    /// Where it lies on the target.
    pub(crate) placement: Placement,
    /// Where its space lies in the space of the shape that clips it.
    pub(crate) clip_placement: Placement,
    /// The shape that clips it: its rectangle in its own space.
    pub(crate) clip_shape: [f32; 4],
    /// That shape's radii.
    pub(crate) clip_radii: [f32; 4],
    /// The first colour, premultiplied.
    pub(crate) colour: [u8; 4],
    /// The second colour, premultiplied: a border's.
    pub(crate) second_colour: [u8; 4],
}

impl Instance {
    /// Its bytes appended to `out`, as [`crate::program::ATTRIBUTES`] reads
    /// them.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let vectors = [
            self.quad,
            self.shape,
            self.radii,
            self.inner,
            self.inner_radii,
            self.parameters,
            self.placement.linear,
            [
                self.placement.offset[0],
                self.placement.offset[1],
                self.clip_placement.offset[0],
                self.clip_placement.offset[1],
            ],
            self.clip_shape,
            self.clip_radii,
            self.clip_placement.linear,
        ];
        for vector in vectors {
            for value in vector {
                out.extend_from_slice(&value.to_ne_bytes());
            }
        }
        out.extend_from_slice(&self.colour);
        out.extend_from_slice(&self.second_colour);
        debug_assert_eq!(out.len() - start, STRIDE);
    }
}

#[cfg(test)]
mod tests {
    use super::{Instance, Placement};
    use crate::program::STRIDE;

    /// Technique: partition. Oracle: specification (affine composition).
    #[test]
    fn placements_compose_invert_and_say_their_kind() {
        let scaled = Placement {
            linear: [2.0, 0.0, 0.0, 3.0],
            offset: [10.0, 20.0],
        };
        let moved = Placement {
            linear: Placement::IDENTITY.linear,
            offset: [1.0, -1.0],
        };
        let both = scaled.then(moved);
        assert_eq!(both.apply([0.0, 0.0]), [12.0, 17.0]);
        assert_eq!(both.apply([1.0, 1.0]), [14.0, 20.0]);
        let back = both.inverse().expect("a scale is invertible");
        assert_eq!(back.apply([14.0, 20.0]), [1.0, 1.0]);
        assert!(both.is_axis_aligned());
        assert!(!both.is_whole_move());
        assert!(moved.is_whole_move());
        assert!(
            !Placement {
                offset: [0.5, 0.0],
                ..moved
            }
            .is_whole_move()
        );
        let turned = Placement {
            linear: [0.0, 1.0, -1.0, 0.0],
            offset: [0.0, 0.0],
        };
        assert!(!turned.is_axis_aligned());
        assert!((turned.pixel() - 1.0).abs() < f32::EPSILON);
        // Stretched three times down and twice across: a pixel spans half
        // a unit across, the most of either way.
        assert!((scaled.pixel() - 0.5).abs() < 1e-6);
        let flat = Placement {
            linear: [1.0, 0.0, 0.0, 0.0],
            offset: [0.0, 0.0],
        };
        assert_eq!(flat.inverse(), None);
        assert!((flat.pixel() - 1.0).abs() < f32::EPSILON);
    }

    /// Technique: boundary. Oracle: specification.
    #[test]
    fn an_instance_is_one_stride_of_bytes() {
        let instance = Instance {
            quad: [1.0, 2.0, 3.0, 4.0],
            shape: [0.0; 4],
            radii: [0.0; 4],
            inner: [0.0; 4],
            inner_radii: [0.0; 4],
            parameters: [0.0; 4],
            placement: Placement::IDENTITY,
            clip_placement: Placement::IDENTITY,
            clip_shape: [0.0; 4],
            clip_radii: [0.0; 4],
            colour: [1, 2, 3, 4],
            second_colour: [5, 6, 7, 8],
        };
        let mut bytes = Vec::new();
        instance.write(&mut bytes);
        assert_eq!(bytes.len(), STRIDE);
        assert_eq!(bytes[..4], 1.0_f32.to_ne_bytes());
        assert_eq!(bytes[STRIDE - 8..], [1, 2, 3, 4, 5, 6, 7, 8]);
    }
}
