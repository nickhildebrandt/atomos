// SPDX-License-Identifier: GPL-3.0-or-later

//! The framing as one projective mapping.
//!
//! The file's orientation and a person's turns and mirroring, the
//! perspective correction, the straightening, the crop, the size and the
//! scale of a render are each a projective transformation of the plane,
//! so the whole framing is their product: one 3-by-3 matrix that takes a
//! pixel of the canvas a render draws to the point of the source it
//! shows. The source is sampled once, whatever the framing, which keeps
//! the light linear and the detail of the source (the research's §7.3,
//! step 1).

use crate::curve::Point;
use crate::edit::{Crop, Framing};

/// One of the eight ways a picture can be turned and mirrored: mirrored
/// left to right first, where it is, then turned clockwise by a number of
/// quarter turns. They form the dihedral group of the square, which
/// [`Orientation::then`] composes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Orientation {
    quarter_turns: u8,
    mirrored: bool,
}

impl Orientation {
    /// As decoded: no turn, no mirror.
    pub const UPRIGHT: Self = Self {
        quarter_turns: 0,
        mirrored: false,
    };

    /// The orientation of `quarter_turns` clockwise quarter turns after
    /// mirroring where `mirrored`.
    #[must_use]
    pub fn new(quarter_turns: u8, mirrored: bool) -> Self {
        Self {
            quarter_turns: quarter_turns % 4,
            mirrored,
        }
    }

    /// The clockwise quarter turns, 0 to 3.
    #[must_use]
    pub fn quarter_turns(self) -> u8 {
        self.quarter_turns
    }

    /// Whether the picture is mirrored before it is turned.
    #[must_use]
    pub fn mirrored(self) -> bool {
        self.mirrored
    }

    /// This orientation and then `next`.
    #[must_use]
    pub fn then(self, next: Self) -> Self {
        // Mirroring after a turn is the opposite turn after mirroring.
        let turns = if next.mirrored {
            next.quarter_turns + 4 - self.quarter_turns
        } else {
            next.quarter_turns + self.quarter_turns
        };
        Self::new(turns, self.mirrored != next.mirrored)
    }

    /// This orientation turned a quarter clockwise (`Ctrl+R`).
    #[must_use]
    pub fn turned_right(self) -> Self {
        self.then(Self::new(1, false))
    }

    /// This orientation turned a quarter anticlockwise (`Ctrl+Shift+R`).
    #[must_use]
    pub fn turned_left(self) -> Self {
        self.then(Self::new(3, false))
    }

    /// This orientation flipped left to right (`Shift+H`).
    #[must_use]
    pub fn flipped_horizontally(self) -> Self {
        self.then(Self::new(0, true))
    }

    /// This orientation flipped top to bottom (`Shift+V`).
    #[must_use]
    pub fn flipped_vertically(self) -> Self {
        self.then(Self::new(2, true))
    }

    /// Whether the width and height trade places.
    #[must_use]
    pub fn transposes(self) -> bool {
        self.quarter_turns % 2 == 1
    }

    /// The orientation an EXIF `Orientation` value (1 to 8) asks for, the
    /// turn that shows the stored pixels upright; `None` for any other.
    #[must_use]
    pub fn of_exif(value: u16) -> Option<Self> {
        Some(match value {
            1 => Self::new(0, false),
            2 => Self::new(0, true),
            3 => Self::new(2, false),
            4 => Self::new(2, true),
            5 => Self::new(3, true),
            6 => Self::new(1, false),
            7 => Self::new(1, true),
            8 => Self::new(3, false),
            _ => return None,
        })
    }

    /// The EXIF `Orientation` value of this orientation, 1 to 8.
    #[must_use]
    pub fn exif(self) -> u16 {
        match (self.quarter_turns, self.mirrored) {
            (0, false) => 1,
            (0, true) => 2,
            (2, false) => 3,
            (2, true) => 4,
            (3, true) => 5,
            (1, false) => 6,
            (1, true) => 7,
            _ => 8,
        }
    }

    /// The matrix that takes a point of a picture of `width` by `height`
    /// to where this orientation puts it.
    fn matrix(self, width: f64, height: f64) -> Matrix {
        let mut matrix = if self.mirrored {
            Matrix([[-1.0, 0.0, width], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]])
        } else {
            Matrix::IDENTITY
        };
        let (mut current_width, mut current_height) = (width, height);
        for _ in 0..self.quarter_turns {
            // A clockwise quarter turn of a picture `current_width` wide:
            // its left column becomes the top row.
            let turn = Matrix([
                [0.0, -1.0, current_height],
                [1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0],
            ]);
            matrix = turn.times(&matrix);
            (current_width, current_height) = (current_height, current_width);
        }
        matrix
    }
}

impl Default for Orientation {
    fn default() -> Self {
        Self::UPRIGHT
    }
}

/// A projective transformation of the plane, a 3-by-3 matrix acting on
/// homogeneous coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Matrix(pub [[f64; 3]; 3]);

impl Matrix {
    /// The identity.
    pub const IDENTITY: Self = Self([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]]);

    /// A translation.
    #[must_use]
    pub fn translation(x: f64, y: f64) -> Self {
        Self([[1.0, 0.0, x], [0.0, 1.0, y], [0.0, 0.0, 1.0]])
    }

    /// A scaling about the origin.
    #[must_use]
    pub fn scaling(x: f64, y: f64) -> Self {
        Self([[x, 0.0, 0.0], [0.0, y, 0.0], [0.0, 0.0, 1.0]])
    }

    /// A rotation about the origin by `degrees`, clockwise on a picture,
    /// whose y axis points down.
    #[must_use]
    pub fn rotation(degrees: f64) -> Self {
        let (sine, cosine) = degrees.to_radians().sin_cos();
        Self([[cosine, -sine, 0.0], [sine, cosine, 0.0], [0.0, 0.0, 1.0]])
    }

    /// This transformation after `first`.
    #[must_use]
    pub fn times(&self, first: &Self) -> Self {
        let mut product = [[0.0; 3]; 3];
        for (row, line) in product.iter_mut().enumerate() {
            for (column, cell) in line.iter_mut().enumerate() {
                *cell = (0..3).map(|k| self.0[row][k] * first.0[k][column]).sum();
            }
        }
        Self(product)
    }

    /// The inverse; `None` for a singular matrix.
    #[must_use]
    pub fn inverse(&self) -> Option<Self> {
        let m = &self.0;
        let cofactor = |row: usize, column: usize| {
            let (r1, r2) = ((row + 1) % 3, (row + 2) % 3);
            let (c1, c2) = ((column + 1) % 3, (column + 2) % 3);
            m[r1][c1] * m[r2][c2] - m[r1][c2] * m[r2][c1]
        };
        let determinant: f64 = (0..3)
            .map(|column| m[0][column] * cofactor(0, column))
            .sum();
        if determinant.abs() < 1e-12 || !determinant.is_finite() {
            return None;
        }
        let mut inverse = [[0.0; 3]; 3];
        for (row, line) in inverse.iter_mut().enumerate() {
            for (column, cell) in line.iter_mut().enumerate() {
                // The adjugate is the transposed matrix of cofactors.
                *cell = cofactor(column, row) / determinant;
            }
        }
        Some(Self(inverse))
    }

    /// Where the point `x`, `y` goes; `None` where it goes to infinity.
    #[must_use]
    pub fn apply(&self, x: f64, y: f64) -> Option<(f64, f64)> {
        let m = &self.0;
        let w = m[2][0] * x + m[2][1] * y + m[2][2];
        if w.abs() < 1e-12 {
            return None;
        }
        Some((
            (m[0][0] * x + m[0][1] * y + m[0][2]) / w,
            (m[1][0] * x + m[1][1] * y + m[1][2]) / w,
        ))
    }

    /// The transformation of the unit square onto the quadrilateral
    /// `corners` (top-left, top-right, bottom-right, bottom-left), after
    /// Heckbert ("Fundamentals of Texture Mapping and Image Warping",
    /// 1989, section 2.2.3); `None` for a degenerate one.
    #[must_use]
    pub fn square_to(corners: [(f64, f64); 4]) -> Option<Self> {
        let [(x0, y0), (x1, y1), (x2, y2), (x3, y3)] = corners;
        let sum_x = x0 - x1 + x2 - x3;
        let sum_y = y0 - y1 + y2 - y3;
        let (dx1, dx2) = (x1 - x2, x3 - x2);
        let (dy1, dy2) = (y1 - y2, y3 - y2);
        let denominator = dx1 * dy2 - dx2 * dy1;
        if denominator.abs() < 1e-12 {
            return None;
        }
        let g = (sum_x * dy2 - dx2 * sum_y) / denominator;
        let h = (dx1 * sum_y - sum_x * dy1) / denominator;
        Some(Self([
            [x1 - x0 + g * x1, x3 - x0 + h * x3, x0],
            [y1 - y0 + g * y1, y3 - y0 + h * y3, y0],
            [g, h, 1.0],
        ]))
    }
}

/// Why a framing cannot be laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The perspective corners make no invertible transformation.
    #[error("the perspective's corners make no picture")]
    Perspective,
    /// The canvas at a scale would be outside the picture bounds, or the
    /// scale is not above 0 and at most 1.
    #[error("the canvas cannot be drawn at that scale")]
    Scale,
}

/// A framing laid out on a source of a given size: the canvas it draws
/// and the mapping of the canvas onto the source.
#[derive(Debug, Clone, PartialEq)]
pub struct Layout {
    width: u32,
    height: u32,
    /// From the canvas at scale 1, in pixels, to the source, in pixels.
    to_source: Matrix,
}

impl Layout {
    /// The layout of `framing` on a source of `width` by `height` pixels
    /// whose file asks for `orientation`.
    ///
    /// # Errors
    ///
    /// [`Error::Perspective`] where the perspective's corners make no
    /// invertible transformation.
    pub fn new(
        width: u32,
        height: u32,
        orientation: Orientation,
        framing: &Framing,
    ) -> Result<Self, Error> {
        let orientation = orientation.then(framing.orientation);
        let (source_width, source_height) = (f64::from(width), f64::from(height));
        let (upright_width, upright_height) = if orientation.transposes() {
            (source_height, source_width)
        } else {
            (source_width, source_height)
        };
        // Source to upright: the orientation.
        let upright = orientation.matrix(source_width, source_height);
        // Corrected to upright: the unit square onto the perspective's
        // corners, which are fractions of the upright picture.
        let corners = framing
            .perspective
            .map(|Point { x, y }| (f64::from(x) * upright_width, f64::from(y) * upright_height));
        let corrected = Matrix::square_to(corners)
            .ok_or(Error::Perspective)?
            .times(&Matrix::scaling(1.0 / upright_width, 1.0 / upright_height));
        // Straightened to corrected: the inverse rotation about the centre.
        let (centre_x, centre_y) = (upright_width / 2.0, upright_height / 2.0);
        let straightened = Matrix::translation(centre_x, centre_y)
            .times(&Matrix::rotation(-f64::from(framing.straighten)))
            .times(&Matrix::translation(-centre_x, -centre_y));
        // Canvas to straightened: the crop and the size.
        let crop = framing
            .crop
            .unwrap_or_else(|| inscribed(upright_width, upright_height, framing.straighten));
        let crop_width = f64::from(crop.width) * upright_width;
        let crop_height = f64::from(crop.height) * upright_height;
        let (canvas_width, canvas_height) = framing
            .size
            .unwrap_or_else(|| (rounded(crop_width), rounded(crop_height)));
        let cropped = Matrix::translation(
            f64::from(crop.x) * upright_width,
            f64::from(crop.y) * upright_height,
        )
        .times(&Matrix::scaling(
            crop_width / f64::from(canvas_width),
            crop_height / f64::from(canvas_height),
        ));
        let to_source = upright
            .inverse()
            .ok_or(Error::Perspective)?
            .times(&corrected)
            .times(&straightened)
            .times(&cropped);
        Ok(Self {
            width: canvas_width,
            height: canvas_height,
            to_source,
        })
    }

    /// The canvas's width at scale 1.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The canvas's height at scale 1.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The canvas's size at `scale`, each side at least a pixel.
    ///
    /// # Errors
    ///
    /// [`Error::Scale`] for a scale not above 0 and at most 1.
    pub fn size_at(&self, scale: f64) -> Result<(u32, u32), Error> {
        if !(scale > 0.0 && scale <= 1.0) {
            return Err(Error::Scale);
        }
        Ok((
            rounded(f64::from(self.width) * scale),
            rounded(f64::from(self.height) * scale),
        ))
    }

    /// The mapping from a pixel of the canvas at `scale` to the source.
    ///
    /// # Errors
    ///
    /// [`Error::Scale`] for a scale not above 0 and at most 1.
    pub fn to_source_at(&self, scale: f64) -> Result<Matrix, Error> {
        let (width, height) = self.size_at(scale)?;
        Ok(self.to_source.times(&Matrix::scaling(
            f64::from(self.width) / f64::from(width),
            f64::from(self.height) / f64::from(height),
        )))
    }
}

/// The largest crop of the frame's own shape, centred, inside a frame of
/// `width` by `height` straightened by `degrees`.
#[must_use]
pub fn inscribed(width: f64, height: f64, degrees: f32) -> Crop {
    let (sine, cosine) = f64::from(degrees).abs().to_radians().sin_cos();
    // A centred rectangle k times the frame's size fits where its corner,
    // turned back, stays inside the frame along both axes.
    let fraction = (width / (width * cosine + height * sine))
        .min(height / (width * sine + height * cosine))
        .min(1.0);
    let margin = (1.0 - fraction) / 2.0;
    // The fractions are between 0 and 1, where an f32 holds them closely
    // enough for a pixel of a picture up to 65,535 wide.
    #[expect(clippy::cast_possible_truncation, reason = "a fraction from 0 to 1")]
    let (fraction, margin) = (fraction as f32, margin as f32);
    Crop {
        x: margin,
        y: margin,
        width: fraction,
        height: fraction,
    }
}

/// A length in pixels rounded to a whole one, at least 1 and at most the
/// longest side a picture may have.
fn rounded(length: f64) -> u32 {
    let clamped = length
        .round()
        .clamp(1.0, f64::from(crate::picture::LONGEST_SIDE));
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 1 to 65,535 above"
    )]
    let whole = clamped as u32;
    whole
}

#[cfg(test)]
mod tests {
    use super::{Error, Layout, Matrix, Orientation, inscribed};
    use crate::curve::Point;
    use crate::edit::{Crop, Framing, SQUARE};

    #[test]
    fn exif_orientations_round_trip_and_others_are_refused() {
        for value in 1..=8 {
            let orientation = Orientation::of_exif(value).expect("a valid value");
            assert_eq!(orientation.exif(), value);
        }
        assert_eq!(Orientation::of_exif(0), None);
        assert_eq!(Orientation::of_exif(9), None);
        assert_eq!(Orientation::default(), Orientation::UPRIGHT);
    }

    #[test]
    fn turns_and_flips_compose_as_the_square_does() {
        let right = Orientation::UPRIGHT.turned_right();
        assert_eq!(right.quarter_turns(), 1);
        assert!(!right.mirrored());
        assert_eq!(right.turned_left(), Orientation::UPRIGHT);
        let flipped = Orientation::UPRIGHT.flipped_vertically();
        assert_eq!(flipped, Orientation::new(2, true));
        assert_eq!(right.flipped_horizontally().flipped_horizontally(), right);
        assert!(right.transposes());
        assert!(!flipped.transposes());
    }

    #[test]
    fn an_orientation_maps_the_corners_where_it_says() {
        // EXIF 6, a quarter turn clockwise: the stored top-left corner
        // goes to the top-right of the upright picture.
        let matrix = Orientation::new(1, false).matrix(4.0, 2.0);
        assert_eq!(matrix.apply(0.0, 0.0), Some((2.0, 0.0)));
        assert_eq!(matrix.apply(4.0, 2.0), Some((0.0, 4.0)));
        let mirrored = Orientation::new(0, true).matrix(4.0, 2.0);
        assert_eq!(mirrored.apply(0.0, 0.0), Some((4.0, 0.0)));
    }

    #[test]
    fn a_matrix_inverts_and_a_singular_one_does_not() {
        let matrix = Matrix::rotation(30.0).times(&Matrix::translation(3.0, -2.0));
        let inverse = matrix.inverse().expect("a rotation inverts");
        let (x, y) = inverse
            .times(&matrix)
            .apply(5.0, 7.0)
            .expect("a finite point");
        assert!((x - 5.0).abs() < 1e-9 && (y - 7.0).abs() < 1e-9);
        assert_eq!(Matrix::scaling(0.0, 1.0).inverse(), None);
        assert_eq!(
            Matrix([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [1.0, 0.0, 0.0]]).apply(0.0, 3.0),
            None
        );
    }

    #[test]
    fn the_square_maps_onto_its_quadrilateral() {
        let corners = [(10.0, 5.0), (90.0, 0.0), (100.0, 80.0), (0.0, 70.0)];
        let matrix = Matrix::square_to(corners).expect("a quadrilateral");
        for (corner, (x, y)) in [(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)]
            .iter()
            .zip(corners)
        {
            let (mapped_x, mapped_y) = matrix.apply(corner.0, corner.1).expect("finite");
            assert!((mapped_x - x).abs() < 1e-9 && (mapped_y - y).abs() < 1e-9);
        }
        assert_eq!(
            Matrix::square_to([(0.0, 0.0), (1.0, 1.0), (2.0, 2.0), (3.0, 3.0)]),
            None
        );
    }

    #[test]
    fn the_inscribed_crop_shrinks_with_the_angle() {
        assert_eq!(
            inscribed(300.0, 200.0, 0.0),
            Crop {
                x: 0.0,
                y: 0.0,
                width: 1.0,
                height: 1.0
            }
        );
        let tilted = inscribed(300.0, 200.0, 10.0);
        assert!(tilted.width < 0.9 && tilted.width > 0.7);
        assert_eq!(tilted, inscribed(300.0, 200.0, -10.0));
    }

    #[test]
    fn a_layout_takes_the_orientation_crop_and_size() {
        let mut framing = Framing::default();
        let upright =
            Layout::new(400, 300, Orientation::new(1, false), &framing).expect("a layout");
        assert_eq!((upright.width(), upright.height()), (300, 400));
        framing.crop = Some(Crop {
            x: 0.5,
            y: 0.0,
            width: 0.5,
            height: 0.5,
        });
        framing.size = Some((100, 50));
        let layout = Layout::new(400, 300, Orientation::UPRIGHT, &framing).expect("a layout");
        assert_eq!((layout.width(), layout.height()), (100, 50));
        let mapping = layout.to_source_at(1.0).expect("scale 1");
        assert_eq!(mapping.apply(0.0, 0.0), Some((200.0, 0.0)));
        assert_eq!(mapping.apply(100.0, 50.0), Some((400.0, 150.0)));
        assert_eq!(layout.size_at(0.5), Ok((50, 25)));
        assert_eq!(layout.size_at(0.0), Err(Error::Scale));
        assert_eq!(layout.to_source_at(1.5), Err(Error::Scale));
    }

    #[test]
    fn a_degenerate_perspective_is_refused() {
        let framing = Framing {
            perspective: [SQUARE[0], SQUARE[0], SQUARE[0], Point { x: 1.0, y: 1.0 }],
            ..Framing::default()
        };
        assert_eq!(
            Layout::new(10, 10, Orientation::UPRIGHT, &framing),
            Err(Error::Perspective)
        );
    }
}
