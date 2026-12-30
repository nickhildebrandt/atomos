// SPDX-License-Identifier: Apache-2.0

//! An RGB space's gamut by its primaries and its white, as a display's
//! EDID or a standard states them, and the linear-light matrix from one
//! space into another, the white adapted: what maps every sRGB surface
//! onto a panel's own primaries (decision 0430).
//!
//! The arithmetic is the standards', in `f64`, with no engine: the matrix
//! of a space's linear RGB to CIE 1931 XYZ is SMPTE RP 177-1993's
//! normalised primary matrix (the primaries' XYZ scaled so that RGB
//! one is the white at a luminance of one), and the white is adapted by
//! the Bradford transform (Lam, 1985, as ICC.1:2022 Annex E and CIE
//! 159:2004 give its matrix), applied as a von Kries scaling of its cone
//! responses. colour-science's `matrix_RGB_to_RGB` with `"Bradford"`
//! computes the same and is the oracle of the tests.
//!
//! What a display says of itself may be wrong, by mistake or by intent: a
//! gamut is used only where it is [plausible](Primaries::plausible) --
//! each primary and the white a point of the diagram, red, green and blue
//! where those lie, their triangle no smaller than any display's, and the
//! white inside it -- and a matrix only where none of its coefficients
//! stretches a colour past what any two displays' matrix does, so that no
//! matrix is made of a gamut no display has.

/// A point of the CIE 1931 xy chromaticity diagram.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Chromaticity {
    /// Its x.
    pub x: f64,
    /// Its y.
    pub y: f64,
}

impl Chromaticity {
    /// The chromaticity of the tristimulus values `xyz`: none where they
    /// are no colour's -- not finite, or of no point a colour can be.
    #[must_use]
    pub fn of_xyz(xyz: [f64; 3]) -> Option<Self> {
        let sum = xyz[0] + xyz[1] + xyz[2];
        Some(Self {
            x: xyz[0] / sum,
            y: xyz[1] / sum,
        })
        .filter(|point| point.is_a_colour())
    }

    /// Its tristimulus values at a luminance Y of one.
    #[must_use]
    pub fn xyz(self) -> [f64; 3] {
        [self.x / self.y, 1.0, (1.0 - self.x - self.y) / self.y]
    }

    /// Whether it is a point a colour can be: finite, x and y not below
    /// nought, y above it, and x and y together at most one -- the triangle
    /// that holds the spectral locus.
    fn is_a_colour(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.x >= 0.0
            && self.y > 0.0
            && self.x + self.y <= 1.0
    }
}

/// A linear-light 3x3 matrix, by rows: `out[i] = sum of m[i][j] * in[j]`.
pub type Matrix = [[f64; 3]; 3];

/// An RGB space's gamut: its three primaries and its white.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Primaries {
    /// The red primary.
    pub red: Chromaticity,
    /// The green primary.
    pub green: Chromaticity,
    /// The blue primary.
    pub blue: Chromaticity,
    /// The white point.
    pub white: Chromaticity,
}

/// Why a gamut makes no matrix: a display that states it has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Implausible {
    /// A primary or the white is no point a colour can be.
    #[error("its {0} is no point of the chromaticity diagram")]
    Point(Corner),
    /// The primaries are not where red, green and blue lie: red not the
    /// one of the largest x, green not of the largest y, blue not of the
    /// smallest y.
    #[error("its primaries are not red, green and blue in their places")]
    Order,
    /// The primaries' triangle is smaller than any display's: under
    /// [`SMALLEST_SHARE`] of sRGB's.
    #[error("its primaries' triangle is under a quarter of sRGB's, smaller than any display's")]
    Small,
    /// The white lies outside the primaries' triangle, or on its edge.
    #[error("its white lies outside the triangle of its primaries")]
    White,
    /// The matrix onto it, or from it, has a coefficient past
    /// [`MOST_COEFFICIENT`]: its white lies by an edge of its triangle, or
    /// the triangle is a sliver, as no display's is.
    #[error("its gamut would stretch a colour past twice its value")]
    Stretched,
}

/// The largest magnitude a coefficient of the matrix between two displays'
/// gamuts has. BT.2020's onto sRGB's, the widest standard's onto the
/// narrowest, reaches 1.66; sRGB's onto the test laptop's narrow panel
/// 1.25; onto a gamut of a quarter of sRGB's about D65 ([`SMALLEST_SHARE`])
/// 1.79. Past two, the matrix of a lying EDID -- primaries in their places
/// and of an area, but the white a hair inside an edge -- stretches
/// colours by tens and clips them into the corners of the cube.
pub const MOST_COEFFICIENT: f64 = 2.0;

/// The least share of sRGB's triangle in the xy diagram a display's
/// primaries span. The narrow panels of cheap laptops, of 45 % of NTSC's
/// area, span some 63 % of sRGB's (the test laptop's 65 %); a quarter leaves them a
/// wide margin, and refuses a lying EDID's primaries huddled about its
/// white, whose matrix would stretch every colour into posterised
/// extremes. A gamut at a quarter of sRGB's about D65 is mapped onto by
/// coefficients below two.
pub const SMALLEST_SHARE: f64 = 0.25;

/// A primary, or the white.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Corner {
    /// The red primary.
    Red,
    /// The green primary.
    Green,
    /// The blue primary.
    Blue,
    /// The white point.
    White,
}

impl std::fmt::Display for Corner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Red => "red primary",
            Self::Green => "green primary",
            Self::Blue => "blue primary",
            Self::White => "white point",
        })
    }
}

/// D65, as BT.709 and sRGB state it to four places.
const D65: Chromaticity = Chromaticity {
    x: 0.3127,
    y: 0.3290,
};

/// The Bradford transform's matrix of XYZ to its cone responses (Lam,
/// 1985; ICC.1:2022 Annex E, equation E.6).
const BRADFORD: Matrix = [
    [0.8951, 0.2664, -0.1614],
    [-0.7502, 1.7135, 0.0367],
    [0.0389, -0.0685, 1.0296],
];

impl Primaries {
    /// sRGB's, which are BT.709's (IEC 61966-2-1:1999; ITU-R
    /// BT.709-6 Table 1).
    pub const SRGB: Self = Self {
        red: Chromaticity { x: 0.64, y: 0.33 },
        green: Chromaticity { x: 0.30, y: 0.60 },
        blue: Chromaticity { x: 0.15, y: 0.06 },
        white: D65,
    };

    /// Display P3's: DCI-P3's primaries (SMPTE EG 432-1:2010) with D65's
    /// white.
    pub const DISPLAY_P3: Self = Self {
        red: Chromaticity { x: 0.680, y: 0.320 },
        green: Chromaticity { x: 0.265, y: 0.690 },
        blue: Chromaticity { x: 0.150, y: 0.060 },
        white: D65,
    };

    /// BT.2020's (ITU-R BT.2020-2 Table 3).
    pub const BT2020: Self = Self {
        red: Chromaticity { x: 0.708, y: 0.292 },
        green: Chromaticity { x: 0.170, y: 0.797 },
        blue: Chromaticity { x: 0.131, y: 0.046 },
        white: D65,
    };

    /// Whether it is a gamut a display can have: each corner a point of
    /// the diagram, the primaries red, green and blue in their places,
    /// their triangle at least [`SMALLEST_SHARE`] of sRGB's, and the white
    /// strictly inside it.
    ///
    /// # Errors
    ///
    /// [`Implausible`], naming what is wrong.
    pub fn plausible(&self) -> Result<(), Implausible> {
        for (corner, point) in [
            (Corner::Red, self.red),
            (Corner::Green, self.green),
            (Corner::Blue, self.blue),
            (Corner::White, self.white),
        ] {
            if !point.is_a_colour() {
                return Err(Implausible::Point(corner));
            }
        }
        let (red, green, blue) = (self.red, self.green, self.blue);
        if red.x <= green.x || red.x <= blue.x || green.y <= red.y || blue.y >= red.y {
            return Err(Implausible::Order);
        }
        // Twice the triangle's area, signed: positive for red, green and
        // blue in their places, as they are counterclockwise.
        let area = |a: Chromaticity, b: Chromaticity, c: Chromaticity| {
            (b.x - a.x) * (c.y - a.y) - (c.x - a.x) * (b.y - a.y)
        };
        let whole = area(red, green, blue);
        let srgb = area(Self::SRGB.red, Self::SRGB.green, Self::SRGB.blue);
        if whole < SMALLEST_SHARE * srgb {
            return Err(Implausible::Small);
        }
        // The white strictly inside: the barycentric weights of the white
        // in the triangle all positive.
        let weights = [
            area(self.white, green, blue),
            area(red, self.white, blue),
            area(red, green, self.white),
        ];
        // NaN, for a triangle of no area, is no positive weight either.
        if weights
            .iter()
            .all(|weight| (weight / whole).is_finite() && weight / whole > 0.0)
        {
            Ok(())
        } else {
            Err(Implausible::White)
        }
    }

    /// The matrix of its linear RGB to CIE XYZ, RGB one its white at a
    /// luminance of one: SMPTE RP 177-1993.
    ///
    /// # Errors
    ///
    /// [`Implausible`] for a gamut no display has.
    pub fn to_xyz(&self) -> Result<Matrix, Implausible> {
        self.plausible()?;
        let [red, green, blue] = [self.red.xyz(), self.green.xyz(), self.blue.xyz()];
        let corners: Matrix = std::array::from_fn(|row| [red[row], green[row], blue[row]]);
        // A plausible gamut's triangle has an area, so its corners are
        // independent.
        let inverse = inverse(&corners).ok_or(Implausible::White)?;
        let scale = apply(&inverse, self.white.xyz());
        Ok(std::array::from_fn(|row| {
            std::array::from_fn(|column| corners[row][column] * scale[column])
        }))
    }

    /// The matrix of its linear RGB to `target`'s, the white adapted by the
    /// Bradford transform: what is white here is white there.
    ///
    /// # Errors
    ///
    /// [`Implausible`] where either gamut is no display's, or the matrix
    /// between them stretches a colour past [`MOST_COEFFICIENT`].
    pub fn matrix_to(&self, target: &Self) -> Result<Matrix, Implausible> {
        let matrix = product(&target.from_xyz_under(self.white)?, &self.to_xyz()?);
        if matrix
            .iter()
            .flatten()
            .any(|value| value.abs() > MOST_COEFFICIENT)
        {
            return Err(Implausible::Stretched);
        }
        Ok(matrix)
    }

    /// The matrix of CIE XYZ seen under the white `white` to its linear
    /// RGB, the white adapted to its own by the Bradford transform
    /// (ICC.1:2022 Annex E): what is white under `white` is white here.
    /// The one adaptation of a white in atomos (decision 0149): a display's
    /// gamut onto another's ([`Self::matrix_to`]) and a PDF's CIE-based
    /// colour spaces into sRGB are carried by it alike.
    ///
    /// # Errors
    ///
    /// [`Implausible`] where the gamut is no display's, or `white` has a
    /// cone response of nought, which leaves no number.
    pub fn from_xyz_under(&self, white: Chromaticity) -> Result<Matrix, Implausible> {
        let to = inverse(&self.to_xyz()?).ok_or(Implausible::White)?;
        let adapted = adaptation(white, self.white).ok_or(Implausible::White)?;
        let matrix = product(&to, &adapted);
        // A white of no cone response leaves no number.
        if matrix.iter().flatten().all(|value| value.is_finite()) {
            Ok(matrix)
        } else {
            Err(Implausible::White)
        }
    }

    /// Whether each of its eight coordinates lies within `tolerance` of
    /// `other`'s.
    #[must_use]
    pub fn within(&self, other: &Self, tolerance: f64) -> bool {
        [
            (self.red, other.red),
            (self.green, other.green),
            (self.blue, other.blue),
            (self.white, other.white),
        ]
        .iter()
        .all(|(one, two)| (one.x - two.x).abs() <= tolerance && (one.y - two.y).abs() <= tolerance)
    }
}

/// The Bradford adaptation of XYZ seen under the white `from` to XYZ seen
/// under `to`: a von Kries scaling of the cone responses. The Bradford
/// matrix has its inverse; none only were it to have none.
fn adaptation(from: Chromaticity, to: Chromaticity) -> Option<Matrix> {
    let source = apply(&BRADFORD, from.xyz());
    let target = apply(&BRADFORD, to.xyz());
    let scaled: Matrix = std::array::from_fn(|row| {
        std::array::from_fn(|column| BRADFORD[row][column] * target[row] / source[row])
    });
    Some(product(&inverse(&BRADFORD)?, &scaled))
}

/// `matrix` applied to `vector`.
#[must_use]
pub fn apply(matrix: &Matrix, vector: [f64; 3]) -> [f64; 3] {
    std::array::from_fn(|row| {
        matrix[row][0] * vector[0] + matrix[row][1] * vector[1] + matrix[row][2] * vector[2]
    })
}

/// `left` times `right`.
fn product(left: &Matrix, right: &Matrix) -> Matrix {
    std::array::from_fn(|row| {
        std::array::from_fn(|column| (0..3).map(|k| left[row][k] * right[k][column]).sum())
    })
}

/// The inverse of `matrix` by its cofactors; none where it is singular or
/// near enough that the inverse is no number.
fn inverse(matrix: &Matrix) -> Option<Matrix> {
    let m = matrix;
    let cofactor = |row: usize, column: usize| {
        let (r0, r1) = ((row + 1) % 3, (row + 2) % 3);
        let (c0, c1) = ((column + 1) % 3, (column + 2) % 3);
        m[r0][c0] * m[r1][c1] - m[r0][c1] * m[r1][c0]
    };
    let determinant: f64 = (0..3)
        .map(|column| m[0][column] * cofactor(0, column))
        .sum();
    let inverse: Matrix = std::array::from_fn(|row| {
        std::array::from_fn(|column| cofactor(column, row) / determinant)
    });
    inverse
        .iter()
        .flatten()
        .all(|value| value.is_finite())
        .then_some(inverse)
}

#[cfg(test)]
mod tests {
    use super::{BRADFORD, Chromaticity, Matrix, Primaries, apply, inverse, product};

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: invariant.
    /// The inverse the matrices are made with.
    #[test]
    fn a_matrix_times_its_inverse_is_the_identity_and_a_singular_one_has_none() {
        let identity = product(&BRADFORD, &inverse(&BRADFORD).expect("an inverse"));
        for (row, values) in identity.iter().enumerate() {
            for (column, value) in values.iter().enumerate() {
                let expected = if row == column { 1.0 } else { 0.0 };
                assert!((value - expected).abs() < 1e-12, "{identity:?}");
            }
        }
        let singular: Matrix = [[1.0, 2.0, 3.0], [2.0, 4.0, 6.0], [0.0, 1.0, 1.0]];
        assert_eq!(inverse(&singular), None);
        assert_eq!(apply(&singular, [1.0, 0.0, 1.0]), [4.0, 8.0, 1.0]);
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: the
    /// adaptation's definition -- a white seen under itself, carried by the
    /// Bradford transform, is the space's own white, RGB one; a white
    /// stays a white under any other; tristimulus values of no colour have
    /// no chromaticity.
    #[test]
    fn a_white_seen_under_its_own_light_is_the_space_s_white() {
        let srgb = Primaries::SRGB;
        let d50 = Chromaticity::of_xyz([0.964_22, 1.0, 0.825_21]).expect("D50");
        for white in [srgb.white, d50] {
            let matrix = srgb.from_xyz_under(white).expect("a matrix");
            for value in apply(&matrix, white.xyz()) {
                assert!((value - 1.0).abs() < 1e-9, "{value}");
            }
        }
        let back = Chromaticity::of_xyz(srgb.white.xyz()).expect("D65");
        assert!((back.x - srgb.white.x).abs() < 1e-12 && (back.y - srgb.white.y).abs() < 1e-12);
        for none in [[0.0; 3], [f64::NAN, 1.0, 1.0], [-1.0, 0.5, 0.2]] {
            assert_eq!(Chromaticity::of_xyz(none), None);
        }
    }
}
