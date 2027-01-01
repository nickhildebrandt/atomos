// SPDX-License-Identifier: GPL-3.0-or-later

//! The tone curve: a monotone cubic through the points a person places,
//! after Fritsch and Carlson ("Monotone Piecewise Cubic Interpolation",
//! SIAM J. Numer. Anal. 17(2), 1980).
//!
//! A cubic spline through rising points can overshoot and fall between
//! them, which inverts tones; Fritsch and Carlson's tangents keep every
//! piece monotone where the points are, so a curve that only rises never
//! falls. Before the first point and after the last the curve is flat.

/// The most points a curve may have (the research's eight).
pub const MOST_POINTS: usize = 8;

/// A point of a curve: an input and its output, each 0 to 1.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    /// The input, 0 to 1.
    pub x: f32,
    /// The output, 0 to 1.
    pub y: f32,
}

atomos_error::error! {
    /// Why points make no curve.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// More than [`MOST_POINTS`] points.
        #[error("a curve has at most {MOST_POINTS} points, not {0}")]
        Points(usize),
        /// A point outside 0 to 1, or not a number.
        #[error("a curve's point {0} is outside 0 to 1")]
        Range(usize),
        /// A point whose input is not above the one before it.
        #[error("a curve's point {0} is not to the right of the one before it")]
        Order(usize),
    }
}

/// A monotone cubic through its points; through none, or through
/// `(0, 0)` and `(1, 1)` alone, the identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Curve {
    points: Vec<Point>,
    tangents: Vec<f32>,
}

impl Curve {
    /// The curve through `points`, given left to right.
    ///
    /// # Errors
    ///
    /// [`Error::Points`] for too many, [`Error::Range`] for one outside 0
    /// to 1, [`Error::Order`] for one not right of the one before.
    pub fn new(points: &[Point]) -> Result<Self, Error> {
        if points.len() > MOST_POINTS {
            return Err(Error::Points(points.len()));
        }
        for (place, point) in points.iter().enumerate() {
            if !(0.0..=1.0).contains(&point.x) || !(0.0..=1.0).contains(&point.y) {
                return Err(Error::Range(place));
            }
            if place > 0 && point.x <= points[place - 1].x {
                return Err(Error::Order(place));
            }
        }
        Ok(Self {
            points: points.to_vec(),
            tangents: tangents(points),
        })
    }

    /// The identity, through no point.
    #[must_use]
    pub fn identity() -> Self {
        Self {
            points: Vec::new(),
            tangents: Vec::new(),
        }
    }

    /// The points, left to right.
    #[must_use]
    pub fn points(&self) -> &[Point] {
        &self.points
    }

    /// Whether the curve leaves every value as it is.
    #[must_use]
    pub fn is_identity(&self) -> bool {
        match (self.points.first(), self.points.last()) {
            (Some(first), Some(last)) => {
                // Exactly the diagonal's ends and points: a curve placed
                // by hand near it is a curve.
                first.x.to_bits() == 0.0_f32.to_bits()
                    && last.x.to_bits() == 1.0_f32.to_bits()
                    && self
                        .points
                        .iter()
                        .all(|point| point.x.to_bits() == point.y.to_bits())
            }
            _ => true,
        }
    }

    /// The output for `x`, 0 to 1.
    #[must_use]
    pub fn at(&self, x: f32) -> f32 {
        let (Some(first), Some(last)) = (self.points.first(), self.points.last()) else {
            return x;
        };
        if self.points.len() == 1 || x <= first.x {
            return first.y;
        }
        if x >= last.x {
            return last.y;
        }
        let piece = self
            .points
            .windows(2)
            .position(|pair| x < pair[1].x)
            .unwrap_or(self.points.len() - 2);
        let (left, right) = (self.points[piece], self.points[piece + 1]);
        let width = right.x - left.x;
        let t = (x - left.x) / width;
        let (t2, t3) = (t * t, t * t * t);
        let h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
        let h10 = t3 - 2.0 * t2 + t;
        let h01 = -2.0 * t3 + 3.0 * t2;
        let h11 = t3 - t2;
        (h00 * left.y
            + h10 * width * self.tangents[piece]
            + h01 * right.y
            + h11 * width * self.tangents[piece + 1])
            .clamp(0.0, 1.0)
    }
}

impl Default for Curve {
    fn default() -> Self {
        Self::identity()
    }
}

/// Fritsch and Carlson's tangents at `points`.
fn tangents(points: &[Point]) -> Vec<f32> {
    if points.len() < 2 {
        return vec![0.0; points.len()];
    }
    let secants: Vec<f32> = points
        .windows(2)
        .map(|pair| (pair[1].y - pair[0].y) / (pair[1].x - pair[0].x))
        .collect();
    let mut tangents = Vec::with_capacity(points.len());
    tangents.push(secants[0]);
    for pair in secants.windows(2) {
        // A tangent where the curve turns is flat; elsewhere the mean of
        // the two secants, as the paper's step 1 has it.
        tangents.push(if pair[0] * pair[1] <= 0.0 {
            0.0
        } else {
            f32::midpoint(pair[0], pair[1])
        });
    }
    tangents.push(secants[secants.len() - 1]);
    for (piece, secant) in secants.iter().enumerate() {
        if *secant == 0.0 {
            tangents[piece] = 0.0;
            tangents[piece + 1] = 0.0;
            continue;
        }
        let alpha = tangents[piece] / secant;
        let beta = tangents[piece + 1] / secant;
        let length = alpha.hypot(beta);
        // The paper's step 5: inside the circle of radius three the piece
        // is monotone; outside it the tangents are scaled back onto it.
        if length > 3.0 {
            let scale = 3.0 / length;
            tangents[piece] = scale * alpha * secant;
            tangents[piece + 1] = scale * beta * secant;
        }
    }
    tangents
}

#[cfg(test)]
mod tests {
    use super::{Curve, Error, Point};

    fn point(x: f32, y: f32) -> Point {
        Point { x, y }
    }

    #[test]
    fn a_curve_refuses_points_out_of_order_or_range() {
        assert_eq!(
            Curve::new(&[point(0.5, 0.5), point(0.5, 0.6)]),
            Err(Error::Order(1))
        );
        assert_eq!(Curve::new(&[point(1.5, 0.5)]), Err(Error::Range(0)));
        assert_eq!(Curve::new(&[point(0.5, f32::NAN)]), Err(Error::Range(0)));
        assert_eq!(Curve::new(&[point(0.0, 0.0); 9]), Err(Error::Points(9)));
    }

    #[test]
    fn the_identity_leaves_every_value() {
        let identity = Curve::default();
        assert!(identity.is_identity());
        assert!((identity.at(0.3) - 0.3).abs() < f32::EPSILON);
        let diagonal = Curve::new(&[point(0.0, 0.0), point(1.0, 1.0)]).expect("a diagonal");
        assert!(diagonal.is_identity());
        assert!((diagonal.at(0.25) - 0.25).abs() < 1e-6);
        assert_eq!(identity.points(), []);
    }

    #[test]
    fn a_single_point_is_a_flat_curve() {
        let flat = Curve::new(&[point(0.5, 0.25)]).expect("one point");
        assert!(!flat.is_identity());
        let inner = Curve::new(&[point(0.2, 0.2), point(0.8, 0.8)]).expect("two inner points");
        assert!(!inner.is_identity());
        assert!((flat.at(0.9) - 0.25).abs() < f32::EPSILON);
    }

    #[test]
    fn a_curve_passes_through_its_points_and_is_flat_beyond_them() {
        let curve =
            Curve::new(&[point(0.2, 0.1), point(0.5, 0.6), point(0.8, 0.9)]).expect("three points");
        assert!((curve.at(0.5) - 0.6).abs() < 1e-6);
        assert!((curve.at(0.0) - 0.1).abs() < 1e-6);
        assert!((curve.at(1.0) - 0.9).abs() < 1e-6);
    }

    #[test]
    fn a_curve_with_a_plateau_stays_flat_on_it() {
        let curve = Curve::new(&[
            point(0.0, 0.0),
            point(0.3, 0.5),
            point(0.6, 0.5),
            point(1.0, 1.0),
        ])
        .expect("a plateau");
        assert!((curve.at(0.45) - 0.5).abs() < 1e-6);
    }

    #[test]
    fn a_steep_step_is_scaled_back_to_monotone() {
        let curve = Curve::new(&[
            point(0.0, 0.0),
            point(0.1, 0.05),
            point(0.2, 0.95),
            point(1.0, 1.0),
        ])
        .expect("a step");
        let mut previous = 0.0;
        for step in 0..=1000_u16 {
            let value = curve.at(f32::from(step) / 1000.0);
            assert!(value >= previous - 1e-6, "falls at {step}");
            previous = value;
        }
    }
}
