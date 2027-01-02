// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `rug`: `src/complex/arith.rs`, `src/complex/big.rs`; each operation
//! names the precision of its result, as decision 0131 records.
//!
//! Complex numbers of two floats, MPC's `mpc_t`.
//!
//! As for a float, every operation says the precision of its result, both
//! parts of it, and each part is the exact one rounded once to the
//! nearest, ties to even (`MPC_RNDNN`). An operation with an integer or a
//! real operand is MPC's own function of one (`mpc_mul_si` and its kin),
//! which treats the special values part by part, where the general one
//! would treat the operand as a complex number with a zero imaginary part.

use std::fmt;

use crate::hyperbola::UnitHyperbola;
use crate::inverse_tangent;
use crate::logarithm::logarithm_of_modulus;
use crate::power::power_of_the_module;
use crate::raw::{self, ComplexFunction, ComplexMeasure, ComplexOperation, ComplexPart};
use crate::{Complex, Float, GUARD_BITS};

impl Complex {
    /// `real + imaginary i`, each part to the nearest of `precision` bits.
    /// Accuracy: correctly rounded (nearest, ties to even), each part.
    #[must_use]
    pub fn with_rounded_parts(precision: u32, real: &Float, imaginary: &Float) -> Self {
        let mut complex = Self::not_a_number(precision);
        raw::complex_set_parts(&mut complex, real, imaginary);
        complex
    }

    /// A real number moved in whole as the real part, with a positive zero
    /// of its precision as the imaginary part: exact, and with one
    /// allocation, that of the zero.
    /// Accuracy: exact: both parts moved or made, none rounded.
    #[must_use]
    pub fn from_real(real: Float) -> Self {
        let precision = real.precision();
        Self::from_parts(real, Float::new(precision))
    }

    /// The precision of its real part, in bits; that of both parts where
    /// the number was made at one precision, as every operation makes it.
    #[must_use]
    pub fn precision(&self) -> u32 {
        self.real().precision()
    }

    /// A function of it, to the nearest of `precision` bits.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds the function applied.
    fn applied(&self, function: ComplexFunction, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_apply(&mut result, function, self);
        result
    }

    /// `-z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn negation(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::Negation, precision)
    }

    /// The complex conjugate.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn conjugate(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::Conjugate, precision)
    }

    /// `ln z`, the principal branch: the imaginary part in `(-\u{3c0}, \u{3c0}]`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part: of two
    /// finite parts other than zero the real part `ln |z|` by the crate's own
    /// loop (the module `logarithm`) -- MPC's misrounds some -- and the
    /// imaginary part the argument, MPFR's `atan2` as MPC takes it; of a part
    /// zero, an infinity or NaN MPC's, one function of MPFR's a part.
    #[must_use]
    pub fn natural_logarithm(&self, precision: u32) -> Self {
        let (real, imaginary) = (self.real(), self.imaginary());
        if real.exponent().is_none() || imaginary.exponent().is_none() {
            return self.applied(ComplexFunction::NaturalLogarithm, precision);
        }
        Self::from_parts(
            logarithm_of_modulus(real, imaginary, precision),
            self.argument(precision),
        )
    }

    /// `e^z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn exponential(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::Exponential, precision)
    }

    /// `sin z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn sine(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::Sine, precision)
    }

    /// `cos z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn cosine(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::Cosine, precision)
    }

    /// `tan z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    ///
    /// Its time grows with the imaginary part, in one call no flag reaches:
    /// on MPC 1.3.1, 11 s at `10^6 i` and a minute at `10^7 i`, whatever
    /// the precision (measurement 0233); the hyperbolic tangent's likewise
    /// with the real part. A caller that takes operands from a person
    /// bounds the part first, as the Calculator does.
    ///
    /// MPC 1.3.1's wrong values for a large imaginary part, which MPC 1.4.0
    /// mended, were sought and not met with the part from 2 to `2^16`, at 2
    /// to 8,192 bits: every call correctly rounded (measurement 0605). By
    /// MPC's sources they lie only beyond: with the part from about `2^60.47`
    /// to `2^61.47`, where MPC's division of the sine by the cosine
    /// overflows, the imaginary part is infinite where `+-1` is right, and
    /// the accuracy above does not hold there.
    #[must_use]
    pub fn tangent(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::Tangent, precision)
    }

    /// The principal inverse sine: MPC's, but on the unit hyperbola
    /// `x^2 - y^2 = 1`, where MPC's loop never ends, the closed form of
    /// the module `hyperbola`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or MPFR the closed form's.
    #[must_use]
    pub fn inverse_sine(&self, precision: u32) -> Self {
        match UnitHyperbola::of(self.real(), self.imaginary()) {
            Some(point) => {
                let (real, imaginary) = point.inverse_sine(precision);
                Self::from_parts(real, imaginary)
            }
            None => self.applied(ComplexFunction::InverseSine, precision),
        }
    }

    /// The principal inverse cosine: MPC's, but on the unit hyperbola
    /// `x^2 - y^2 = 1`, where MPC's loop never ends, the closed form of
    /// the module `hyperbola`, and of `-inf +- inf i`, where MPC 1.3.1's
    /// never ends at one bit, ISO C99's `3pi/4 -+ inf i` (G.6.1.1).
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or MPFR the closed form's, or the crate's own loop `3pi/4`.
    #[must_use]
    pub fn inverse_cosine(&self, precision: u32) -> Self {
        if let Some(imaginary_negative) = left_infinite_corner(self) {
            return Self::from_parts(
                three_quarters_of_pi(precision),
                Float::infinite(precision, !imaginary_negative),
            );
        }
        match UnitHyperbola::of(self.real(), self.imaginary()) {
            Some(point) => {
                let (real, imaginary) = point.inverse_cosine(precision);
                Self::from_parts(real, imaginary)
            }
            None => self.applied(ComplexFunction::InverseCosine, precision),
        }
    }

    /// The principal inverse tangent.
    /// Accuracy: correctly rounded (nearest, ties to even), each part: as MPC
    /// rounds it, but the real part where both parts are finite and the
    /// imaginary part is at least one in magnitude, where MPC's error bound
    /// does not hold, by the crate's own way -- half the argument of `(1 -
    /// |z|^2) / 2 + x i`, by MPFR in a loop of Ziv's.
    #[must_use]
    pub fn inverse_tangent(&self, precision: u32) -> Self {
        let value = self.applied(ComplexFunction::InverseTangent, precision);
        if !inverse_tangent::beyond_the_unit_strip(self, ComplexPart::Imaginary) {
            return value;
        }
        let (_, imaginary) = value.into_parts();
        Self::from_parts(
            inverse_tangent::half_argument(self, ComplexPart::Real, precision),
            imaginary,
        )
    }

    /// `sinh z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn hyperbolic_sine(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::HyperbolicSine, precision)
    }

    /// `cosh z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn hyperbolic_cosine(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::HyperbolicCosine, precision)
    }

    /// `tanh z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    ///
    /// MPC computes it as `-i tan(iz)`: its time and, on MPC 1.3.1, its wrong
    /// values are [`Complex::tangent`]'s, with the operand's real part in
    /// place of its imaginary one: with that part from about `2^60.47` to
    /// `2^61.47`, the result's real part is infinite where `+-1` is right
    /// (measurement 0605).
    #[must_use]
    pub fn hyperbolic_tangent(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::HyperbolicTangent, precision)
    }

    /// The principal inverse hyperbolic sine: MPC's, `-i asin(iz)`, but
    /// where `iz` lies on the unit hyperbola `x^2 - y^2 = 1` -- `z = a + bi`
    /// with `b^2 - a^2 = 1` -- and MPC's loop never ends, the closed form of
    /// the module `hyperbola`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or MPFR the closed form's.
    #[must_use]
    pub fn inverse_hyperbolic_sine(&self, precision: u32) -> Self {
        match UnitHyperbola::of_turned(self.real(), self.imaginary()) {
            Some(point) => {
                let (real, imaginary) = point.inverse_hyperbolic_sine(precision);
                Self::from_parts(real, imaginary)
            }
            None => self.applied(ComplexFunction::InverseHyperbolicSine, precision),
        }
    }

    /// The principal inverse hyperbolic cosine: MPC's, `+-i acos z`, but on
    /// the unit hyperbola `x^2 - y^2 = 1`, where MPC's loop never ends, the
    /// closed form of the module `hyperbola`, and of `-inf +- inf i`, where
    /// MPC 1.3.1's never ends at one bit, ISO C99's `inf +- 3pi/4 i`
    /// (G.6.2.1).
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or MPFR the closed form's, or the crate's own loop `3pi/4`.
    #[must_use]
    pub fn inverse_hyperbolic_cosine(&self, precision: u32) -> Self {
        if let Some(imaginary_negative) = left_infinite_corner(self) {
            let angle = three_quarters_of_pi(precision);
            return Self::from_parts(
                Float::infinite(precision, false),
                if imaginary_negative { -angle } else { angle },
            );
        }
        match UnitHyperbola::of(self.real(), self.imaginary()) {
            Some(point) => {
                let (real, imaginary) = point.inverse_hyperbolic_cosine(precision);
                Self::from_parts(real, imaginary)
            }
            None => self.applied(ComplexFunction::InverseHyperbolicCosine, precision),
        }
    }

    /// The principal inverse hyperbolic tangent.
    /// Accuracy: correctly rounded (nearest, ties to even), each part: as MPC
    /// rounds it, but the imaginary part where both parts are finite and the
    /// real part is at least one in magnitude, where MPC's error bound does
    /// not hold, by the crate's own way -- half the argument of `(1 -
    /// |z|^2) / 2 + y i`, by MPFR in a loop of Ziv's.
    #[must_use]
    pub fn inverse_hyperbolic_tangent(&self, precision: u32) -> Self {
        let value = self.applied(ComplexFunction::InverseHyperbolicTangent, precision);
        if !inverse_tangent::beyond_the_unit_strip(self, ComplexPart::Real) {
            return value;
        }
        let (real, _) = value.into_parts();
        Self::from_parts(
            real,
            inverse_tangent::half_argument(self, ComplexPart::Imaginary, precision),
        )
    }

    /// A real function of it, to the nearest of `precision` bits.
    /// Accuracy: correctly rounded (nearest, ties to even), as MPC rounds the
    /// measure taken.
    fn measured(&self, measure: ComplexMeasure, precision: u32) -> Float {
        let mut result = Float::not_a_number(precision);
        raw::complex_measure(&mut result, measure, self);
        result
    }

    /// `|z|`, the modulus.
    /// Accuracy: correctly rounded (nearest, ties to even), as MPC rounds the
    /// modulus.
    #[must_use]
    pub fn absolute(&self, precision: u32) -> Float {
        self.measured(ComplexMeasure::Absolute, precision)
    }

    /// The argument, in `(-\u{3c0}, \u{3c0}]`; that of a zero by its parts'
    /// signs, as `atan2` gives it.
    /// Accuracy: correctly rounded (nearest, ties to even), as MPC rounds the
    /// argument.
    #[must_use]
    pub fn argument(&self, precision: u32) -> Float {
        self.measured(ComplexMeasure::Argument, precision)
    }

    /// An operation with another complex number, to the nearest of
    /// `precision` bits.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds the operation.
    fn combined(&self, operation: ComplexOperation, other: &Self, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_combine(&mut result, self, operation, other);
        result
    }

    /// `z + w`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn sum(&self, other: &Self, precision: u32) -> Self {
        self.combined(ComplexOperation::Sum, other, precision)
    }

    /// `z - w`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn difference(&self, other: &Self, precision: u32) -> Self {
        self.combined(ComplexOperation::Difference, other, precision)
    }

    /// `z \u{d7} w`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn product(&self, other: &Self, precision: u32) -> Self {
        self.combined(ComplexOperation::Product, other, precision)
    }

    /// `z \u{f7} w`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    ///
    /// Where both parts of `w` are numbers other than zero, its time grows
    /// with the binades between the parts of `z` and between those of `w`,
    /// in one call no flag reaches: MPC widens its working precision until
    /// it decides each part's rounding, which takes about as many bits as
    /// the parts lie apart where the exact quotient lies that close to a
    /// float. On MPC 1.3.1 `(1 + i) / (2^(10^9) + i)` took 111 s at 2,000
    /// bits (archreview-r53; measurement 0233). A caller that takes
    /// operands from a person bounds the spread first, as the Calculator
    /// does; [`Complex::reciprocal`] is such a quotient.
    #[must_use]
    pub fn quotient(&self, other: &Self, precision: u32) -> Self {
        self.combined(ComplexOperation::Quotient, other, precision)
    }

    /// `1 \u{f7} z`: the quotient of one, of 64 bits and a positive zero
    /// imaginary part, as `mpc_ui_div` and `mpc_fr_div` both divide.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it: one quotient of an exact one.
    #[must_use]
    pub fn reciprocal(&self, precision: u32) -> Self {
        let one = Self::with_rounded_parts(64, &Float::from(1u32), &Float::new(1));
        one.quotient(self, precision)
    }

    /// `z^w`, the principal value: MPC's, but where `|Re(w ln z)|` is at
    /// least `2^59` -- a modulus beyond `e^(2^59)` or below its inverse; MPC's
    /// loop never ends below about `2^-(2^62)` -- an infinity or a zero in
    /// each part, by the module `power`, which may leave such powers up to
    /// `|Re(w ln z)|` of `2^60 + 2^58` to MPC; and of `w` an integer `n` of
    /// `|n|` at least `2^12`, where MPC misrounds, the module's everywhere,
    /// as [`Complex::power_by_integer`]. Its time and memory grow with the
    /// binades of `Im(w ln z)`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it -- MPC's misrounds some of a base near the unit circle and
    /// an exponent of real part `2^18` and more that is no integer by a unit
    /// or two of the last place (decision 0131's amendment of 2026-12-29)
    /// --, or the module `power` its parts.
    #[must_use]
    pub fn power(&self, exponent: &Self, precision: u32) -> Self {
        power_of_the_module(self, exponent.real(), exponent.imaginary(), precision)
            .unwrap_or_else(|| self.combined(ComplexOperation::Power, exponent, precision))
    }

    /// `z \u{d7} n` for an integer `n`, each part multiplied.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn product_by_integer(&self, factor: i64, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_product_by_integer(&mut result, self, factor);
        result
    }

    /// `z \u{d7} x` for a real `x`, each part multiplied.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn product_by_real(&self, factor: &Float, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_product_by_real(&mut result, self, factor);
        result
    }

    /// `z \u{f7} n` for a natural `n`, each part divided: for zero, an
    /// infinity or NaN in each part as its float divides.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn quotient_by_natural(&self, divisor: u32, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_quotient_by_natural(&mut result, self, divisor);
        result
    }

    /// `z^n` for an integer `n`: MPC's of `|n|` below `2^12`; from `2^12` on,
    /// where MPC misrounds some of a base near the unit circle (decision
    /// 0131's amendment of 2026-12-29), the module `power`'s, of a base with
    /// both parts finite and other than zero -- `e^A (cos B + i sin B)` of `n
    /// ln z = A + Bi` within the range, and beyond it, where `|n ln |z||` is
    /// at least `2^59` and MPC's loop never ends from `(1 + i)^-(2^63 - 2)`,
    /// an infinity or a zero in each part.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or the module `power` its parts.
    #[must_use]
    pub fn power_by_integer(&self, exponent: i64, precision: u32) -> Self {
        power_of_the_module(self, &Float::from(exponent), &Float::new(1), precision).unwrap_or_else(
            || {
                let mut result = Self::not_a_number(precision);
                raw::complex_power_of_integer(&mut result, self, exponent);
                result
            },
        )
    }

    /// `z^x` for a real `x`, the principal value: MPC's, but where `|x ln
    /// |z||` is at least `2^59` -- a modulus beyond `e^(2^59)` or below its
    /// inverse; MPC's loop never ends below about `2^-(2^62)` -- an infinity
    /// or a zero in each part, by the module `power`, which may leave such
    /// powers up to `|x ln |z||` of `2^60 + 2^58` to MPC; and of an integer
    /// `x` of `|x|` at least `2^12`, where MPC misrounds, the module's
    /// everywhere, as [`Complex::power_by_integer`]. Its time and memory grow
    /// with the binades of `x arg z`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it -- MPC's misrounds some of a base near the unit circle and
    /// an `x` of `2^18` and more that is no integer by a unit or two of the
    /// last place (decision 0131's amendment of 2026-12-29) --, or the module
    /// `power` its parts.
    #[must_use]
    pub fn power_by_real(&self, exponent: &Float, precision: u32) -> Self {
        power_of_the_module(self, exponent, &Float::new(1), precision).unwrap_or_else(|| {
            let mut result = Self::not_a_number(precision);
            raw::complex_power_of_real(&mut result, self, exponent);
            result
        })
    }
}

/// Whether `z` is `-inf +- inf i`, and so where its imaginary part is
/// negative; none for any other `z`.
fn left_infinite_corner(z: &Complex) -> Option<bool> {
    let (real, imaginary) = (z.real(), z.imaginary());
    let corner = !real.is_finite()
        && !real.is_nan()
        && real.is_sign_negative()
        && !imaginary.is_finite()
        && !imaginary.is_nan();
    corner.then(|| imaginary.is_sign_negative())
}

/// `3pi/4`, to the nearest of `precision` bits.
/// Accuracy: correctly rounded (nearest, ties to even): by Ziv's loop, as
/// [`three_quarters_of_pi_from`].
fn three_quarters_of_pi(precision: u32) -> Float {
    three_quarters_of_pi_from(precision, GUARD_BITS)
}

/// [`three_quarters_of_pi`], its loop begun `guard` bits above the
/// precision and widened by half until the rounding is decided: at `w` bits
/// `pi` is within `2^(1-w)`, three times it rounded within `7 * 2^(1-w)`,
/// and its quarter, exact, within `2^(2-w)`, so within `2^(EXP - w)` of
/// `3pi/4`, whose exponent is two.
/// Accuracy: correctly rounded (nearest, ties to even): Ziv's test, at one
/// bit by its definition ([`Float::decides_rounding`]).
fn three_quarters_of_pi_from(precision: u32, guard: u32) -> Float {
    let mut working = precision.saturating_add(guard);
    loop {
        let approximation = Float::pi(working)
            .product(&Float::from(3u32), working)
            .scaled_by_power_of_two(-2, working);
        if approximation.decides_rounding(i64::from(working), precision) {
            return approximation.rounded(precision);
        }
        working = working.saturating_add(working / 2);
    }
}

impl fmt::Debug for Complex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "({:?}, {:?})", self.real(), self.imaginary())
    }
}

#[cfg(test)]
mod tests {
    use super::three_quarters_of_pi_from;
    use crate::{Float, GUARD_BITS};

    /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: boundary. Oracle: relation.
    ///
    /// Ziv's loop for `3pi/4` begun one bit above the precision -- too few
    /// for any rounding to be decided -- widens and ends with the value it
    /// ends with begun with its guard bits, at one bit too, where MPC 1.3.1's
    /// own loop never ends; and that value is `2` at one bit, and at 64
    /// bits `3pi/4` at 300 bits rounded.
    #[test]
    fn three_quarters_of_pi_widened_from_one_guard_bit_is_the_one_begun_with_its_guard() {
        for precision in [1, 2, 3, 12, 53, 64, 200] {
            assert_eq!(
                three_quarters_of_pi_from(precision, 1).to_hexadecimal(),
                three_quarters_of_pi_from(precision, GUARD_BITS).to_hexadecimal(),
                "at {precision} bits"
            );
        }
        assert_eq!(three_quarters_of_pi_from(1, GUARD_BITS), Float::from(2u32));
        let wide = Float::pi(300)
            .product(&Float::from(3u32), 300)
            .scaled_by_power_of_two(-2, 300);
        assert_eq!(
            three_quarters_of_pi_from(64, GUARD_BITS).to_hexadecimal(),
            wide.rounded(64).to_hexadecimal()
        );
    }
}
