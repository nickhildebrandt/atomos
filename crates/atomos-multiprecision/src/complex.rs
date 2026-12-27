// SPDX-License-Identifier: GPL-3.0-or-later
//
// From rug 1.28.1 (src/complex/big.rs),
// by Trevor Spiteri, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 7 of the GPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0131 records.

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
use crate::raw::{self, ComplexFunction, ComplexMeasure, ComplexOperation, ComplexPart};
use crate::{Complex, Float};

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
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it; but for the real part on rare operands at low precisions,
    /// which MPC 1.3.1 and 1.4.1 misround by a unit of the last place --
    /// `ln|z|` of `1/32 + 2035/2048 i` at 2 bits, a known row of the table --
    /// until roadmap M12.113 mends it.
    #[must_use]
    pub fn natural_logarithm(&self, precision: u32) -> Self {
        self.applied(ComplexFunction::NaturalLogarithm, precision)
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
    /// the module `hyperbola`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or MPFR the closed form's.
    #[must_use]
    pub fn inverse_cosine(&self, precision: u32) -> Self {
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
    /// closed form of the module `hyperbola`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it, or MPFR the closed form's.
    #[must_use]
    pub fn inverse_hyperbolic_cosine(&self, precision: u32) -> Self {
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

    /// `z^w`, the principal value.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn power(&self, exponent: &Self, precision: u32) -> Self {
        self.combined(ComplexOperation::Power, exponent, precision)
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

    /// `z^n` for an integer `n`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn power_by_integer(&self, exponent: i64, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_power_of_integer(&mut result, self, exponent);
        result
    }

    /// `z^x` for a real `x`, the principal value.
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as MPC
    /// rounds it.
    #[must_use]
    pub fn power_by_real(&self, exponent: &Float, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::complex_power_of_real(&mut result, self, exponent);
        result
    }
}

impl fmt::Debug for Complex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "({:?}, {:?})", self.real(), self.imaginary())
    }
}
