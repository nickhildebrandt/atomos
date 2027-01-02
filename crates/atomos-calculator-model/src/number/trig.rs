// SPDX-License-Identifier: GPL-3.0-or-later

//! The circular and hyperbolic functions of lib/number.vala, in the angle
//! unit the expression is evaluated in.
//!
//! A real angle is turned into radians before MPC is asked and a real
//! result of an inverse function out of them; a complex angle is taken in
//! radians whatever the unit, as upstream takes it. The sine and the
//! tangent of a multiple of the half circle are exactly zero, and so is the
//! cosine a quarter circle beside one, where the float would leave a
//! residue; the tangent there is undefined. A complex angle whose real
//! part -- or, for the hyperbolic functions, whose imaginary part -- is too
//! large for the precision to say where in its turn it is, is refused
//! rather than handed to MPC, which would take minutes over it; so is a
//! complex argument of any of them whose parts lie farther apart than
//! [`crate::budget::ARGUMENT_SPREAD`], and the inverse tangent of an
//! imaginary number as far above one.

use std::cmp::Ordering;

use atomos_multiprecision::{Complex, Float};

use crate::budget::{TANGENT_PART, exhausted};
use crate::error::Error;
use crate::number::{AngleUnit, Number, check_angle, check_imaginary_spread, check_spread};
use crate::text;

/// The factor that turns an angle of the unit into radians: \u{3c0} over
/// the half circle.
fn to_radians_scale(precision: u32, half_circle: i64) -> Float {
    Float::pi(precision).quotient(&Float::from(half_circle), precision)
}

/// The angle in radians (`mpc_to_radians`).
#[must_use]
pub(crate) fn to_radians(angle: &Number, unit: AngleUnit) -> Number {
    match unit.half_circle() {
        None => angle.clone(),
        Some(half_circle) => {
            let precision = angle.precision();
            let scale = to_radians_scale(precision, half_circle);
            Number::of_complex(angle.value().product_by_real(&scale, precision))
        }
    }
}

/// The angle in radians turned into the unit (`mpc_from_radians`).
#[must_use]
pub(crate) fn from_radians(angle: &Number, unit: AngleUnit) -> Number {
    match unit.half_circle() {
        None => angle.clone(),
        Some(half_circle) => {
            let precision = angle.precision();
            let scale = Float::from(half_circle)
                .rounded(precision)
                .quotient(&Float::pi(precision), precision);
            Number::of_complex(angle.value().product_by_real(&scale, precision))
        }
    }
}

/// Whether the part a complex tangent cancels in is within
/// [`TANGENT_PART`], beyond which one call of MPC 1.3.1 outlasts the
/// budget's moment; an infinite part, which MPC answers at once, is
/// within it.
///
/// # Errors
///
/// "Operand is too large", a resource limit.
fn check_tangent_part(part: &Float) -> Result<(), Error> {
    if part.is_finite() && part.absolute(part.precision()) > Float::from(TANGENT_PART) {
        return Err(exhausted(text::OPERAND_TOO_LARGE));
    }
    Ok(())
}

impl Number {
    /// Whether it is a multiple of the half circle (`is_180n_degrees`): in
    /// radians, also within the precision's last bit of one.
    #[must_use]
    pub fn is_half_circle_multiple(&self, unit: AngleUnit) -> bool {
        if self.is_complex() {
            return false;
        }
        let precision = self.precision();
        let quotient = match unit.half_circle() {
            None => self.quotient_by_real(&Self::pi(precision)),
            Some(half_circle) => self.quotient_integer(half_circle),
        };
        if quotient.is_integer() {
            return true;
        }
        if unit != AngleUnit::Radians {
            return false;
        }
        let nearest = Self::of_real(quotient.real().nearest_integer(quotient.precision()));
        let epsilon = self
            .real()
            .absolute(precision)
            .scaled_by_power_of_two(-i64::from(precision), precision);
        let distance = quotient.subtract(&nearest).real().absolute(precision);
        distance < epsilon
    }

    /// Whether it is a quarter circle beside a multiple of the half circle
    /// (`is_180n_plus_90_degrees`).
    #[must_use]
    pub fn is_quarter_circle_odd_multiple(&self, unit: AngleUnit) -> bool {
        let precision = self.precision();
        let quarter = match unit {
            AngleUnit::Radians => Self::pi(precision).quotient_integer(2),
            AngleUnit::Degrees => Self::integer(precision, 90),
            AngleUnit::Gradians => Self::integer(precision, 100),
        };
        self.subtract(&quarter).is_half_circle_multiple(unit)
    }

    /// The angle in radians for MPC: a complex angle is taken as radians.
    ///
    /// # Errors
    ///
    /// A complex angle's real part is beyond the precision, or its parts
    /// spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    fn radians_for(&self, unit: AngleUnit) -> Result<Complex, Error> {
        if self.is_complex() {
            check_angle(self.real())?;
            check_spread(self.value())?;
            Ok(self.value().clone())
        } else {
            Ok(to_radians(self, unit).value().clone())
        }
    }

    /// `sin x`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even), each part by MPC, in radians,
    /// but zero at a real angle [`Number::is_half_circle_multiple`] takes; in degrees and gradians,
    /// of the angle first rounded twice into radians, so near a zero its error is unbounded.
    ///
    /// # Errors
    ///
    /// A complex angle's real part is beyond the precision, or its parts
    /// spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn sine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_half_circle_multiple(unit) {
            return Ok(Self::integer(self.precision(), 0));
        }
        let radians = self.radians_for(unit)?;
        Ok(Self::of_complex(radians.sine(radians.precision())))
    }

    /// `cos x`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even), each part by MPC, in radians,
    /// but zero at a real angle [`Number::is_quarter_circle_odd_multiple`] takes; in degrees and
    /// gradians, of the angle first rounded twice into radians, so near a zero its error is
    /// unbounded.
    ///
    /// # Errors
    ///
    /// A complex angle's real part is beyond the precision, or its parts
    /// spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn cosine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_quarter_circle_odd_multiple(unit) {
            return Ok(Self::integer(self.precision(), 0));
        }
        let radians = self.radians_for(unit)?;
        Ok(Self::of_complex(radians.cosine(radians.precision())))
    }

    /// `tan x`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even), each part by MPC, in radians,
    /// but zero at a real angle [`Number::is_half_circle_multiple`] takes; in degrees and gradians,
    /// of the angle first rounded twice into radians, so near a zero or pole it is unbounded.
    ///
    /// # Errors
    ///
    /// The tangent of a quarter circle beside a multiple of the half circle
    /// is undefined; a complex angle's real part is beyond the precision,
    /// its imaginary part beyond [`TANGENT_PART`], or its parts spread
    /// beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn tangent(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_half_circle_multiple(unit) {
            return Ok(Self::integer(self.precision(), 0));
        }
        if self.is_quarter_circle_odd_multiple(unit) {
            return Err(Error::mathematical(text::TANGENT_UNDEFINED));
        }
        if self.is_complex() {
            check_tangent_part(self.imaginary())?;
        }
        let radians = self.radians_for(unit)?;
        Ok(Self::of_complex(radians.tangent(radians.precision())))
    }

    /// Whether a real is outside `[-1, 1]`; `closed` takes the ends as
    /// outside too.
    fn outside_unit_interval(&self, closed: bool) -> bool {
        if self.is_complex() {
            return false;
        }
        let precision = self.precision();
        let above = self.compare(&Self::integer(precision, 1));
        let below = self.compare(&Self::integer(precision, -1));
        if closed {
            above != Ordering::Less || below != Ordering::Greater
        } else {
            above == Ordering::Greater || below == Ordering::Less
        }
    }

    /// A result of an inverse function, out of radians where it is real.
    /// Accuracy: exact in radians and for a complex value; a real one in degrees or gradians
    /// within 4.1 ulp from 6 bits of precision, as [`Number::argument`] turns it.
    fn inverse_result(value: Complex, unit: AngleUnit) -> Self {
        let result = Self::of_complex(value);
        if result.is_complex() {
            result
        } else {
            from_radians(&result, unit)
        }
    }

    /// `sin\u{207b}\u{b9} x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC -- on the unit
    /// hyperbola by atomos-multiprecision's closed form, where MPC's loop never ends -- in radians and
    /// for a complex result; a real one in degrees or gradians within 4.1 ulp from 6 bits of
    /// precision, as [`Number::argument`] turns it.
    ///
    /// # Errors
    ///
    /// A real outside `[-1, 1]` has no real inverse sine; a complex
    /// number's parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn inverse_sine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.outside_unit_interval(false) {
            return Err(Error::mathematical(text::INVERSE_SINE_DOMAIN));
        }
        check_spread(self.value())?;
        Ok(Self::inverse_result(
            self.value().inverse_sine(self.precision()),
            unit,
        ))
    }

    /// `cos\u{207b}\u{b9} x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC -- on the unit
    /// hyperbola by atomos-multiprecision's closed form, where MPC's loop never ends -- in radians and
    /// for a complex result; a real one in degrees or gradians within 4.1 ulp from 6 bits of
    /// precision, as [`Number::argument`] turns it.
    ///
    /// # Errors
    ///
    /// A real outside `[-1, 1]` has no real inverse cosine; a complex
    /// number's parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn inverse_cosine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.outside_unit_interval(false) {
            return Err(Error::mathematical(text::INVERSE_COSINE_DOMAIN));
        }
        check_spread(self.value())?;
        Ok(Self::inverse_result(
            self.value().inverse_cosine(self.precision()),
            unit,
        ))
    }

    /// `tan\u{207b}\u{b9} x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part as
    /// `Complex::inverse_tangent` rounds it, in radians and for a complex result; a real one in
    /// degrees or gradians within 4.1 ulp from 6 bits of precision, as [`Number::argument`]
    /// turns it.
    ///
    /// # Errors
    ///
    /// The inverse tangent of `i` and of `-i` is undefined; a complex
    /// number's parts spread beyond [`crate::budget::ARGUMENT_SPREAD`], or
    /// an imaginary one's part as many binades above one.
    pub fn inverse_tangent(&self, unit: AngleUnit) -> Result<Self, Error> {
        let precision = self.precision();
        if self.equals(&Self::gaussian(precision, 0, 1))
            || self.equals(&Self::gaussian(precision, 0, -1))
        {
            return Err(Error::mathematical(text::INVERSE_TANGENT_DOMAIN));
        }
        check_spread(self.value())?;
        check_imaginary_spread(self.value())?;
        Ok(Self::inverse_result(
            self.value().inverse_tangent(precision),
            unit,
        ))
    }

    /// `sinh x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC.
    ///
    /// # Errors
    ///
    /// The imaginary part, the angle MPC turns by, is beyond the precision;
    /// the parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn hyperbolic_sine(&self) -> Result<Self, Error> {
        check_angle(self.imaginary())?;
        check_spread(self.value())?;
        Ok(Self::of_complex(
            self.value().hyperbolic_sine(self.precision()),
        ))
    }

    /// `cosh x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC.
    ///
    /// # Errors
    ///
    /// The imaginary part, the angle MPC turns by, is beyond the precision;
    /// the parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn hyperbolic_cosine(&self) -> Result<Self, Error> {
        check_angle(self.imaginary())?;
        check_spread(self.value())?;
        Ok(Self::of_complex(
            self.value().hyperbolic_cosine(self.precision()),
        ))
    }

    /// `tanh x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC.
    ///
    /// # Errors
    ///
    /// The imaginary part, the angle MPC turns by, is beyond the precision;
    /// the real part of a complex number beyond [`TANGENT_PART`]; the parts
    /// spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub fn hyperbolic_tangent(&self) -> Result<Self, Error> {
        check_angle(self.imaginary())?;
        if self.is_complex() {
            check_tangent_part(self.real())?;
        }
        check_spread(self.value())?;
        Ok(Self::of_complex(
            self.value().hyperbolic_tangent(self.precision()),
        ))
    }

    /// `sinh\u{207b}\u{b9} x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC, or on the unit
    /// hyperbola by atomos-multiprecision's closed form, where MPC's loop never ends.
    ///
    /// # Errors
    ///
    /// The parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub(crate) fn inverse_hyperbolic_sine(&self) -> Result<Self, Error> {
        check_spread(self.value())?;
        Ok(Self::of_complex(
            self.value().inverse_hyperbolic_sine(self.precision()),
        ))
    }

    /// `cosh\u{207b}\u{b9} x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC, or on the unit
    /// hyperbola by atomos-multiprecision's closed form, where MPC's loop never ends.
    ///
    /// # Errors
    ///
    /// A real below one has no real inverse hyperbolic cosine; a complex
    /// number's parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub(crate) fn inverse_hyperbolic_cosine(&self) -> Result<Self, Error> {
        if !self.is_complex() && self.compare(&Self::integer(self.precision(), 1)) == Ordering::Less
        {
            return Err(Error::mathematical(text::INVERSE_HYPERBOLIC_COSINE_DOMAIN));
        }
        check_spread(self.value())?;
        Ok(Self::of_complex(
            self.value().inverse_hyperbolic_cosine(self.precision()),
        ))
    }

    /// `tanh\u{207b}\u{b9} x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part as
    /// `Complex::inverse_hyperbolic_tangent` rounds it.
    ///
    /// # Errors
    ///
    /// A real outside `(-1, 1)` has no real inverse hyperbolic tangent; a
    /// complex number's parts spread beyond [`crate::budget::ARGUMENT_SPREAD`].
    pub(crate) fn inverse_hyperbolic_tangent(&self) -> Result<Self, Error> {
        if self.outside_unit_interval(true) {
            return Err(Error::mathematical(text::INVERSE_HYPERBOLIC_TANGENT_DOMAIN));
        }
        check_spread(self.value())?;
        Ok(Self::of_complex(
            self.value().inverse_hyperbolic_tangent(self.precision()),
        ))
    }
}
