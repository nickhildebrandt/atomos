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
//! rather than handed to MPC, which would take minutes over it.

use std::cmp::Ordering;

use atomos_multiprecision::{Complex, Float};

use crate::error::Error;
use crate::number::{AngleUnit, Number, check_angle};
use crate::text;

/// The factor that turns an angle of the unit into radians: \u{3c0} over
/// the half circle.
fn to_radians_scale(precision: u32, half_circle: i64) -> Float {
    Float::pi(precision).quotient(&Float::from(half_circle), precision)
}

/// The angle in radians (`mpc_to_radians`).
#[must_use]
pub fn to_radians(angle: &Number, unit: AngleUnit) -> Number {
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
pub fn from_radians(angle: &Number, unit: AngleUnit) -> Number {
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
            None => self.quotient(&Self::pi(precision)),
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
    /// A complex angle's real part is beyond the precision.
    fn radians_for(&self, unit: AngleUnit) -> Result<Complex, Error> {
        if self.is_complex() {
            check_angle(self.real())?;
            Ok(self.value().clone())
        } else {
            Ok(to_radians(self, unit).value().clone())
        }
    }

    /// `sin x`.
    ///
    /// # Errors
    ///
    /// A complex angle's real part is beyond the precision.
    pub fn sine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_half_circle_multiple(unit) {
            return Ok(Self::integer(self.precision(), 0));
        }
        let radians = self.radians_for(unit)?;
        Ok(Self::of_complex(radians.sine(radians.precision())))
    }

    /// `cos x`.
    ///
    /// # Errors
    ///
    /// A complex angle's real part is beyond the precision.
    pub fn cosine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_quarter_circle_odd_multiple(unit) {
            return Ok(Self::integer(self.precision(), 0));
        }
        let radians = self.radians_for(unit)?;
        Ok(Self::of_complex(radians.cosine(radians.precision())))
    }

    /// `tan x`.
    ///
    /// # Errors
    ///
    /// The tangent of a quarter circle beside a multiple of the half circle
    /// is undefined; a complex angle's real part is beyond the precision.
    pub fn tangent(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_half_circle_multiple(unit) {
            return Ok(Self::integer(self.precision(), 0));
        }
        if self.is_quarter_circle_odd_multiple(unit) {
            return Err(Error::mathematical(text::TANGENT_UNDEFINED));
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
    fn inverse_result(value: Complex, unit: AngleUnit) -> Self {
        let result = Self::of_complex(value);
        if result.is_complex() {
            result
        } else {
            from_radians(&result, unit)
        }
    }

    /// `sin\u{207b}\u{b9} x`.
    ///
    /// # Errors
    ///
    /// A real outside `[-1, 1]` has no real inverse sine.
    pub fn inverse_sine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.outside_unit_interval(false) {
            return Err(Error::mathematical(text::INVERSE_SINE_DOMAIN));
        }
        Ok(Self::inverse_result(
            self.value().inverse_sine(self.precision()),
            unit,
        ))
    }

    /// `cos\u{207b}\u{b9} x`.
    ///
    /// # Errors
    ///
    /// A real outside `[-1, 1]` has no real inverse cosine.
    pub fn inverse_cosine(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.outside_unit_interval(false) {
            return Err(Error::mathematical(text::INVERSE_COSINE_DOMAIN));
        }
        Ok(Self::inverse_result(
            self.value().inverse_cosine(self.precision()),
            unit,
        ))
    }

    /// `tan\u{207b}\u{b9} x`.
    ///
    /// # Errors
    ///
    /// The inverse tangent of `i` and of `-i` is undefined.
    pub fn inverse_tangent(&self, unit: AngleUnit) -> Result<Self, Error> {
        let precision = self.precision();
        if self.equals(&Self::gaussian(precision, 0, 1))
            || self.equals(&Self::gaussian(precision, 0, -1))
        {
            return Err(Error::mathematical(text::INVERSE_TANGENT_DOMAIN));
        }
        Ok(Self::inverse_result(
            self.value().inverse_tangent(precision),
            unit,
        ))
    }

    /// `sinh x`.
    ///
    /// # Errors
    ///
    /// The imaginary part, the angle MPC turns by, is beyond the precision.
    pub fn hyperbolic_sine(&self) -> Result<Self, Error> {
        check_angle(self.imaginary())?;
        Ok(Self::of_complex(
            self.value().hyperbolic_sine(self.precision()),
        ))
    }

    /// `cosh x`.
    ///
    /// # Errors
    ///
    /// The imaginary part, the angle MPC turns by, is beyond the precision.
    pub fn hyperbolic_cosine(&self) -> Result<Self, Error> {
        check_angle(self.imaginary())?;
        Ok(Self::of_complex(
            self.value().hyperbolic_cosine(self.precision()),
        ))
    }

    /// `tanh x`.
    ///
    /// # Errors
    ///
    /// The imaginary part, the angle MPC turns by, is beyond the precision.
    pub fn hyperbolic_tangent(&self) -> Result<Self, Error> {
        check_angle(self.imaginary())?;
        Ok(Self::of_complex(
            self.value().hyperbolic_tangent(self.precision()),
        ))
    }

    /// `sinh\u{207b}\u{b9} x`.
    #[must_use]
    pub fn inverse_hyperbolic_sine(&self) -> Self {
        Self::of_complex(self.value().inverse_hyperbolic_sine(self.precision()))
    }

    /// `cosh\u{207b}\u{b9} x`.
    ///
    /// # Errors
    ///
    /// A real below one has no real inverse hyperbolic cosine.
    pub fn inverse_hyperbolic_cosine(&self) -> Result<Self, Error> {
        if !self.is_complex() && self.compare(&Self::integer(self.precision(), 1)) == Ordering::Less
        {
            return Err(Error::mathematical(text::INVERSE_HYPERBOLIC_COSINE_DOMAIN));
        }
        Ok(Self::of_complex(
            self.value().inverse_hyperbolic_cosine(self.precision()),
        ))
    }

    /// `tanh\u{207b}\u{b9} x`.
    ///
    /// # Errors
    ///
    /// A real outside `(-1, 1)` has no real inverse hyperbolic tangent.
    pub fn inverse_hyperbolic_tangent(&self) -> Result<Self, Error> {
        if self.outside_unit_interval(true) {
            return Err(Error::mathematical(text::INVERSE_HYPERBOLIC_TANGENT_DOMAIN));
        }
        Ok(Self::of_complex(
            self.value().inverse_hyperbolic_tangent(self.precision()),
        ))
    }
}
