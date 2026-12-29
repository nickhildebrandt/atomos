// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/number.vala`; ported to Rust, exact where the logarithm is
//! rational and otherwise rounded once.
//!
//! The logarithm to a base, `log(x; b)`, `log x` and `log\u{2099} x`: exact
//! where it is a rational number, and otherwise rounded once.
//!
//! Upstream divided two natural logarithms (lib/number.vala, `logarithm`),
//! three roundings, so that `log(2^29; 2)` came out below 29 at 2,000 bits
//! and its floor 28; GNOME Calculator's `floor(log(3^27;3))` is 26
//! (the porting specification, 13.1). Here a real argument to a positive
//! real base is answered in three ways, each rounded once:
//!
//! 1. **Exact, where the logarithm is rational.** Every finite float is a
//!    rational number, so `log_b x` of two such is either rational --
//!    `x^q = b^p` -- or transcendental (Gelfond and Schneider). Which, is
//!    decided exactly: each operand is written `2^e u` with `u` a fraction
//!    of odd numbers, and the exponents of two and the powers between the
//!    odd parts must give one ratio `p/q`, which a continued fraction of
//!    GMP's divisions finds (`exponent_ratio`). The answer is then `p/q`,
//!    an exact rational where both operands were exact.
//! 2. **MPFR's own logarithm to 2 or 10** otherwise, correctly rounded.
//! 3. **Ziv's loop** for any other base: the quotient of the natural
//!    logarithms at a working precision that grows until it decides the
//!    rounding ([`Float::decides_rounding`]). As the quotient is
//!    transcendental, neither exactly representable nor a midpoint, the
//!    loop ends, as MPFR's own loops end once their exact cases are
//!    excluded; each round is a step of the budget.
//!
//! The imaginary part of the logarithm of a negative real, `\u{3c0} / ln b`,
//! is never rational and never zero, and is Ziv's loop's too. A complex
//! argument or a base that is complex or negative is the quotient of the
//! complex logarithms (`Complex::natural_logarithm`, correctly rounded in
//! each part) in the same loop, whose parts are correctly rounded
//! wherever the test decides them; a part it cannot decide -- an exact
//! zero, which no approximation tells from a tiny number, or a tie at the
//! lowest precisions, `log(-1 + i; i)` of `3/2` at one bit -- ends the loop
//! at its last round ([`LAST_GUARD_BITS`]).
//!
//! An operand is its exact rational where it has one, as in the first way:
//! where its float does not hold that rational -- `0.1`, or the base 10 at
//! two bits, which is 8 there -- the loops take the rational at their
//! working precision and allow for that rounding too; of a rational near
//! one, `ln(1 + (m - 1))` of `m - 1` rounded (MPFR's `log1p`), so that
//! the rounding costs no digits of a logarithm near zero.

use std::cmp::Ordering;

use atomos_multiprecision::{Complex, Float, Integer, Rational};

use crate::budget::Budget;
use crate::error::Error;
use crate::number::{Number, check_quotient};
use crate::text;

/// The guard bits of Ziv's first round beyond the precision asked.
const FIRST_GUARD_BITS: u32 = 64;

/// The guard bits of the last round of a complex quotient's loop: a part
/// still undecided there is within `2^(10 - LAST_GUARD_BITS)` of the
/// modulus's last place -- `COMPLEX_ERROR_BITS`, one bit and at most three
/// of an operand's rounding above the working precision's.
pub const LAST_GUARD_BITS: u32 = 4096;

/// The bits by which the error of a quotient of two correctly rounded
/// logarithms, itself rounded, stays below the working precision: each of
/// the three roundings errs by at most half a unit of the last place, so
/// the quotient is within `2^(e - w + 2)` of the exact one for its
/// exponent `e`; one bit more is kept.
const QUOTIENT_ERROR_BITS: u32 = 3;

/// The bits by which a part of a complex quotient may err beyond the
/// modulus's last place: each part of the two logarithms is rounded once
/// (`Complex::natural_logarithm`) and MPC rounds each part of their
/// quotient once, so each part is within a few units of the modulus's last
/// place; six are allowed.
const COMPLEX_ERROR_BITS: u32 = 6;

/// A positive rational number written `2^twos * numerator / denominator`
/// with an odd numerator and an odd denominator without a common factor.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dyadic {
    twos: i64,
    numerator: Integer,
    denominator: Integer,
}

impl Dyadic {
    /// The magnitude of an exact rational other than zero.
    fn of_rational(value: &Rational) -> Self {
        let mut numerator = value.numerator().clone().absolute();
        let mut denominator = value.denominator().clone();
        let two = Integer::from(2);
        let above = numerator.remove_factor(&two);
        let below = denominator.remove_factor(&two);
        Self {
            twos: i64::try_from(above)
                .unwrap_or(i64::MAX)
                .saturating_sub(i64::try_from(below).unwrap_or(i64::MAX)),
            numerator,
            denominator,
        }
    }

    /// The magnitude of a finite float other than zero, exactly: its
    /// significand as an integer and its exponent, the significand's
    /// factors of two moved into the exponent; none for zero, an infinity
    /// or NaN.
    fn of_float(value: &Float) -> Option<Self> {
        let exponent = value.exponent()?;
        let precision = value.precision();
        let bits = i64::from(precision);
        let mut significand = value
            .absolute(precision)
            .scaled_by_power_of_two(bits - exponent, precision)
            .to_integer()?;
        let factors = significand.remove_factor(&Integer::from(2));
        Some(Self {
            twos: exponent - bits + i64::try_from(factors).unwrap_or(0),
            numerator: significand,
            denominator: Integer::from(1),
        })
    }

    /// The magnitude of a real number's value: of its exact rational where
    /// it has one, else of its float.
    fn of_real(number: &Number) -> Option<Self> {
        match number.exact() {
            Some(exact) => Some(Self::of_rational(exact)),
            None => Self::of_float(number.real()),
        }
    }

    /// Whether the odd part is one.
    fn odd_part_is_one(&self) -> bool {
        self.numerator == 1 && self.denominator == 1
    }
}

/// Whether a number's float is its value: it has no exact rational, or the
/// float holds that rational exactly.
fn held_exactly(number: &Number) -> bool {
    number.exact().is_none_or(|exact| {
        Dyadic::of_float(number.real()).as_ref() == Some(&Dyadic::of_rational(exact))
    })
}

/// The natural logarithm of a real operand's magnitude other than zero at
/// a working precision `w`, with the `k` by which it errs from the exact one
/// by less than `2^(k - w)` relative to itself. Of a float that is the
/// operand's value, MPFR's logarithm: `k = 0`. Of an exact rational `m` the
/// float does not hold, one rounding to `w` bits first, by a relative `d`
/// below `2^-w`:
///
/// - for `m` from 1/2 to 2, `ln(1 + (m - 1))` of `m - 1` rounded, never
///   of `m` rounded, which near one would lose every digit: the rounding
///   moves it by `ln(1 + t)`, `|t| = |(m - 1) d / m|` below `2^(1-w) |m - 1|`,
///   at most `2.01 * 2^-w |m - 1|`, while `|ln m|` is at least
///   `ln 2 * |m - 1|` there -- below `3 * 2^-w` relative, the rounding of
///   MPFR's `log1p` adding `2^-w`: `k = 3`;
/// - beyond, `ln m` of `m` rounded: it moves by `ln(1 + d)`, below
///   `2^(1-w)`, while `|ln m|` is at least `ln 2`, exponent `e >= 0` --
///   `k = max(1, e) - e + 2`.
fn magnitude_logarithm(number: &Number, working: u32) -> (Float, i64) {
    let Some(exact) = number.exact().filter(|_| !held_exactly(number)) else {
        let float = number.real();
        return (
            float.absolute(float.precision()).natural_logarithm(working),
            0,
        );
    };
    let magnitude = if *exact < Rational::new() {
        -exact
    } else {
        exact.clone()
    };
    if magnitude >= Rational::fraction(1, 2) && magnitude <= Rational::from(2) {
        let offset = Float::with_rational(working, &(magnitude - Rational::from(1)));
        return (offset.logarithm_of_one_plus(working), 3);
    }
    let logarithm = Float::with_rational(working, &magnitude).natural_logarithm(working);
    let bits = logarithm.exponent().map_or(i64::from(working), |exponent| {
        exponent.max(1) - exponent + 2
    });
    (logarithm, bits)
}

/// The complex logarithm of an operand at a working precision `w`, with
/// the bits beyond [`COMPLEX_ERROR_BITS`] by which it may err, relative to
/// its largest part: of a real whose float does not hold its exact
/// rational, `ln|x|` as [`magnitude_logarithm`] takes it, within `2^k` units
/// of `w` bits of that part, and `0` or `\u{3c0}` for its sign -- never
/// the logarithm of the rational rounded, which near one would be zero;
/// of every other operand the crate's complex logarithm of its value,
/// correctly rounded, `0` bits more.
fn complex_logarithm(number: &Number, working: u32) -> (Complex, i64) {
    if number.exact().is_some() && !held_exactly(number) {
        let (real, bits) = magnitude_logarithm(number, working);
        let imaginary = if number.is_negative() {
            Float::pi(working)
        } else {
            Float::new(working)
        };
        return (Complex::from_parts(real, imaginary), bits);
    }
    (number.value().natural_logarithm(working), 0)
}

/// The ratio `x / y` in lowest terms of two naturals, as a rational.
fn ratio(above: u64, below: u64) -> Rational {
    Rational::fraction(Integer::from(above), Integer::from(below))
}

/// The ratio `p / q` of the logarithms of two integers both above one, in
/// lowest terms, where `a^q = b^p` -- both powers of one integer `t`,
/// `a = t^p` and `b = t^q` -- and none where they are not: Euclid's
/// algorithm on the unknown exponents, each of its divisions GMP's removal
/// of every factor `b` from `a` (`mpz_remove`), which leaves `t^(p mod q)`
/// below `b`, or a rest that shows there is no such `t`. Each division is
/// a step of the budget.
fn exponent_ratio(
    a: &Integer,
    b: &Integer,
    budget: &mut Budget,
) -> Result<Option<Rational>, Error> {
    let (mut larger, mut smaller) = if a >= b {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    };
    let swapped = a < b;
    let mut quotients: Vec<u64> = Vec::new();
    loop {
        budget.charge(1)?;
        let times = larger.remove_factor(&smaller);
        if times == 0 {
            return Ok(None);
        }
        quotients.push(times);
        if larger == 1 {
            break;
        }
        if larger >= smaller {
            return Ok(None);
        }
        std::mem::swap(&mut larger, &mut smaller);
    }
    // The continued fraction [q0; q1, ..., qk] of log larger / log smaller,
    // folded from its end.
    let (mut above, mut below) = (1u64, 0u64);
    for quotient in quotients.iter().rev() {
        let next = quotient.saturating_mul(above).saturating_add(below);
        below = above;
        above = next;
    }
    Ok(Some(if swapped {
        ratio(below, above)
    } else {
        ratio(above, below)
    }))
}

/// The ratio of the logarithms of two integers that may be one: none to
/// say where both are one, refused where one alone is.
enum Constraint {
    /// Nothing is said.
    Free,
    /// The logarithm is this ratio.
    Ratio(Rational),
    /// No rational logarithm.
    Refused,
}

/// What the pair `a^q = b^p` says of `p / q`.
fn pair(a: &Integer, b: &Integer, budget: &mut Budget) -> Result<Constraint, Error> {
    Ok(match (*a == 1, *b == 1) {
        (true, true) => Constraint::Free,
        (true, false) | (false, true) => Constraint::Refused,
        (false, false) => {
            exponent_ratio(a, b, budget)?.map_or(Constraint::Refused, Constraint::Ratio)
        }
    })
}

/// Two constraints at once.
fn both(first: Constraint, second: Constraint) -> Constraint {
    match (first, second) {
        (Constraint::Refused, _) | (_, Constraint::Refused) => Constraint::Refused,
        (Constraint::Free, other) | (other, Constraint::Free) => other,
        (Constraint::Ratio(one), Constraint::Ratio(other)) => {
            if one == other {
                Constraint::Ratio(one)
            } else {
                Constraint::Refused
            }
        }
    }
}

/// `log_b x` of two positive rationals, `b` not one, where it is rational:
/// the `r` with `x = b^r`; none where it is transcendental.
fn rational_logarithm(
    x: &Dyadic,
    b: &Dyadic,
    budget: &mut Budget,
) -> Result<Option<Rational>, Error> {
    // The odd parts: u = v^r.
    let odd = if b.odd_part_is_one() {
        if x.odd_part_is_one() {
            Constraint::Free
        } else {
            Constraint::Refused
        }
    } else if x.odd_part_is_one() {
        Constraint::Ratio(Rational::new())
    } else {
        let x_above_one = x.numerator > x.denominator;
        let b_above_one = b.numerator > b.denominator;
        let (first, second) = if x_above_one == b_above_one {
            (&b.numerator, &b.denominator)
        } else {
            (&b.denominator, &b.numerator)
        };
        match both(
            pair(&x.numerator, first, budget)?,
            pair(&x.denominator, second, budget)?,
        ) {
            Constraint::Ratio(magnitude) if x_above_one != b_above_one => {
                Constraint::Ratio(-magnitude)
            }
            other => other,
        }
    };
    // The exponents of two: e_x = r e_b.
    let twos = if b.twos == 0 {
        if x.twos == 0 {
            Constraint::Free
        } else {
            Constraint::Refused
        }
    } else {
        Constraint::Ratio(Rational::fraction(x.twos, b.twos))
    };
    Ok(match both(odd, twos) {
        Constraint::Ratio(value) => Some(value),
        Constraint::Free | Constraint::Refused => None,
    })
}

/// A quotient of two values each computed at a working precision `w`
/// within `2^(k - w)` of the exact one relative to itself, as each closure
/// answers with its `k`, rounded once to `precision` by Ziv's loop: the
/// working precision grows by half each round until the approximation
/// decides the rounding. The caller has excluded every quotient the loop
/// could not decide -- a rational one.
fn rounded_quotient(
    precision: u32,
    budget: &mut Budget,
    numerator: impl Fn(u32) -> (Float, i64),
    denominator: impl Fn(u32) -> (Float, i64),
) -> Result<Float, Error> {
    let mut working = precision.saturating_add(FIRST_GUARD_BITS);
    loop {
        budget.charge(1)?;
        let (above, above_bits) = numerator(working);
        let (below, below_bits) = denominator(working);
        let quotient = above.quotient(&below, working);
        let error =
            i64::from(working) - i64::from(QUOTIENT_ERROR_BITS) - above_bits.max(below_bits);
        if quotient.decides_rounding(error, precision) {
            return Ok(quotient.rounded(precision));
        }
        working = working.saturating_add(working / 2);
    }
}

/// The quotient of two complex logarithms each part rounded once to
/// `precision` where Ziv's test decides it, the working precision growing
/// as in [`rounded_quotient`] up to [`LAST_GUARD_BITS`] beyond the
/// precision, where a part still undecided -- an exact zero, a tie at the
/// lowest precisions, a part too small beside the other -- is taken as its
/// last approximation rounded. A quotient whose logarithms' parts spread
/// beyond [`crate::budget::QUOTIENT_SPREAD`] -- the base or the argument
/// itself spread that far -- is refused before MPC divides them.
///
/// # Errors
///
/// The budget spent; the logarithms' spread beyond the bound.
fn rounded_complex_quotient(
    precision: u32,
    budget: &mut Budget,
    numerator: &Number,
    denominator: &Number,
) -> Result<Complex, Error> {
    let last = precision.saturating_add(LAST_GUARD_BITS);
    let mut working = precision.saturating_add(FIRST_GUARD_BITS);
    loop {
        budget.charge(1)?;
        let (above, above_bits) = complex_logarithm(numerator, working);
        let (below, below_bits) = complex_logarithm(denominator, working);
        let rounding = above_bits.max(below_bits);
        check_quotient(&above, &below)?;
        let quotient = above.quotient(&below, working);
        let largest = [quotient.real(), quotient.imaginary()]
            .iter()
            .filter_map(|part| part.exponent())
            .max()
            .unwrap_or(0);
        let decided = [quotient.real(), quotient.imaginary()].iter().all(|part| {
            part.exponent().is_some_and(|exponent| {
                let error = i64::from(working) - i64::from(COMPLEX_ERROR_BITS) - 1 - rounding
                    + exponent
                    - largest;
                part.decides_rounding(error, precision)
            })
        });
        if decided || working >= last {
            return Ok(Complex::with_rounded_parts(
                precision,
                quotient.real(),
                quotient.imaginary(),
            ));
        }
        working = working.saturating_add(working / 2).min(last);
    }
}

impl Number {
    /// The logarithm to `base`: `log(x; b)`, `log x` to the base ten and
    /// `log\u{2099} x`.
    /// Accuracy: no bound: exact where the logarithm is rational -- an
    /// exact rational where both operands are -- and else correctly rounded
    /// (nearest, ties to even) for a real argument to a positive real base,
    /// both parts for a negative argument, an operand being its exact
    /// rational where it has one; for a complex argument or a base that is
    /// complex or negative, each part correctly rounded where Ziv's test
    /// decides it by [`LAST_GUARD_BITS`] beyond the precision, and where it
    /// does not -- an exact zero, a tie at the lowest precisions, a part
    /// below `2^-4086` of the modulus's last place -- its last approximation,
    /// within that of the exact part, rounded once.
    ///
    /// # Errors
    ///
    /// The logarithm of zero, and to the base 0 or 1, are undefined; the
    /// budget spent or cancelled; a complex logarithm whose parts spread
    /// beyond [`crate::budget::QUOTIENT_SPREAD`], refused before MPC
    /// divides it.
    pub fn logarithm(&self, base: &Self, budget: &mut Budget) -> Result<Self, Error> {
        budget.charge(1)?;
        if self.is_zero() {
            return Err(Error::mathematical(text::LOGARITHM_OF_ZERO));
        }
        let precision = self.precision();
        let base_is_one = match base.exact() {
            Some(exact) => *exact == Rational::from(1),
            None => base.equals(&Self::integer(precision, 1)),
        };
        if base.is_zero() || base_is_one {
            return Err(Error::mathematical(text::LOGARITHM_BASE));
        }
        let real_to_positive_base = !self.is_complex()
            && !base.is_complex()
            && base.real().sign() == Some(Ordering::Greater);
        if let (true, Some(argument), Some(radix)) = (
            real_to_positive_base,
            Dyadic::of_real(self),
            Dyadic::of_real(base),
        ) {
            return self.real_logarithm(base, &argument, &radix, budget);
        }
        let quotient = rounded_complex_quotient(precision, budget, self, base)?;
        Self::of_complex(quotient).checked()
    }

    /// [`Number::logarithm`] of a finite real argument to a finite
    /// positive base, given the magnitudes of both.
    /// Accuracy: correctly rounded (nearest, ties to even), both parts for a negative argument:
    /// exact where the logarithm is rational -- an exact rational where both operands are --,
    /// else by MPFR or by Ziv's loop, which decides every quotient left, the rational ones
    /// excluded before it.
    fn real_logarithm(
        &self,
        base: &Self,
        argument: &Dyadic,
        radix: &Dyadic,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        let precision = self.precision();
        let floats = held_exactly(self) && held_exactly(base);
        let real = if let Some(exact) = rational_logarithm(argument, radix, budget)? {
            if !self.is_negative() && self.exact().is_some() && base.exact().is_some() {
                return Ok(Self::of_rational(precision, exact));
            }
            Float::with_rational(precision, &exact)
        } else if floats && *base.real() == Float::from(2u32) {
            self.real()
                .absolute(self.real().precision())
                .binary_logarithm(precision)
        } else if floats && *base.real() == Float::from(10u32) {
            self.real()
                .absolute(self.real().precision())
                .decimal_logarithm(precision)
        } else {
            rounded_quotient(
                precision,
                budget,
                |working| magnitude_logarithm(self, working),
                |working| magnitude_logarithm(base, working),
            )?
        };
        if !self.is_negative() {
            return Ok(Self::of_real(real));
        }
        let imaginary = rounded_quotient(
            precision,
            budget,
            |working| (Float::pi(working), 0),
            |working| magnitude_logarithm(base, working),
        )?;
        Ok(Self::of_complex(Complex::from_parts(real, imaginary)))
    }
}
