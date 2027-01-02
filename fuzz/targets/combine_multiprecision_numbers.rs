// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-NUM-1, REQ-NUM-2, REQ-NUM-4, REQ-NUM-5. Technique: fuzz,
//! property. Oracle: invariant, relation.
//! The arithmetic of `atomos-multiprecision`'s integers, fractions, floats
//! and complex numbers, whose values the Calculator counts with: operands
//! of fuzzer-chosen precisions, special values and the exponent range's
//! edges among them, combined in both orders, and the integers and
//! fractions they stand for. Every relation is one the library promises --
//! its documentation, IEEE 754, C99's Annexes F and G, the GMP, MPFR and
//! MPC manuals -- or one of algebra, never an output recorded before. What
//! is checked, and nothing more:
//!
//! - every operation is total: no panic, no fault in GMP, MPFR or MPC;
//! - every result is of the precision asked, both parts of a complex one
//!   (REQ-NUM-1);
//! - `x - x` is +0 for every finite `x` and NaN otherwise, at any precision
//!   (REQ-NUM-1);
//! - every value's hexadecimal text reads back to it to the bit, at its
//!   precision, specials and -0 included (REQ-NUM-4);
//! - `rounded` is idempotent, and exact to a precision not below the
//!   value's own (REQ-NUM-1);
//! - comparisons are antisymmetric, and unordered exactly where NaN is
//!   compared (REQ-NUM-1);
//! - a sum and a product commute to the bit, of floats and of complex
//!   numbers part by part -- a complex product of finite parts, as MPC's
//!   recovery of an infinite one differs by order in its NaN parts;
//!   `x * 1` and `x + (-0)` are `x` to the bit at
//!   its own precision (REQ-NUM-1);
//! - a complex number negated twice is itself; an absolute value is never
//!   of the negative sign but NaN (REQ-NUM-1);
//! - `2^e` is exact within the exponent range, an infinity or zero beyond
//!   it and never NaN; a float scaled by `2^n` within the range is exact
//!   (REQ-NUM-1);
//! - the logarithms at the special values as Annex F gives them, positive
//!   exactly above one; `log2(2^k)` and `log10(10^j)` are `k` and `j`
//!   rounded once; `ln(1 + x)` of the sign of `x` and not above it;
//!   `ln |gamma|` at its poles, of its sign between them, and at an integer
//!   `k` the logarithm of the exact `(k - 1)!` to the bit (REQ-NUM-1);
//! - the first root is the value rounded, the second the square root to
//!   the bit but at -0, where `rootn` is +0 and `sqrt` -0 (MPFR's manual,
//!   IEEE 754); an odd root is odd, an even one of a negative value NaN,
//!   and the `k`-th root of an exact `k`-th power is its base (REQ-NUM-1);
//! - floor, ceiling, truncation and the nearest integer (a half away from
//!   zero) are the exact integer, of the operand's sign, rounded once: at
//!   the value's own precision exact and in their order to it, at any
//!   other an integer or an infinity (REQ-NUM-1);
//! - `to_integer` is the nearest integer, a half to the even one; `to_f64`
//!   and `to_f32` the nearest double and single, each sign kept, an
//!   infinity past the greatest and within half the least subnormal below
//!   the normal numbers; `floor_to_u32` the floor, saturated (REQ-NUM-1);
//! - `with_integer` and `with_rational` are the exact value rounded once
//!   (REQ-NUM-1);
//! - `decides_rounding` is false of zero, an infinity, NaN and an error
//!   not below a unit of the last place, and where it is true every value
//!   within the error rounds as the approximation does (REQ-NUM-1);
//! - a complex function of the conjugate is the conjugate of its value, of
//!   `-z` its value or its negation by its parity (Annex G), each part
//!   correctly rounded of the same number -- of finite parts, as the
//!   special values are MPC's own recovery; the inverse functions' parts
//!   within the strips Annex G gives them; the reciprocal odd, and of a
//!   real number the float's; `z^1`, `z^2` and `z^n` of an integer `n` the
//!   number, its square and its integer power; a modulus not below either
//!   part and an argument within `[-pi, pi]`, odd in the imaginary part
//!   (REQ-NUM-1);
//! - the operators of integers are the primitive integers': `/` truncates
//!   and `(a / b) b + a % b = a`, the remainder of the dividend's sign and
//!   below the divisor; `&`, `|` and `^` as two's complement of infinite
//!   width; a greatest common divisor divides both, a least common
//!   multiple times it is `|a b|`; `x^e mod m` in `[0, |m|)` and the
//!   repeated product for a small `e`, a negative exponent the inverse's
//!   power exactly where `gcd(x, m) = 1`; a binomial coefficient zero for
//!   `0 <= n < k`, symmetric and of Pascal's rule, `n! = n (n - 1)!`;
//!   `remove_factor` leaves no factor and `rest * f^count` is the value;
//!   primality below `2^32` as trial division finds it, and a Mersenne
//!   prime prime; conversions present exactly where the value fits; text in
//!   any radix reads back to itself (REQ-NUM-2);
//! - a power, a factorial and a binomial coefficient past
//!   `Integer::MOST_BITS` refused before GMP, asked at the least refused
//!   size and at the greatest (REQ-NUM-5);
//! - a fraction in its lowest terms with a positive denominator, its sum,
//!   difference, product and quotient those of its numerator and
//!   denominator, `(x / y) y = x`, a reciprocal's product one, a power the
//!   repeated product, its text read back to itself, and its order the
//!   cross products' (REQ-NUM-2).
//!
//! The input, every byte past its end read as zero:
//!
//! - one byte choosing the operation (`OPERATIONS`);
//! - two bytes, little-endian, the precision of the result: 1 to 512 bits,
//!   or one of `LARGE_PRECISIONS` where the second byte is `0xff`;
//! - four operands, each a precision in the same two bytes, a byte of its
//!   kind and the bytes of that kind: an `i64` times `2^s`; an `f64`'s
//!   bits; two `i64` joined across up to 510 bits, times `2^s`; or one of
//!   the special values (`special`). The scale `s` is within +-4096, and
//!   every operand is made exactly and then rounded to its precision;
//! - an integer for the operations of an integer, a byte of its kind and
//!   eight bytes: a small one, one of `EDGE_INTEGERS`, or any `i64`;
//! - the exponent of `power_of_two`: a byte of its kind, eight bytes and a
//!   byte of offset, near one of `EDGE_EXPONENTS` or any `i64`.
//!
//! The operations of integers take the integers nearest to the four
//! operands -- each within `2^INTEGER_EXPONENT`, the integer `n` in its
//! place where an operand is beyond that or no number -- and the fractions
//! of the first two and of the last two, a denominator of zero taken as
//! one. A division, a remainder, a reciprocal and `remove_factor` are
//! never asked of a zero divisor or factor, which panics by design.
//!
//! The functions that reduce their argument by a multiple of pi or grow
//! their work with its size -- a float's power, exponential, gamma and log
//! gamma; a complex number's exponential, its trigonometric and hyperbolic
//! functions and their inverses, its powers, quotient and reciprocal -- are
//! asked only of operands within `2^TAME_EXPONENT`, so
//! that every input stays fast: the exponent range's edges reach only what
//! bounds its work by itself. MPC's quotient of numbers whose parts lie
//! some `2^30` binades apart -- a part of `2^(2^30 - 2)` beside parts near
//! one and below `2^-3000` -- ran past 120 s in a trial, and its tangents
//! grow with the part they cancel in (measurement 0233); both would only
//! teach AFL that they hang. A complex number's logarithm, its inverse
//! functions, its tangents and its powers are moreover asked only of one
//! whose parts lie within `NARROW_SPREAD` binades of each other, and the
//! tangents only of one whose part they cancel in lies below
//! `2^TANGENT_PART_EXPONENT`: their work grows with either (measurement
//! 0233). A sized integer operation is asked either
//! with operands whose result stays within `SMALL_RESULT_BITS` or with
//! sizes the crate refuses before GMP, never with a size between, which
//! would take hundreds of MiB.
//!
//! Checksums: none.

use std::cmp::Ordering;
use std::fmt;

use atomos_multiprecision::{Complex, Float, Integer, Rational};

/// The least exponent of a float other than zero: MPFR's default
/// `emin`, `1 - 2^30`.
const EXPONENT_MIN: i64 = 1 - (1 << 30);

/// The greatest exponent of a finite float: MPFR's default `emax`,
/// `2^30 - 1`.
const EXPONENT_MAX: i64 = (1 << 30) - 1;

/// The precisions above 512 bits the second byte of `0xff` picks.
const LARGE_PRECISIONS: [u32; 4] = [513, 1024, 1500, 2000];

/// The integers of the edges: those of `i64`, and of the exponent range.
const EDGE_INTEGERS: [i64; 10] = [
    i64::MIN,
    i64::MAX,
    i64::MIN + 1,
    i64::MAX - 1,
    0,
    1,
    -1,
    1 << 30,
    -(1 << 30),
    1 << 31,
];

/// The exponents of `power_of_two` near which the range ends, or that
/// lie far beyond it.
const EDGE_EXPONENTS: [i64; 7] = [
    0,
    1 << 30,
    -(1 << 30),
    i64::MIN,
    i64::MAX,
    1 << 40,
    -(1 << 40),
];

/// The greatest exponent of an operand a function that grows its work
/// with its argument is asked of.
const TAME_EXPONENT: i64 = 1 << 13;

/// The greatest spread, in binades, between the parts of a complex number
/// its logarithm, its inverse functions, its tangents and its powers are
/// asked of: MPC's work on them grows with the spread, to half a second a
/// call at `2^14` binades and 2,000 bits (measurement 0233).
const NARROW_SPREAD: u64 = 1 << 10;

/// The greatest exponent of the part a complex tangent cancels in -- the
/// imaginary part of `tan`'s argument, the real one of `tanh`'s -- it is
/// asked of: MPC's work grows with that part's size, eleven seconds at
/// `10^6` (measurement 0233), and the Calculator refuses one beyond
/// `2^16`.
const TANGENT_PART_EXPONENT: i64 = 10;

/// The greatest exponent of an operand the operations of integers take
/// the nearest integer of: integers of at most 2049 bits.
const INTEGER_EXPONENT: i64 = 1 << 11;

/// The most bits a sized integer operation is let make: a power, a
/// factorial, a binomial coefficient asked to compute rather than to be
/// refused.
const SMALL_RESULT_BITS: u64 = 1 << 16;

/// The exponents `p` of the Mersenne primes `2^p - 1` below `2^128`.
const MERSENNE_EXPONENTS: [u32; 12] = [2, 3, 5, 7, 13, 17, 19, 31, 61, 89, 107, 127];

/// What the first byte chooses.
#[derive(Debug, Clone, Copy)]
enum Operation {
    Sum,
    Difference,
    Product,
    Quotient,
    Power,
    PowerByInteger,
    ScaledByPowerOfTwo,
    Absolute,
    SquareRoot,
    Exponential,
    NaturalLogarithm,
    Gamma,
    Floor,
    FractionalPart,
    Reciprocal,
    Rounded,
    Negation,
    PowerOfTwo,
    ComplexSum,
    ComplexDifference,
    ComplexProduct,
    ComplexQuotient,
    ComplexPowerByInteger,
    ComplexProductByInteger,
    ComplexProductByReal,
    ComplexQuotientByNatural,
    ComplexExponential,
    ComplexNaturalLogarithm,
    ComplexSine,
    ComplexMeasures,
    ComplexNegation,
    DecimalLogarithm,
    BinaryLogarithm,
    LogarithmOfOnePlus,
    LogarithmOfAbsoluteGamma,
    Root,
    DecidesRounding,
    Ceiling,
    NearestInteger,
    Truncation,
    ToInteger,
    ToDouble,
    ToSingle,
    FloorToUnsigned,
    WithInteger,
    WithRational,
    ComplexCosine,
    ComplexTangent,
    ComplexInverseSine,
    ComplexInverseCosine,
    ComplexInverseTangent,
    ComplexHyperbolicSine,
    ComplexHyperbolicCosine,
    ComplexHyperbolicTangent,
    ComplexInverseHyperbolicSine,
    ComplexInverseHyperbolicCosine,
    ComplexInverseHyperbolicTangent,
    ComplexReciprocal,
    ComplexPower,
    ComplexPowerByReal,
    IntegerArithmetic,
    IntegerBits,
    IntegerMagnitude,
    IntegerConversions,
    IntegerText,
    IntegerPower,
    IntegerNaturalPower,
    IntegerBinomial,
    IntegerFactorial,
    IntegerPowerOfTwo,
    IntegerDivisors,
    IntegerPowerModulo,
    IntegerPrimality,
    IntegerRemoveFactor,
    RationalFraction,
    RationalArithmetic,
    RationalReciprocal,
    RationalPower,
    RationalText,
    RationalOrder,
}

/// Every operation, in the order the first byte counts them: those added
/// later come after, so that a seed keeps its operation.
const OPERATIONS: [Operation; 80] = [
    Operation::Sum,
    Operation::Difference,
    Operation::Product,
    Operation::Quotient,
    Operation::Power,
    Operation::PowerByInteger,
    Operation::ScaledByPowerOfTwo,
    Operation::Absolute,
    Operation::SquareRoot,
    Operation::Exponential,
    Operation::NaturalLogarithm,
    Operation::Gamma,
    Operation::Floor,
    Operation::FractionalPart,
    Operation::Reciprocal,
    Operation::Rounded,
    Operation::Negation,
    Operation::PowerOfTwo,
    Operation::ComplexSum,
    Operation::ComplexDifference,
    Operation::ComplexProduct,
    Operation::ComplexQuotient,
    Operation::ComplexPowerByInteger,
    Operation::ComplexProductByInteger,
    Operation::ComplexProductByReal,
    Operation::ComplexQuotientByNatural,
    Operation::ComplexExponential,
    Operation::ComplexNaturalLogarithm,
    Operation::ComplexSine,
    Operation::ComplexMeasures,
    Operation::ComplexNegation,
    Operation::DecimalLogarithm,
    Operation::BinaryLogarithm,
    Operation::LogarithmOfOnePlus,
    Operation::LogarithmOfAbsoluteGamma,
    Operation::Root,
    Operation::DecidesRounding,
    Operation::Ceiling,
    Operation::NearestInteger,
    Operation::Truncation,
    Operation::ToInteger,
    Operation::ToDouble,
    Operation::ToSingle,
    Operation::FloorToUnsigned,
    Operation::WithInteger,
    Operation::WithRational,
    Operation::ComplexCosine,
    Operation::ComplexTangent,
    Operation::ComplexInverseSine,
    Operation::ComplexInverseCosine,
    Operation::ComplexInverseTangent,
    Operation::ComplexHyperbolicSine,
    Operation::ComplexHyperbolicCosine,
    Operation::ComplexHyperbolicTangent,
    Operation::ComplexInverseHyperbolicSine,
    Operation::ComplexInverseHyperbolicCosine,
    Operation::ComplexInverseHyperbolicTangent,
    Operation::ComplexReciprocal,
    Operation::ComplexPower,
    Operation::ComplexPowerByReal,
    Operation::IntegerArithmetic,
    Operation::IntegerBits,
    Operation::IntegerMagnitude,
    Operation::IntegerConversions,
    Operation::IntegerText,
    Operation::IntegerPower,
    Operation::IntegerNaturalPower,
    Operation::IntegerBinomial,
    Operation::IntegerFactorial,
    Operation::IntegerPowerOfTwo,
    Operation::IntegerDivisors,
    Operation::IntegerPowerModulo,
    Operation::IntegerPrimality,
    Operation::IntegerRemoveFactor,
    Operation::RationalFraction,
    Operation::RationalArithmetic,
    Operation::RationalReciprocal,
    Operation::RationalPower,
    Operation::RationalText,
    Operation::RationalOrder,
];

/// The input not yet read; past its end every byte is zero.
struct Input<'a> {
    rest: &'a [u8],
}

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.rest.split_first() else {
            return 0;
        };
        self.rest = rest;
        *first
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        for byte in &mut bytes {
            *byte = self.byte();
        }
        bytes
    }

    fn signed(&mut self) -> i64 {
        i64::from_le_bytes(self.bytes())
    }

    /// 1 to 512 bits, or a large precision where the second byte is
    /// `0xff`.
    fn precision(&mut self) -> u32 {
        let [low, high] = self.bytes();
        if high == 0xff {
            let index = usize::from(low) % LARGE_PRECISIONS.len();
            return LARGE_PRECISIONS.get(index).copied().unwrap_or(1);
        }
        u32::from(u16::from_le_bytes([low, high])) % 512 + 1
    }

    /// A power of two to scale an operand by, within +-4096.
    fn scale(&mut self) -> i64 {
        i64::from(i16::from_le_bytes(self.bytes())) % 4097
    }

    /// The integer of the operations of an integer.
    fn integer(&mut self) -> i64 {
        let kind = self.byte();
        let value = self.signed();
        match kind % 3 {
            0 => value % 129,
            1 => {
                let index = usize::try_from(value.unsigned_abs() % 10).unwrap_or(0);
                EDGE_INTEGERS.get(index).copied().unwrap_or(0)
            }
            _ => value,
        }
    }

    /// The exponent of `power_of_two`: near an edge, or any.
    fn exponent(&mut self) -> i64 {
        let kind = self.byte();
        let value = self.signed();
        let offset = i64::from(i8::from_le_bytes(self.bytes()));
        if kind.is_multiple_of(2) {
            let index = usize::try_from(value.unsigned_abs() % 7).unwrap_or(0);
            EDGE_EXPONENTS
                .get(index)
                .copied()
                .unwrap_or(0)
                .saturating_add(offset)
        } else {
            value
        }
    }

    /// An operand, made exactly and rounded to its precision.
    fn operand(&mut self) -> Float {
        let precision = self.precision();
        match self.byte() % 4 {
            0 => {
                let significand = Float::from(self.signed());
                let scale = self.scale();
                significand
                    .scaled_by_power_of_two(scale, 64)
                    .rounded(precision)
            }
            1 => Float::from(f64::from_bits(u64::from_le_bytes(self.bytes()))).rounded(precision),
            2 => {
                let high = Float::from(self.signed());
                let low = Float::from(self.signed());
                let shift = u32::from(self.byte()) * 2;
                let scale = self.scale();
                // |high| 2^shift + |low| is below 2^(64 + shift): exact
                // at 65 + shift bits.
                let width = 65 + shift;
                high.scaled_by_power_of_two(i64::from(shift), width)
                    .sum(&low, width)
                    .scaled_by_power_of_two(scale, width)
                    .rounded(precision)
            }
            _ => special(self.byte(), precision),
        }
    }
}

/// A special value of `precision` bits: NaN, the infinities, the zeros,
/// the units, the ends of `i64`, the greatest and least powers of two, the
/// greatest finite float, and pi.
fn special(index: u8, precision: u32) -> Float {
    match index % 15 {
        0 => Float::from(f64::NAN).rounded(precision),
        1 => Float::from(f64::INFINITY).rounded(precision),
        2 => Float::from(f64::NEG_INFINITY).rounded(precision),
        3 => Float::new(precision),
        4 => -Float::new(precision),
        5 => Float::from(1).rounded(precision),
        6 => Float::from(-1).rounded(precision),
        7 => Float::from(i64::MIN).rounded(precision),
        8 => Float::from(i64::MAX).rounded(precision),
        9 => Float::power_of_two(precision, EXPONENT_MAX - 1),
        10 => -Float::power_of_two(precision, EXPONENT_MAX - 1),
        11 => Float::power_of_two(precision, EXPONENT_MIN - 1),
        12 => -Float::power_of_two(precision, EXPONENT_MIN - 1),
        13 => {
            // (2^p - 1) 2^(emax - p): all ones, the exponent emax.
            let top = Float::power_of_two(precision, EXPONENT_MAX - 1);
            let unit = Float::power_of_two(precision, EXPONENT_MAX - 1 - i64::from(precision));
            top.difference(&unit, precision)
                .scaled_by_power_of_two(1, precision)
        }
        _ => Float::pi(precision),
    }
}

/// What one run was asked, said by every violation.
struct Case {
    operation: Operation,
    precision: u32,
    operands: [String; 4],
    integer: i64,
    exponent: i64,
}

impl fmt::Display for Case {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = &self.operands;
        write!(
            formatter,
            "{:?} at {} bits of a = {a}, b = {b}, c = {c}, d = {d}, n = {}, e = {}",
            self.operation, self.precision, self.integer, self.exponent
        )
    }
}

/// Whether a function whose work grows with its argument's size may be
/// asked of it.
fn is_tame(value: &Float) -> bool {
    value
        .exponent()
        .is_none_or(|exponent| exponent.abs() <= TAME_EXPONENT)
}

/// Whether a complex function whose work grows with the spread of its
/// argument's parts may be asked of it: a part of zero, an infinity or a
/// NaN spreads nothing.
fn is_narrow(value: &Complex) -> bool {
    match (value.real().exponent(), value.imaginary().exponent()) {
        (Some(real), Some(imaginary)) => real.abs_diff(imaginary) <= NARROW_SPREAD,
        _ => true,
    }
}

/// Whether a complex tangent may be asked of an argument whose part it
/// cancels in is `part`.
fn cancels_little(part: &Float) -> bool {
    part.exponent()
        .is_none_or(|exponent| exponent <= TANGENT_PART_EXPONENT)
}

/// The bit-for-bit form of a float: its hexadecimal text, which names its
/// sign of zero, and its precision.
fn bits(value: &Float) -> (String, u32) {
    (value.to_hexadecimal(), value.precision())
}

/// What holds of every float made, `asked` the precision it was asked at.
fn check_float(value: &Float, asked: u32, case: &Case) {
    let own = value.precision();
    let written = value.to_hexadecimal();
    // REQ-NUM-1: the precision of a result is the one asked.
    assert_eq!(
        own, asked,
        "{case}: {written} is not of the precision asked"
    );
    // REQ-NUM-4: the hexadecimal text reads back to the float, to the bit.
    let again = Float::read(&written, own).map(|back| bits(&back));
    assert_eq!(
        again,
        Ok((written.clone(), own)),
        "{case}: {written} does not read back to itself"
    );
    // REQ-NUM-1: x - x is +0 for a finite x and NaN otherwise, at its own
    // precision and at the precision of the run.
    for precision in [own, case.precision] {
        let difference = value.difference(value, precision);
        let expected = if value.is_finite() { "0" } else { "@NaN@" };
        assert_eq!(
            difference.to_hexadecimal(),
            expected,
            "{case}: {written} - itself at {precision} bits"
        );
    }
    // REQ-NUM-1: rounding is idempotent.
    for precision in [1, 2, 53, case.precision, own] {
        let once = value.rounded(precision);
        assert_eq!(
            bits(&once.rounded(precision)),
            bits(&once),
            "{case}: {written} rounded twice to {precision} bits"
        );
    }
    // REQ-NUM-1: rounding to a precision not below its own is exact.
    for precision in [own, own + 1, own.saturating_mul(2)] {
        let wider = value.rounded(precision);
        assert_eq!(wider.precision(), precision);
        let exact = if value.is_nan() {
            wider.is_nan()
        } else {
            wider == *value && wider.is_sign_negative() == value.is_sign_negative()
        };
        assert!(
            exact,
            "{case}: {written} rounded to {precision} bits is {wider:?}"
        );
        assert_eq!(
            bits(&wider.rounded(own)),
            (written.clone(), own),
            "{case}: {written} widened to {precision} bits and narrowed again"
        );
    }
    // REQ-NUM-1: x * 1 and x + (-0) are x to the bit at its own precision.
    let one = Float::from(1u32);
    assert_eq!(
        value.product(&one, own).to_hexadecimal(),
        written,
        "{case}: {written} * 1"
    );
    let negative_zero = -Float::new(1);
    assert_eq!(
        value.sum(&negative_zero, own).to_hexadecimal(),
        written,
        "{case}: {written} + (-0)"
    );
    // REQ-NUM-1: an absolute value is never of the negative sign but NaN.
    let absolute = value.absolute(own);
    assert!(
        absolute.is_nan() || !absolute.is_sign_negative(),
        "{case}: |{written}| is {absolute:?}"
    );
    check_order(value, value, case);
}

/// REQ-NUM-1: the comparison of two floats is antisymmetric, and none
/// exactly where one is NaN.
fn check_order(left: &Float, right: &Float, case: &Case) {
    let forward = left.partial_cmp(right);
    let backward = right.partial_cmp(left);
    assert_eq!(
        forward,
        backward.map(Ordering::reverse),
        "{case}: {left:?} against {right:?} and back"
    );
    assert_eq!(
        forward.is_none(),
        left.is_nan() || right.is_nan(),
        "{case}: {left:?} against {right:?} unordered"
    );
}

/// What holds of a float result of operands.
fn check_result(result: &Float, operands: &[&Float], case: &Case) {
    check_float(result, case.precision, case);
    for operand in operands {
        check_order(operand, result, case);
    }
}

/// What holds of every complex number made, `asked` the precision it was
/// asked at.
fn check_complex(value: &Complex, asked: u32, case: &Case) {
    check_float(value.real(), asked, case);
    check_float(value.imaginary(), asked, case);
    let own = value.precision();
    // REQ-NUM-1: negated twice, a complex number is itself.
    let twice = value.negation(own).negation(own);
    assert_eq!(
        complex_bits(&twice),
        complex_bits(value),
        "{case}: {value:?} negated twice"
    );
    // REQ-NUM-1: a modulus is never of the negative sign but NaN.
    let modulus = value.absolute(asked);
    assert_eq!(
        modulus.precision(),
        asked,
        "{case}: |{value:?}|'s precision"
    );
    assert!(
        modulus.is_nan() || !modulus.is_sign_negative(),
        "{case}: |{value:?}| is {modulus:?}"
    );
}

/// The bit-for-bit form of a complex number, part by part.
fn complex_bits(value: &Complex) -> ((String, u32), (String, u32)) {
    (bits(value.real()), bits(value.imaginary()))
}

/// REQ-NUM-1: an operation that commutes gives the same bits in both
/// orders.
fn check_commutes(forward: &Float, backward: &Float, case: &Case) {
    assert_eq!(
        bits(forward),
        bits(backward),
        "{case}: the operands' two orders differ"
    );
}

/// REQ-NUM-1: as [`check_commutes`], part by part.
fn check_complex_commutes(forward: &Complex, backward: &Complex, case: &Case) {
    assert_eq!(
        complex_bits(forward),
        complex_bits(backward),
        "{case}: the operands' two orders differ"
    );
}

/// REQ-NUM-1: `2^e` is exact within the exponent range, `+inf` above it
/// and `+0` below it, never NaN.
fn check_power_of_two(exponent: i64, case: &Case) {
    let power = Float::power_of_two(case.precision, exponent);
    check_result(&power, &[], case);
    assert!(!power.is_nan(), "{case}: 2^{exponent} is NaN");
    assert!(
        !power.is_sign_negative(),
        "{case}: 2^{exponent} is {power:?}"
    );
    match exponent.checked_add(1) {
        Some(own) if (EXPONENT_MIN..=EXPONENT_MAX).contains(&own) => {
            assert_eq!(
                power.exponent(),
                Some(own),
                "{case}: 2^{exponent} is {power:?}"
            );
            // One bit holds it: it is a power of two.
            assert!(
                power.rounded(1) == power,
                "{case}: 2^{exponent} is {power:?}"
            );
        }
        Some(own) if own < EXPONENT_MIN => {
            assert!(power.is_zero(), "{case}: 2^{exponent} is {power:?}");
        }
        _ => {
            assert!(!power.is_finite(), "{case}: 2^{exponent} is {power:?}");
        }
    }
}

/// REQ-NUM-1: a float scaled by `2^n` to a precision not below its own,
/// within the exponent range, is exact.
fn check_scaled(value: &Float, scale: i64, scaled: &Float, case: &Case) {
    let Some(own) = value.exponent() else {
        return;
    };
    let Some(expected) = own.checked_add(scale) else {
        return;
    };
    if case.precision < value.precision() || !(EXPONENT_MIN..=EXPONENT_MAX).contains(&expected) {
        return;
    }
    assert_eq!(
        scaled.exponent(),
        Some(expected),
        "{case}: {value:?} scaled by 2^{scale} is {scaled:?}"
    );
    let back = scaled.scaled_by_power_of_two(-scale, case.precision);
    assert!(
        back == *value && back.is_sign_negative() == value.is_sign_negative(),
        "{case}: {value:?} scaled by 2^{scale} and back is {back:?}"
    );
}

/// Whether a float is `+inf` or `-inf`, `negative` saying which.
fn is_infinity(value: &Float, negative: bool) -> bool {
    !value.is_finite() && !value.is_nan() && value.is_sign_negative() == negative
}

/// Whether a float is `+0` or `-0`, `negative` saying which.
fn is_zero_of_sign(value: &Float, negative: bool) -> bool {
    value.is_zero() && value.is_sign_negative() == negative
}

/// REQ-NUM-1: a logarithm -- natural, binary or decimal -- at the special
/// values as C99's Annex F gives them (F.9.3.7, F.9.3.8, F.9.3.10): NaN
/// below zero and of NaN, `-inf` at either zero, `+0` at one, `+inf` at
/// `+inf`; of any other value a finite number other than zero, above zero
/// exactly where the value is above one.
fn check_logarithm(value: &Float, logarithm: &Float, case: &Case) {
    let one = Float::from(1u32);
    let said = format!("{case}: the logarithm of {value:?} is {logarithm:?}");
    if value.is_nan() || value.sign() == Some(Ordering::Less) {
        assert!(logarithm.is_nan(), "{said}");
    } else if value.is_zero() {
        assert!(is_infinity(logarithm, true), "{said}");
    } else if !value.is_finite() {
        assert!(is_infinity(logarithm, false), "{said}");
    } else if *value == one {
        assert!(is_zero_of_sign(logarithm, false), "{said}");
    } else {
        assert!(logarithm.is_finite() && !logarithm.is_zero(), "{said}");
        assert_eq!(
            logarithm.sign() == Some(Ordering::Greater),
            *value > one,
            "{said}"
        );
    }
}

/// REQ-NUM-1: `log2 x` of a float, and `log2(2^k) = k` rounded once: the
/// exact value is the integer `k`, so its correct rounding is `k`'s.
fn check_binary_logarithm(value: &Float, exponent: i64, case: &Case) {
    let p = case.precision;
    let logarithm = value.binary_logarithm(p);
    check_result(&logarithm, &[value], case);
    check_logarithm(value, &logarithm, case);
    for power in [value.clone(), Float::power_of_two(1, exponent)] {
        // A power of two above zero, within the range: one bit holds it.
        let Some(own) = power.exponent() else {
            continue;
        };
        if power.sign() != Some(Ordering::Greater) || power.rounded(1) != power {
            continue;
        }
        assert_eq!(
            bits(&power.binary_logarithm(p)),
            bits(&Float::from(own - 1).rounded(p)),
            "{case}: log2({power:?})"
        );
    }
}

/// REQ-NUM-1: `log10 x` of a float, and `log10(10^j) = j` rounded once for
/// `j` from 0 to 27, `10^j` exact at 64 bits as `5^27 < 2^63`.
fn check_decimal_logarithm(value: &Float, choice: i64, case: &Case) {
    let p = case.precision;
    let logarithm = value.decimal_logarithm(p);
    check_result(&logarithm, &[value], case);
    check_logarithm(value, &logarithm, case);
    let power = choice.unsigned_abs() % 28;
    let ten = Float::from(10u32).power_by_integer(i64::try_from(power).unwrap_or(0), 64);
    assert_eq!(
        bits(&ten.decimal_logarithm(p)),
        bits(&Float::from(power).rounded(p)),
        "{case}: log10(10^{power})"
    );
}

/// REQ-NUM-1: `ln(1 + x)` as Annex F gives it (F.9.3.9) -- NaN below -1,
/// at `-inf` and of NaN, `-inf` at -1, `x` at either zero, `+inf` at
/// `+inf` -- and elsewhere of the sign of `x` and not above it, as
/// `ln(1 + x) < x` for `x != 0` and rounding keeps the order.
fn check_logarithm_of_one_plus(value: &Float, case: &Case) {
    let p = case.precision;
    let found = value.logarithm_of_one_plus(p);
    check_result(&found, &[value], case);
    let said = format!("{case}: ln(1 + {value:?}) is {found:?}");
    let minus_one = Float::from(-1);
    if value.is_nan() || *value < minus_one {
        assert!(found.is_nan(), "{said}");
    } else if *value == minus_one {
        assert!(is_infinity(&found, true), "{said}");
    } else if value.is_zero() {
        assert!(is_zero_of_sign(&found, value.is_sign_negative()), "{said}");
    } else if !value.is_finite() {
        assert!(is_infinity(&found, false), "{said}");
    } else {
        assert_eq!(found.sign(), value.sign(), "{said}");
        assert!(found <= value.rounded(p), "{said}");
    }
}

/// REQ-NUM-1: `ln |gamma(x)|` as Annex F gives it (F.9.5.4) -- `+inf` at
/// either zero, at a negative integer and at either infinity, `+0` at one
/// and two -- of its sign between them: not above zero on `[1, 2]`, not
/// below it elsewhere above zero; and at an integer `k` from 1 to 30 the
/// logarithm of the exact `(k - 1)!`, both correctly rounded of the same
/// number, so equal to the bit.
fn check_logarithm_of_gamma(value: &Float, choice: i64, case: &Case) {
    let p = case.precision;
    let found = value.logarithm_of_absolute_gamma(p);
    check_result(&found, &[value], case);
    let said = format!("{case}: ln |gamma({value:?})| is {found:?}");
    let (zero, one, two) = (Float::new(1), Float::from(1u32), Float::from(2u32));
    let pole = value.is_zero()
        || !value.is_finite()
        || (value.is_integer() && value.sign() == Some(Ordering::Less));
    if value.is_nan() {
        assert!(found.is_nan(), "{said}");
    } else if pole {
        assert!(is_infinity(&found, false), "{said}");
    } else if *value == one || *value == two {
        assert!(is_zero_of_sign(&found, false), "{said}");
    } else if *value > one && *value < two {
        assert!(found <= zero, "{said}");
    } else if *value > zero {
        assert!(found >= zero, "{said}");
    }
    let argument = u32::try_from(choice.unsigned_abs() % 30).unwrap_or(0) + 1;
    let Some(factorial) = Integer::factorial(argument - 1) else {
        panic!("{case}: ({argument} - 1)! is refused");
    };
    // 29! is below 2^104: exact at 128 bits.
    let exact = Float::with_integer(128, &factorial);
    assert_eq!(
        bits(&Float::from(argument).logarithm_of_absolute_gamma(p)),
        bits(&exact.natural_logarithm(p)),
        "{case}: ln |gamma({argument})| against ln({factorial})"
    );
}

/// REQ-NUM-1: the real roots (`mpfr_rootn_ui`). The first is the value
/// rounded once; the second the square root, but at -0, where MPFR's
/// manual makes `rootn` of an even degree +0 (as IEEE 754's `rootn`) and
/// the square root is -0 (IEEE 754's `squareRoot`); the root of degree
/// zero NaN; an odd root odd, an even one of a value below zero NaN; a
/// root of a finite value above zero between it and one; and the `k`-th
/// root of the exact `k`-th power of an 8-bit float its absolute value or,
/// for an odd `k`, itself, rounded once.
fn check_root(value: &Float, choice: i64, case: &Case) {
    let p = case.precision;
    assert_eq!(
        bits(&value.root(1, p)),
        bits(&value.rounded(p)),
        "{case}: the first root of {value:?}"
    );
    let (second, square_root) = (value.root(2, p), value.square_root(p));
    if is_zero_of_sign(value, true) {
        assert!(
            is_zero_of_sign(&second, false) && is_zero_of_sign(&square_root, true),
            "{case}: the second root of -0 is {second:?} and its square root {square_root:?}"
        );
    } else {
        assert_eq!(
            bits(&second),
            bits(&square_root),
            "{case}: the second root of {value:?} and its square root"
        );
    }
    assert!(
        value.root(0, p).is_nan(),
        "{case}: the root of degree zero of {value:?}"
    );
    let degree = u32::try_from(choice.unsigned_abs() % 64).unwrap_or(0);
    let root = value.root(degree, p);
    check_result(&root, &[value], case);
    let said = format!("{case}: the root of degree {degree} of {value:?} is {root:?}");
    if degree % 2 == 1 {
        assert_eq!(
            bits(&(-value.clone()).root(degree, p)),
            bits(&-root.clone()),
            "{said}, not odd"
        );
    } else if degree > 0 && value.sign() == Some(Ordering::Less) {
        assert!(root.is_nan(), "{said}");
    }
    let one = Float::from(1u32);
    if degree > 0 && value.is_finite() && value.sign() == Some(Ordering::Greater) {
        let rounded = value.rounded(p);
        let within = if *value >= one {
            one <= root && root <= rounded
        } else {
            rounded <= root && root <= one
        };
        assert!(within, "{said}, not between it and one");
    }
    // The exact power of an 8-bit base: k factors of 8 bits need 8k.
    let base = value.rounded(8);
    let small_degree = degree % 16 + 1;
    if base.is_finite() && !base.is_zero() && is_tame(&base) {
        let power = base.power_by_integer(i64::from(small_degree), 8 * small_degree);
        let expected = if small_degree % 2 == 0 {
            base.absolute(8)
        } else {
            base.clone()
        };
        assert_eq!(
            bits(&power.root(small_degree, p)),
            bits(&expected.rounded(p)),
            "{case}: the root of degree {small_degree} of {power:?}, {base:?} to that power"
        );
    }
}

/// Which rounding to an integer.
#[derive(Debug, Clone, Copy)]
enum Integral {
    Floor,
    Ceiling,
    Nearest,
    Truncation,
}

impl Integral {
    /// The rounding of a float, to the nearest of `precision` bits.
    fn of(self, value: &Float, precision: u32) -> Float {
        match self {
            Self::Floor => value.floor(precision),
            Self::Ceiling => value.ceiling(precision),
            Self::Nearest => value.nearest_integer(precision),
            Self::Truncation => value.truncation(precision),
        }
    }
}

/// REQ-NUM-1: a rounding to an integer (`mpfr_rint_floor` and its kin),
/// which rounds the exact integer once to the precision. Of the operand's
/// sign, zeros and infinities as they are (IEEE 754's roundToIntegral,
/// MPFR's manual); at the value's own precision the integer is exact --
/// one with no more bits than the value -- and in its order to the value:
/// the floor and the ceiling the integers about it, the truncation the
/// one toward zero, the nearest within a half and a half away from zero;
/// at the run's precision that integer rounded once, so an integer or an
/// infinity where it passes the greatest float.
fn check_integral(value: &Float, kind: Integral, case: &Case) {
    let p = case.precision;
    let found = kind.of(value, p);
    check_result(&found, &[value], case);
    let said = format!("{case}: {kind:?} of {value:?} is {found:?}");
    if value.is_nan() {
        assert!(found.is_nan(), "{said}");
        return;
    }
    assert_eq!(
        found.is_sign_negative(),
        value.is_sign_negative(),
        "{said}, not of its sign"
    );
    if value.is_zero() || !value.is_finite() {
        assert_eq!(bits(&found), bits(&value.rounded(p)), "{said}");
        return;
    }
    let own = value.precision();
    let exact = kind.of(value, own);
    assert!(exact.is_integer(), "{said}: {exact:?} at {own} bits");
    assert_eq!(
        bits(&found),
        bits(&exact.rounded(p)),
        "{said}, not {exact:?} rounded once"
    );
    assert!(
        found.is_integer() || !found.is_finite(),
        "{said}, no integer"
    );
    if value.is_integer() {
        assert!(exact == *value, "{said}: {exact:?} at {own} bits");
        return;
    }
    // No integer: its exponent is below its precision, so the integers
    // about it and their differences are exact at two bits more.
    let one = Float::from(1u32);
    let below = value.floor(own);
    let above = value.ceiling(own);
    assert!(
        below < *value && *value < above && above == below.sum(&one, own + 2),
        "{case}: {value:?} lies not between {below:?} and {above:?}"
    );
    match kind {
        Integral::Floor => assert!(exact == below, "{said}"),
        Integral::Ceiling => assert!(exact == above, "{said}"),
        Integral::Truncation => {
            let toward_zero = if value.sign() == Some(Ordering::Less) {
                above
            } else {
                below
            };
            assert!(exact == toward_zero, "{said}");
        }
        Integral::Nearest => {
            let half = Float::power_of_two(1, -1);
            let distance = value.difference(&exact, own + 2).absolute(own + 2);
            assert!(distance <= half, "{said}, more than a half away");
            if distance == half {
                assert!(
                    exact.absolute(own) > value.absolute(own),
                    "{said}, a half toward zero"
                );
            }
        }
    }
}

/// REQ-NUM-1: `to_integer` is the integer nearest to a finite float, a
/// half to the even one, none of an infinity or NaN; of a float beyond
/// `2^INTEGER_EXPONENT`, whose integer takes as many bits as its exponent,
/// it is not asked.
fn check_to_integer(value: &Float, case: &Case) {
    if !value.is_finite() {
        assert!(
            value.to_integer().is_none(),
            "{case}: {value:?} has an integer"
        );
        return;
    }
    if value
        .exponent()
        .is_some_and(|exponent| exponent > INTEGER_EXPONENT)
    {
        return;
    }
    let Some(found) = value.to_integer() else {
        panic!("{case}: {value:?} has no integer");
    };
    let exact = exact_float(&found);
    assert_eq!(
        exact.to_integer().as_ref(),
        Some(&found),
        "{case}: {found} is not exact at its bits"
    );
    // Both are exact at the wider of their precisions and two bits more.
    let width = value.precision().max(exact.precision()) + 2;
    let distance = value.difference(&exact, width).absolute(width);
    let half = Float::power_of_two(1, -1);
    let said = format!("{case}: the integer of {value:?} is {found}");
    assert!(distance <= half, "{said}, more than a half away");
    let even = (&found % &Integer::from(2)).is_zero();
    if distance == half {
        assert!(even, "{said}, a half to the odd one");
    } else {
        let nearest = value.nearest_integer(value.precision()).to_integer();
        assert_eq!(nearest.as_ref(), Some(&found), "{said}, not the nearest");
    }
}

/// A binary interchange format of IEEE 754 a float is narrowed to.
struct Interchange {
    /// Its precision, in bits.
    precision: u32,
    /// The exponent, as MPFR counts it, of its least normal number.
    least_normal_exponent: i64,
    /// The exponent, as MPFR counts it, of its greatest finite number.
    greatest_exponent: i64,
    /// The power of two that is its least subnormal number.
    least_subnormal: i64,
}

/// binary64, `f64`.
const DOUBLE: Interchange = Interchange {
    precision: 53,
    least_normal_exponent: -1021,
    greatest_exponent: 1024,
    least_subnormal: -1074,
};

/// binary32, `f32`.
const SINGLE: Interchange = Interchange {
    precision: 24,
    least_normal_exponent: -125,
    greatest_exponent: 128,
    least_subnormal: -149,
};

/// REQ-NUM-1: a float narrowed to an interchange format (`mpfr_get_d`,
/// `mpfr_get_flt`) is its nearest number there, ties to even, and of its
/// sign: NaN of NaN; where the float rounded to the format's precision is
/// within its normal numbers, that rounding; past its greatest, an
/// infinity; below its normal numbers, within half the least subnormal.
fn check_narrowed(value: &Float, narrowed: &Float, format: &Interchange, case: &Case) {
    let said = format!(
        "{case}: {value:?} narrowed to {} bits is {narrowed:?}",
        format.precision
    );
    if value.is_nan() {
        assert!(narrowed.is_nan(), "{said}");
        return;
    }
    assert_eq!(
        narrowed.is_sign_negative(),
        value.is_sign_negative(),
        "{said}, not of its sign"
    );
    let rounded = value.rounded(format.precision);
    match rounded.exponent() {
        // A zero or an infinity, made by rounding too at the range's top.
        None => assert!(*narrowed == rounded, "{said}"),
        Some(exponent) if exponent > format.greatest_exponent => {
            assert!(is_infinity(narrowed, value.is_sign_negative()), "{said}");
        }
        Some(exponent) if exponent >= format.least_normal_exponent => {
            assert!(*narrowed == rounded, "{said}, not {rounded:?}");
        }
        Some(_) => {
            // Both ends are multiples of half the least subnormal below
            // the least normal number: exact at 64 bits.
            let half = Float::power_of_two(1, format.least_subnormal - 1);
            let lower = narrowed.difference(&half, 64);
            let upper = narrowed.sum(&half, 64);
            assert!(
                lower <= *value && *value <= upper,
                "{said}, more than half the least subnormal away"
            );
        }
    }
}

/// REQ-NUM-1: `floor_to_u32` is the floor saturated to `u32`: zero below
/// one, `u32::MAX` from it up, none of NaN.
fn check_floor_to_u32(value: &Float, case: &Case) {
    let found = value.floor_to_u32();
    let expected = if value.is_nan() {
        None
    } else if *value < Float::from(1u32) {
        Some(0)
    } else if *value >= Float::from(u32::MAX) {
        Some(u32::MAX)
    } else {
        // Below 2^32: the floor is exact at 64 bits.
        value
            .floor(64)
            .to_integer()
            .and_then(|integer| integer.to_u32())
    };
    assert_eq!(found, expected, "{case}: the floor of {value:?} as a u32");
}

/// The float of an integer, exact: at its own bits, at least one.
fn exact_float(value: &Integer) -> Float {
    let width = u32::try_from(value.significant_bits())
        .unwrap_or(u32::MAX)
        .max(1);
    Float::with_integer(width, value)
}

/// REQ-NUM-1: `with_integer` is the exact integer rounded once.
fn check_with_integer(value: &Integer, case: &Case) {
    let p = case.precision;
    let found = Float::with_integer(p, value);
    check_result(&found, &[], case);
    let exact = exact_float(value);
    assert_eq!(
        exact.to_integer().as_ref(),
        Some(value),
        "{case}: {value} is not exact at its bits"
    );
    assert_eq!(
        bits(&found),
        bits(&exact.rounded(p)),
        "{case}: {value} to {p} bits"
    );
}

/// REQ-NUM-1: `with_rational` is the exact fraction rounded once: the
/// quotient of its exact numerator and denominator.
fn check_with_rational(value: &Rational, case: &Case) {
    let p = case.precision;
    let found = Float::with_rational(p, value);
    check_result(&found, &[], case);
    let quotient = exact_float(value.numerator()).quotient(&exact_float(value.denominator()), p);
    assert_eq!(bits(&found), bits(&quotient), "{case}: {value} to {p} bits");
}

/// REQ-NUM-1: Ziv's test (`mpfr_can_round`). Never of zero, an infinity or
/// NaN; never of an error of a unit of the last place at the precision or
/// more, as the interval it allows then holds a point halfway between two
/// floats of the precision; and where it decides, both ends of the
/// interval round as the approximation does. MPFR's test assumes an
/// unbounded exponent range, so the ends are taken only away from the
/// range's edges, and exact at the precision of the approximation or of
/// the error, whichever is wider, and two bits more.
fn check_decides_rounding(value: &Float, choice: i64, case: &Case) {
    let p = case.precision;
    let precision = i64::from(p);
    let errors = [
        choice,
        precision,
        precision + 1 + choice.rem_euclid(256),
        precision + 64,
    ];
    for error in errors {
        let decided = value.decides_rounding(error, p);
        let said = format!("{case}: {value:?} within 2^(EXP - {error}) decides {p} bits");
        let Some(exponent) = value.exponent() else {
            assert!(!decided, "{said}");
            continue;
        };
        if error <= precision {
            assert!(!decided, "{said}");
            continue;
        }
        if !decided {
            continue;
        }
        let Some(far) = exponent.checked_sub(error) else {
            continue;
        };
        let width = i64::from(value.precision()).max(error).saturating_add(2);
        let Ok(width) = u32::try_from(width) else {
            continue;
        };
        if far <= EXPONENT_MIN + 1 || exponent >= EXPONENT_MAX - 1 || width > 1 << 14 {
            continue;
        }
        let bound = Float::power_of_two(1, far);
        let rounded = bits(&value.rounded(p));
        for end in [value.difference(&bound, width), value.sum(&bound, width)] {
            assert_eq!(
                bits(&end.rounded(p)),
                rounded,
                "{said}, but {end:?} rounds otherwise"
            );
        }
    }
    // A float of the precision, held at more bits, within far less than a
    // unit of its last place: every value so near rounds to it.
    let exact = value.rounded(p).rounded(p + 128);
    if exact.exponent().is_some() {
        assert!(
            exact.decides_rounding(precision + 64, p),
            "{case}: {exact:?} within 2^(EXP - {}) does not decide {p} bits",
            precision + 64
        );
    }
}

/// Whether every part of the complex numbers is finite.
fn all_finite(values: &[&Complex]) -> bool {
    values
        .iter()
        .all(|value| value.real().is_finite() && value.imaginary().is_finite())
}

/// Whether a complex number has a part other than zero.
fn is_nonzero(value: &Complex) -> bool {
    !value.real().is_zero() || !value.imaginary().is_zero()
}

/// REQ-NUM-1: two complex numbers each part of which is the same number
/// correctly rounded, so equal; the sign of a zero part is not compared,
/// as MPC's computation of the two need not make it alike.
fn check_same_value(left: &Complex, right: &Complex, relation: &str, case: &Case) {
    for (one, other) in [
        (left.real(), right.real()),
        (left.imaginary(), right.imaginary()),
    ] {
        assert!(
            one == other || (one.is_nan() && other.is_nan()),
            "{case}: {relation}: {left:?} against {right:?}"
        );
    }
}

/// How a complex function treats `-z`.
#[derive(Debug, Clone, Copy)]
enum Parity {
    /// `f(-z) = f(z)`.
    Even,
    /// `f(-z) = -f(z)`.
    Odd,
    /// Neither.
    Neither,
}

/// REQ-NUM-1: a complex function of `z`, held to C99's Annex G (G.6):
/// `f(conj z) = conj f(z)`, and `f(-z)` is `f(z)` or `-f(z)` by its
/// parity -- each part correctly rounded of the same number, so equal. Of
/// finite parts only: at an infinite or NaN part MPC recovers the special
/// values by Annex G's rules of its own, not by the symmetries. A branch
/// cut is no exception: its side is the sign of a zero part, which the
/// conjugate and the negation carry.
fn check_complex_function(
    z: &Complex,
    function: fn(&Complex, u32) -> Complex,
    parity: Parity,
    case: &Case,
) -> Complex {
    let p = case.precision;
    let value = function(z, p);
    check_complex(&value, p, case);
    if !all_finite(&[z]) {
        return value;
    }
    let own = z.precision();
    let conjugated = function(&z.conjugate(own), p);
    check_same_value(
        &conjugated,
        &value.conjugate(p),
        "f(conj z) = conj f(z)",
        case,
    );
    match parity {
        Parity::Even => {
            let negated = function(&z.negation(own), p);
            check_same_value(&negated, &value, "f(-z) = f(z)", case);
        }
        Parity::Odd => {
            let negated = function(&z.negation(own), p);
            check_same_value(&negated, &value.negation(p), "f(-z) = -f(z)", case);
        }
        Parity::Neither => {}
    }
    value
}

/// REQ-NUM-1: a part of a value within `[-bound, bound]`, the bound
/// rounded to the run's precision as the part is, so that the order holds
/// of the rounded values too; NaN is not compared.
fn check_within(part: &Float, bound: &Float, what: &str, case: &Case) {
    if part.is_nan() {
        return;
    }
    let lower = -bound.clone();
    assert!(
        lower <= *part && *part <= *bound,
        "{case}: {what} {part:?} is beyond {bound:?}"
    );
}

/// REQ-NUM-1: the inverse functions' values within Annex G's strips
/// (G.6.1, G.6.2): the real part of `asin` and `atan` within
/// `[-pi/2, pi/2]`, of `acos` within `[0, pi]`; the imaginary part of
/// `asinh` and `atanh` within `[-pi/2, pi/2]`, of `acosh` within
/// `[-pi, pi]` and its real part not below zero.
fn check_strip(value: &Complex, operation: Operation, case: &Case) {
    let pi = Float::pi(case.precision);
    let half_pi = pi.scaled_by_power_of_two(-1, case.precision);
    let zero = Float::new(1);
    match operation {
        Operation::ComplexInverseSine | Operation::ComplexInverseTangent => {
            check_within(value.real(), &half_pi, "the real part", case);
        }
        Operation::ComplexInverseCosine => {
            check_within(value.real(), &pi, "the real part", case);
            assert!(
                value.real().is_nan() || *value.real() >= zero,
                "{case}: acos is {value:?}"
            );
        }
        Operation::ComplexInverseHyperbolicSine | Operation::ComplexInverseHyperbolicTangent => {
            check_within(value.imaginary(), &half_pi, "the imaginary part", case);
        }
        Operation::ComplexInverseHyperbolicCosine => {
            check_within(value.imaginary(), &pi, "the imaginary part", case);
            assert!(
                value.real().is_nan() || *value.real() >= zero,
                "{case}: acosh is {value:?}"
            );
        }
        _ => {}
    }
}

/// REQ-NUM-1: a modulus is not below the modulus of either part, as
/// rounding keeps the order; the conjugate's and the negation's are the
/// same to the bit; the argument lies within `[-pi, pi]` and is odd in the
/// imaginary part, as `atan2` is (C99 F.9.1.4), every sign of zero and
/// every infinity included.
fn check_measures(z: &Complex, modulus: &Float, argument: &Float, case: &Case) {
    let p = case.precision;
    let own = z.precision();
    for part in [z.real(), z.imaginary()] {
        let absolute = part.absolute(p);
        if modulus.partial_cmp(&absolute).is_some() {
            assert!(
                *modulus >= absolute,
                "{case}: |{z:?}| = {modulus:?} is below |{part:?}|"
            );
        }
    }
    for other in [z.conjugate(own), z.negation(own)] {
        assert_eq!(
            bits(&other.absolute(p)),
            bits(modulus),
            "{case}: |{other:?}| against |{z:?}|"
        );
    }
    check_within(argument, &Float::pi(p), "the argument", case);
    assert_eq!(
        bits(&z.conjugate(own).argument(p)),
        bits(&-argument.clone()),
        "{case}: the argument of the conjugate of {z:?}"
    );
}

/// REQ-NUM-1: the reciprocal of a finite complex number other than zero is
/// odd and of the conjugate the conjugate; of a real number, `x + 0i`, the
/// float's reciprocal and a zero imaginary part -- MPC divides by a real
/// divisor part by part.
fn check_complex_reciprocal(z: &Complex, case: &Case) {
    let p = case.precision;
    let value = z.reciprocal(p);
    check_complex(&value, p, case);
    if !all_finite(&[z]) || !is_nonzero(z) {
        return;
    }
    let own = z.precision();
    check_same_value(
        &z.negation(own).reciprocal(p),
        &value.negation(p),
        "1 / (-z) = -(1 / z)",
        case,
    );
    check_same_value(
        &z.conjugate(own).reciprocal(p),
        &value.conjugate(p),
        "1 / conj z = conj (1 / z)",
        case,
    );
    if z.imaginary().is_zero() {
        let real = z.real().reciprocal(p);
        assert!(
            *value.real() == real && value.imaginary().is_zero(),
            "{case}: 1 / {z:?} is {value:?}, not {real:?}"
        );
    }
}

/// The complex number of a real one, `x + 0i`, exactly.
fn real_complex(value: &Float) -> Complex {
    Complex::from_real(value.clone())
}

/// REQ-NUM-1: whether the crate may leave `z^w` unanswered, where MPC
/// misrounds (decision 0131's amendment of 2027-01-01): a base with both
/// parts finite and other than zero, and an exponent with both parts finite
/// that is no integer, with a part of at least `2^18` in magnitude.
fn may_be_unanswered(z: &Complex, real: &Float, imaginary: &Float) -> bool {
    let regular = |part: &Float| part.is_finite() && !part.is_zero();
    let large = |part: &Float| part.exponent().is_some_and(|exponent| exponent > 18);
    regular(z.real())
        && regular(z.imaginary())
        && real.is_finite()
        && imaginary.is_finite()
        && !(imaginary.is_zero() && real.is_integer())
        && (large(real) || large(imaginary))
}

/// A power by an integer, which the crate always answers.
fn answered(value: Option<Complex>, what: &str, case: &Case) -> Complex {
    value.unwrap_or_else(|| panic!("{case}: {what} unanswered"))
}

/// REQ-NUM-1: `z^w`, the principal value. Of a finite `z` other than zero
/// -- `0^w` is the one point MPC's power treats by its own rule, as Annex G
/// leaves `cpow`'s special values open -- and a finite `w`: `z^1` is `z`
/// rounded, `z^2` is `z z`, each part correctly rounded of the same
/// number, and `z^(c + 0i)` is `z^c` of the real power, or both
/// unanswered. A power is left unanswered only where MPC misrounds.
fn check_complex_power(z: &Complex, w: &Complex, c: &Float, case: &Case) {
    let p = case.precision;
    let Some(value) = z.power(w, p) else {
        assert!(
            may_be_unanswered(z, w.real(), w.imaginary()),
            "{case}: {z:?}^{w:?} unanswered"
        );
        return;
    };
    check_complex(&value, p, case);
    if !all_finite(&[z, w]) || !is_nonzero(z) || !c.is_finite() {
        return;
    }
    let rounded = Complex::with_rounded_parts(p, z.real(), z.imaginary());
    check_same_value(
        &answered(z.power(&real_complex(&Float::from(1u32)), p), "z^1", case),
        &rounded,
        "z^1 = z",
        case,
    );
    check_same_value(
        &answered(z.power(&real_complex(&Float::from(2u32)), p), "z^2", case),
        &z.product(z, p),
        "z^2 = z z",
        case,
    );
    match (z.power(&real_complex(c), p), z.power_by_real(c, p)) {
        (Some(complex), Some(real)) => check_same_value(&complex, &real, "z^(c + 0i) = z^c", case),
        (None, None) => {}
        (complex, real) => panic!("{case}: z^(c + 0i) {complex:?} against z^c {real:?}"),
    }
}

/// REQ-NUM-1: `z^x` of a real `x`. Of a finite `z` other than zero and a
/// finite `x`: `(conj z)^x = conj(z^x)`, the side of the negative real
/// axis being the sign of the zero imaginary part; `z^1` is `z` rounded,
/// `z^2` is `z z`, and `z^n` of an integer `n` up to 128 the integer
/// power -- each part correctly rounded of the same number. A power is left
/// unanswered only where MPC misrounds, and then of `conj z` too.
fn check_complex_power_by_real(z: &Complex, x: &Float, integer: i64, case: &Case) {
    let p = case.precision;
    let zero = Float::new(1);
    let own = z.precision();
    let Some(value) = z.power_by_real(x, p) else {
        assert!(
            may_be_unanswered(z, x, &zero),
            "{case}: {z:?}^{x:?} unanswered"
        );
        assert!(
            z.conjugate(own).power_by_real(x, p).is_none(),
            "{case}: (conj z)^x answered where z^x is not"
        );
        return;
    };
    check_complex(&value, p, case);
    if !all_finite(&[z]) || !is_nonzero(z) || !x.is_finite() {
        return;
    }
    check_same_value(
        &answered(z.conjugate(own).power_by_real(x, p), "(conj z)^x", case),
        &value.conjugate(p),
        "(conj z)^x = conj z^x",
        case,
    );
    let rounded = Complex::with_rounded_parts(p, z.real(), z.imaginary());
    check_same_value(
        &answered(z.power_by_real(&Float::from(1u32), p), "z^1", case),
        &rounded,
        "z^1 = z",
        case,
    );
    check_same_value(
        &answered(z.power_by_real(&Float::from(2u32), p), "z^2", case),
        &z.product(z, p),
        "z^2 = z z",
        case,
    );
    let n = integer % 129;
    check_same_value(
        &answered(z.power_by_real(&Float::from(n), p), "z^n", case),
        &z.power_by_integer(n, p),
        "z^n of a real n and of an integer",
        case,
    );
}

/// The integer an operand stands for in the operations of integers: the
/// nearest to it, where it is finite and within `2^INTEGER_EXPONENT`;
/// `fallback` where it is not.
fn integer_of(value: &Float, fallback: i64) -> Integer {
    let within = value.is_finite()
        && value
            .exponent()
            .is_none_or(|exponent| exponent <= INTEGER_EXPONENT);
    if within {
        value
            .to_integer()
            .unwrap_or_else(|| Integer::from(fallback))
    } else {
        Integer::from(fallback)
    }
}

/// The fraction of two integers, a denominator of zero taken as one.
fn fraction_of(numerator: &Integer, denominator: &Integer) -> Rational {
    if denominator.is_zero() {
        Rational::from(numerator)
    } else {
        Rational::fraction(numerator.clone(), denominator.clone())
    }
}

/// A small exponent, from 0 to 128.
fn small_exponent(choice: i64) -> u32 {
    u32::try_from(choice.unsigned_abs() % 129).unwrap_or(0)
}

/// The least exponent whose power of a number of `bits` bits the crate
/// refuses: it refuses where `bits * exponent > Integer::MOST_BITS`.
fn least_refused_exponent(bits: u64) -> u32 {
    Integer::MOST_BITS
        .checked_div(bits)
        .and_then(|most| u32::try_from(most + 1).ok())
        .unwrap_or(u32::MAX)
}

/// REQ-NUM-2: the operators of integers, as the primitive integers': sum
/// and product commute, a difference undoes a sum, the order is the
/// difference's sign; and of a divisor other than zero -- a zero one
/// panics by design and is never asked -- `/` truncates toward zero, so
/// that `(a / b) b + a % b = a`, the remainder is zero or of the
/// dividend's sign and below the divisor, and `(-a) / b = -(a / b)`.
fn check_integer_arithmetic(left: &Integer, right: &Integer, case: &Case) {
    let said = format!("{case}: {left} and {right}");
    let sum = left + right;
    assert_eq!(sum, right + left, "{said}: the sum");
    assert_eq!(&sum - right, *left, "{said}: the sum less the right");
    assert_eq!(left * right, right * left, "{said}: the product");
    // The same integer on both sides: one GMP object read twice.
    let same = left;
    assert!((left - same).is_zero(), "{said}: the left less itself");
    assert_eq!(left.cmp(right), (left - right).sign(), "{said}: the order");
    for (dividend, divisor) in [(left, right), (right, left)] {
        if divisor.is_zero() {
            continue;
        }
        let quotient = dividend / divisor;
        let remainder = dividend % divisor;
        let said = format!("{case}: {dividend} / {divisor} is {quotient} and % {remainder}");
        assert_eq!(&(&quotient * divisor) + &remainder, *dividend, "{said}");
        assert!(
            remainder.is_zero() || remainder.sign() == dividend.sign(),
            "{said}: the remainder's sign"
        );
        assert!(
            remainder.clone().absolute() < divisor.clone().absolute(),
            "{said}: the remainder's size"
        );
        assert_eq!(
            &(-dividend) / divisor,
            -&quotient,
            "{said}: the negated dividend's quotient"
        );
    }
}

/// REQ-NUM-2: `&`, `|` and `^` of integers as two's complement of infinite
/// width, as GMP's `mpz_and`, `mpz_ior` and `mpz_xor` take a negative
/// one: `(a & b) + (a | b) = a + b`, `a ^ b = (a | b) - (a & b)`,
/// `(a ^ b) ^ b = a`, and De Morgan's law with `!x = -x - 1`.
fn check_integer_bits(left: &Integer, right: &Integer, case: &Case) {
    let said = format!("{case}: {left} and {right}");
    let and = left & right;
    let or = left | right;
    let exclusive = left ^ right;
    assert_eq!(&and + &or, left + right, "{said}: & and |");
    assert_eq!(&or - &and, exclusive, "{said}: ^");
    assert_eq!(&exclusive ^ right, *left, "{said}: ^ twice");
    // The same integer on both sides: one GMP object read twice.
    let same = left;
    assert!((left ^ same).is_zero(), "{said}: the left ^ itself");
    assert_eq!(left & same, *left, "{said}: the left & itself");
    let one = Integer::from(1);
    let not = |value: &Integer| -value - &one;
    assert_eq!(
        not(&and),
        &not(left) | &not(right),
        "{said}: De Morgan's law"
    );
}

/// REQ-NUM-2: negation and magnitude: `-(-a) = a`, `a + (-a) = 0`, `|a|`
/// is `a` or `-a` and not below zero, and `|a|` lies within
/// `[2^(bits - 1), 2^bits)` of its significant bits, none of zero.
fn check_integer_magnitude(value: &Integer, case: &Case) {
    let said = format!("{case}: {value}");
    let negated = -value;
    assert_eq!(-&negated, *value, "{said} negated twice");
    assert!((&negated + value).is_zero(), "{said} and its negation");
    let absolute = value.clone().absolute();
    assert!(
        !absolute.is_negative() && (absolute == *value || absolute == negated),
        "{said}: |a| is {absolute}"
    );
    let width = value.significant_bits();
    assert_eq!(width, negated.significant_bits(), "{said}: the bits of -a");
    assert_eq!(width == 0, value.is_zero(), "{said}: {width} bits");
    if let Ok(top) = u32::try_from(width)
        && top > 0
    {
        assert!(
            Integer::power_of_two(top - 1) <= absolute && absolute < Integer::power_of_two(top),
            "{said}: {width} bits"
        );
    }
}

/// REQ-NUM-2: `to_i64`, `to_u64` and `to_u32` are present exactly where
/// the value lies within the type, and then the value.
fn check_integer_conversions(value: &Integer, case: &Case) {
    let said = format!("{case}: {value}");
    let fits_signed = *value >= i64::MIN && *value <= i64::MAX;
    let width = value.significant_bits();
    let fits_unsigned = !value.is_negative() && width <= 64;
    let fits_word = !value.is_negative() && width <= 32;
    assert_eq!(value.to_i64().is_some(), fits_signed, "{said} as i64");
    assert_eq!(value.to_u64().is_some(), fits_unsigned, "{said} as u64");
    assert_eq!(value.to_u32().is_some(), fits_word, "{said} as u32");
    if let Some(signed) = value.to_i64() {
        assert_eq!(Integer::from(signed), *value, "{said} as i64");
    }
    if let Some(unsigned) = value.to_u64() {
        assert_eq!(Integer::from(unsigned), *value, "{said} as u64");
    }
    if let Some(word) = value.to_u32() {
        assert_eq!(Integer::from(word), *value, "{said} as u32");
    }
}

/// REQ-NUM-2: an integer's text in a radix: lowercase digits of the radix
/// after a `-` exactly where it is negative, no leading zero but zero's,
/// read back to the integer -- in capitals too, and after a `+` -- and in
/// radix ten its `Display`.
fn check_integer_text(value: &Integer, radix: u32, case: &Case) {
    let written = value.to_string_radix(radix);
    let said = format!("{case}: {value} in radix {radix} is {written}");
    assert_eq!(
        Integer::read(&written, radix).as_ref(),
        Ok(value),
        "{said}, read back"
    );
    let digits = written.strip_prefix('-').unwrap_or(&written);
    assert_eq!(written.len() > digits.len(), value.is_negative(), "{said}");
    assert!(
        !digits.is_empty()
            && (digits == "0" || !digits.starts_with('0'))
            && digits
                .chars()
                .all(|digit| digit.is_digit(radix) && !digit.is_ascii_uppercase()),
        "{said}"
    );
    assert_eq!(
        Integer::read(&written.to_ascii_uppercase(), radix).as_ref(),
        Ok(value),
        "{said}, read back in capitals"
    );
    if !value.is_negative() {
        assert_eq!(
            Integer::read(&format!("+{written}"), radix).as_ref(),
            Ok(value),
            "{said}, read back after a +"
        );
    }
    assert_eq!(value.to_string(), value.to_string_radix(10), "{said}");
}

/// REQ-NUM-2, REQ-NUM-5: `x^e` of an integer. Of a base of two bits or
/// more, refused at the least exponent past `Integer::MOST_BITS` and at
/// the greatest; of a small exponent whose result stays within
/// `SMALL_RESULT_BITS`, `x^0 = 1`, `x^e = x^(e - 1) x`, the product of `e`
/// factors for `e` up to 16, negative exactly of a negative base and an
/// odd exponent, and within `e` times the base's bits.
fn check_integer_power(base: &Integer, choice: i64, case: &Case) {
    let width = base.significant_bits();
    if width >= 2 {
        for exponent in [least_refused_exponent(width), u32::MAX] {
            assert!(
                base.power(exponent).is_none(),
                "{case}: {base}^{exponent} is not refused"
            );
        }
    }
    let exponent = small_exponent(choice);
    if width.saturating_mul(u64::from(exponent)) > SMALL_RESULT_BITS {
        return;
    }
    let said = format!("{case}: {base}^{exponent}");
    let Some(power) = base.power(exponent) else {
        panic!("{said} is refused");
    };
    match exponent.checked_sub(1) {
        None => assert_eq!(power, 1_i64, "{said}"),
        Some(lower) => {
            let Some(lower_power) = base.power(lower) else {
                panic!("{case}: {base}^{lower} is refused");
            };
            assert_eq!(power, &lower_power * base, "{said}");
        }
    }
    if exponent <= 16 {
        let mut product = Integer::from(1);
        for _ in 0..exponent {
            product = product * base;
        }
        assert_eq!(power, product, "{said}, the product of its factors");
    }
    assert_eq!(
        power.is_negative(),
        base.is_negative() && exponent % 2 == 1,
        "{said}: its sign"
    );
    assert!(
        power.significant_bits() <= (width * u64::from(exponent)).max(1),
        "{said}: its bits"
    );
}

/// REQ-NUM-2, REQ-NUM-5: `b^e` of two naturals: of a base of two bits or
/// more, refused at the least exponent past `Integer::MOST_BITS` and at
/// the greatest; within `SMALL_RESULT_BITS`, the integer power of the
/// base made an integer -- two functions of GMP's.
fn check_natural_power(base_choice: i64, exponent_choice: i64, case: &Case) {
    let base = u32::try_from(base_choice.unsigned_abs() % (1 << 32)).unwrap_or(0);
    let width = u64::from(u32::BITS - base.leading_zeros());
    if width >= 2 {
        for exponent in [least_refused_exponent(width), u32::MAX] {
            assert!(
                Integer::natural_power(base, exponent).is_none(),
                "{case}: {base}^{exponent} is not refused"
            );
        }
    }
    let exponent = small_exponent(exponent_choice);
    if width.saturating_mul(u64::from(exponent)) > SMALL_RESULT_BITS {
        return;
    }
    assert_eq!(
        Integer::natural_power(base, exponent),
        Integer::from(base).power(exponent),
        "{case}: {base}^{exponent}"
    );
}

/// REQ-NUM-2, REQ-NUM-5: binomial coefficients, as GMP extends them to a
/// negative `n` -- the polynomial `n (n - 1) ... (n - k + 1) / k!`. Refused
/// past `Integer::MOST_BITS` for a negative `n` and the greatest `k`; zero
/// for `0 <= n < k` however large `k`; `C(n, k) = C(n, n - k)` for a small
/// `n`; and within `SMALL_RESULT_BITS`, `C(n, 0) = 1`, `C(n, 1) = n` and
/// Pascal's rule `C(n, k) = C(n - 1, k - 1) + C(n - 1, k)`.
fn check_binomial(total: &Integer, choice: i64, case: &Case) {
    let negative = -(total.clone().absolute()) - Integer::from(1);
    assert!(
        negative.binomial(u32::MAX).is_none(),
        "{case}: C({negative}, {}) is not refused",
        u32::MAX
    );
    let small = u32::try_from(choice.unsigned_abs() % 257).unwrap_or(0);
    let natural = Integer::from(small);
    for chosen in [small + 1, u32::MAX] {
        assert_eq!(
            natural.binomial(chosen),
            Some(Integer::new()),
            "{case}: C({small}, {chosen})"
        );
    }
    let below = u32::try_from(choice.unsigned_abs() / 257 % u64::from(small + 1)).unwrap_or(0);
    assert_eq!(
        natural.binomial(below),
        natural.binomial(small - below),
        "{case}: C({small}, {below}) against C({small}, {})",
        small - below
    );
    let chosen = small_exponent(choice) % 65;
    let reach = total.clone().absolute() + Integer::from(chosen + 1);
    if reach
        .significant_bits()
        .saturating_mul(u64::from(chosen.max(1)))
        > SMALL_RESULT_BITS
    {
        return;
    }
    let said = format!("{case}: C({total}, {chosen})");
    let Some(coefficient) = total.binomial(chosen) else {
        panic!("{said} is refused");
    };
    assert_eq!(
        total.binomial(0),
        Some(Integer::from(1)),
        "{case}: C({total}, 0)"
    );
    assert_eq!(
        total.binomial(1).as_ref(),
        Some(total),
        "{case}: C({total}, 1)"
    );
    if let Some(lower) = chosen.checked_sub(1) {
        let previous = total - &Integer::from(1);
        let sum = previous
            .binomial(lower)
            .zip(previous.binomial(chosen))
            .map(|(left, right)| left + right);
        assert_eq!(Some(coefficient), sum, "{said}, Pascal's rule");
    }
}

/// REQ-NUM-2, REQ-NUM-5: `n!` for `n` up to 2048 -- `0! = 1` and
/// `n! = n (n - 1)!` -- and refused from `2^28` on, where `n` times its
/// bits passes `Integer::MOST_BITS`, never asked between.
fn check_factorial(choice: i64, case: &Case) {
    let value = u32::try_from(choice.unsigned_abs() % 2049).unwrap_or(0);
    let said = format!("{case}: {value}!");
    let Some(found) = Integer::factorial(value) else {
        panic!("{said} is refused");
    };
    match value.checked_sub(1) {
        None => assert_eq!(found, 1_i64, "{said}"),
        Some(lower) => {
            let expected = Integer::factorial(lower).map(|lower| lower * Integer::from(value));
            assert_eq!(Some(found), expected, "{said}");
        }
    }
    for refused in [(1 << 28) | value, u32::MAX] {
        assert!(
            Integer::factorial(refused).is_none(),
            "{case}: {refused}! is not refused"
        );
    }
}

/// REQ-NUM-2: `2^k` for `k` below `2^16`: `k + 1` bits, the natural power
/// of two, `k` factors of two and one, and `2^k 2^l = 2^(k + l)`.
fn check_integer_power_of_two(choice: i64, other: i64, case: &Case) {
    let width = u32::try_from(choice.unsigned_abs() % (1 << 16)).unwrap_or(0);
    let other = u32::try_from(other.unsigned_abs() % (1 << 16)).unwrap_or(0);
    let said = format!("{case}: 2^{width}");
    let power = Integer::power_of_two(width);
    assert_eq!(power.significant_bits(), u64::from(width) + 1, "{said}");
    assert_eq!(
        Integer::natural_power(2, width).as_ref(),
        Some(&power),
        "{said}"
    );
    let mut rest = power.clone();
    let count = rest.remove_factor(&Integer::from(2));
    assert!(
        count == u64::from(width) && rest == 1_i64,
        "{said}: its factors"
    );
    assert_eq!(
        &power * &Integer::power_of_two(other),
        Integer::power_of_two(width + other),
        "{said} 2^{other}"
    );
}

/// REQ-NUM-2: the greatest common divisor `g` and the least common
/// multiple `l`: both not below zero and alike in either order, `g l` is
/// `|a b|`, `l` zero exactly where either is, `g` zero only of two zeros
/// and otherwise a divisor of both whose cofactors have no common divisor
/// but one, and `l` a multiple of both.
fn check_divisors(left: &Integer, right: &Integer, case: &Case) {
    let said = format!("{case}: {left} and {right}");
    let divisor = left.greatest_common_divisor(right);
    let multiple = left.least_common_multiple(right);
    assert_eq!(divisor, right.greatest_common_divisor(left), "{said}: gcd");
    assert_eq!(multiple, right.least_common_multiple(left), "{said}: lcm");
    assert!(
        !divisor.is_negative() && !multiple.is_negative(),
        "{said}: gcd {divisor} and lcm {multiple}"
    );
    assert_eq!(
        &divisor * &multiple,
        (left * right).absolute(),
        "{said}: gcd {divisor} times lcm {multiple}"
    );
    assert_eq!(
        multiple.is_zero(),
        left.is_zero() || right.is_zero(),
        "{said}: lcm {multiple}"
    );
    if divisor.is_zero() {
        assert!(left.is_zero() && right.is_zero(), "{said}: gcd 0");
        return;
    }
    assert!(
        (left % &divisor).is_zero() && (right % &divisor).is_zero(),
        "{said}: gcd {divisor} divides not"
    );
    assert_eq!(
        (left / &divisor).greatest_common_divisor(&(right / &divisor)),
        1_i64,
        "{said}: gcd {divisor} is not the greatest"
    );
    if !multiple.is_zero() {
        assert!(
            (&multiple % left).is_zero() && (&multiple % right).is_zero(),
            "{said}: lcm {multiple} is no multiple"
        );
    }
}

/// The residue of an integer modulo a magnitude other than zero, in
/// `[0, magnitude)`.
fn residue(value: Integer, magnitude: &Integer) -> Integer {
    let remainder = value % magnitude;
    if remainder.is_negative() {
        remainder + magnitude
    } else {
        remainder
    }
}

/// REQ-NUM-2: `x^e mod m`. None of a zero modulus. Of an exponent not
/// below zero, in `[0, |m|)`, `x^(e + 1) = x^e x` modulo `m`, and for `e`
/// up to 64 the product of `e` factors reduced. Of a negative exponent,
/// present exactly where `gcd(x, m) = 1` -- the inverse exists, zero in
/// the ring of `|m| = 1` (GMP's manual of `mpz_invert`) -- and then times
/// `x^|e|` one modulo `m`.
fn check_power_modulo(base: &Integer, exponent: &Integer, modulus: &Integer, case: &Case) {
    let said = format!("{case}: {base}^{exponent} mod {modulus}");
    let found = base.power_modulo(exponent, modulus);
    if modulus.is_zero() {
        assert!(found.is_none(), "{said} is {found:?}");
        return;
    }
    let magnitude = modulus.clone().absolute();
    let one = residue(Integer::from(1), &magnitude);
    if let Some(result) = &found {
        assert!(
            !result.is_negative() && *result < magnitude,
            "{said} is {result}"
        );
    }
    if exponent.is_negative() {
        let invertible = base.greatest_common_divisor(&magnitude) == 1_i64;
        assert_eq!(found.is_some(), invertible, "{said} is {found:?}");
        let Some(result) = found else {
            return;
        };
        let Some(forward) = base.power_modulo(&-exponent, modulus) else {
            panic!("{case}: {base}^{} mod {modulus} is none", -exponent);
        };
        assert_eq!(
            residue(&result * &forward, &magnitude),
            one,
            "{said} is {result}, no inverse of {forward}"
        );
        return;
    }
    let Some(result) = found else {
        panic!("{said} is none");
    };
    let next = base.power_modulo(&(exponent + &Integer::from(1)), modulus);
    assert_eq!(
        next,
        Some(residue(&result * base, &magnitude)),
        "{said} is {result}, and one power more"
    );
    if let Some(small) = exponent.to_u32()
        && small <= 64
    {
        let mut product = one;
        for _ in 0..small {
            product = residue(&product * base, &magnitude);
        }
        assert_eq!(result, product, "{said}, the product of its factors");
    }
}

/// Whether a natural is prime, by trial division.
fn is_prime(value: u64) -> bool {
    if value < 2 {
        return false;
    }
    let mut divisor = 2u64;
    while divisor.saturating_mul(divisor) <= value {
        if value.is_multiple_of(divisor) {
            return false;
        }
        divisor += 1;
    }
    true
}

/// REQ-NUM-2: GMP's primality test of a few rounds (`mpz_probab_prime_p`):
/// below `2^32` what trial division finds, as its Baillie-PSW test has no
/// pseudoprime below `2^64`; and a Mersenne prime below `2^128` prime, as
/// no round refuses a prime.
fn check_primality(choice: i64, rounds_choice: i64, case: &Case) {
    let rounds = u32::try_from(rounds_choice.unsigned_abs() % 8).unwrap_or(0) + 1;
    let value = choice.unsigned_abs() % (1 << 32);
    assert_eq!(
        Integer::from(value).is_probably_prime(rounds),
        is_prime(value),
        "{case}: {value} of {rounds} rounds"
    );
    let index = usize::try_from(rounds_choice.unsigned_abs() % 12).unwrap_or(0);
    let exponent = MERSENNE_EXPONENTS.get(index).copied().unwrap_or(2);
    let prime = Integer::power_of_two(exponent) - Integer::from(1);
    assert!(
        prime.is_probably_prime(rounds),
        "{case}: 2^{exponent} - 1 of {rounds} rounds"
    );
}

/// REQ-NUM-2: `remove_factor` of a factor other than zero -- zero panics by
/// design and is never asked: the rest times the factor to the count is
/// the value, and of a factor of two bits or more and a value other than
/// zero the rest has the factor no more.
fn check_remove_factor(value: &Integer, choice: i64, case: &Case) {
    let factor = Integer::from(if choice == 0 { 2 } else { choice });
    let mut rest = value.clone();
    let count = rest.remove_factor(&factor);
    let said = format!("{case}: {value} is {rest} times {factor}^{count}");
    let Ok(exponent) = u32::try_from(count) else {
        panic!("{said}: the count");
    };
    let power = factor.power(exponent);
    assert_eq!(
        power.map(|power| &rest * &power).as_ref(),
        Some(value),
        "{said}"
    );
    if factor.clone().absolute() > 1_i64 && !value.is_zero() {
        assert!(!(&rest % &factor).is_zero(), "{said}: a factor is left");
    }
}

/// REQ-NUM-2: a fraction in its lowest terms with a positive denominator.
fn check_canonical(fraction: &Rational, case: &Case) {
    let (numerator, denominator) = (fraction.numerator(), fraction.denominator());
    assert!(
        *denominator > 0_i64 && numerator.greatest_common_divisor(denominator) == 1_i64,
        "{case}: {numerator} over {denominator} is not in its lowest terms"
    );
}

/// REQ-NUM-2: `n / d` made a fraction is the same number in its lowest
/// terms: `n' d = n d'`, and zero exactly where `n` is; a denominator of
/// zero taken as one, as `fraction_of` takes it.
fn check_fraction(numerator: &Integer, denominator: &Integer, fraction: &Rational, case: &Case) {
    check_canonical(fraction, case);
    let one = Integer::from(1);
    let denominator = if denominator.is_zero() {
        &one
    } else {
        denominator
    };
    let said = format!("{case}: {numerator} / {denominator} is {fraction}");
    assert_eq!(
        fraction.numerator() * denominator,
        numerator * fraction.denominator(),
        "{said}"
    );
    assert_eq!(fraction.is_zero(), numerator.is_zero(), "{said}");
}

/// REQ-NUM-2: the four operators of fractions, each in lowest terms and
/// the number its numerators and denominators make: `a/b + c/d = (ad +
/// cb)/bd`, `a/b c/d = ac/bd`, `a/b / c/d = ad/bc`; a sum commutes and a
/// difference undoes it; `(x / y) y = x` for `y` other than zero -- a zero
/// divisor panics by design and is never asked; and `-(-x) = x`.
fn check_rational_arithmetic(left: &Rational, right: &Rational, case: &Case) {
    let said = format!("{case}: {left} and {right}");
    let (a, b) = (left.numerator(), left.denominator());
    let (c, d) = (right.numerator(), right.denominator());
    let sum = left + right;
    let difference = left - right;
    let product = left * right;
    for made in [&sum, &difference, &product] {
        check_canonical(made, case);
    }
    assert_eq!(
        sum,
        Rational::fraction(&(a * d) + &(c * b), b * d),
        "{said}: the sum"
    );
    assert_eq!(sum, right + left, "{said}: the sum");
    assert_eq!(&difference + right, *left, "{said}: the difference");
    assert_eq!(
        product,
        Rational::fraction(a * c, b * d),
        "{said}: the product"
    );
    assert_eq!(product, right * left, "{said}: the product");
    if !right.is_zero() {
        let quotient = left / right;
        check_canonical(&quotient, case);
        assert_eq!(&quotient * right, *left, "{said}: the quotient");
        assert_eq!(
            quotient,
            Rational::fraction(a * d, b * c),
            "{said}: the quotient"
        );
    }
    let negated = -left;
    assert_eq!(-&negated, *left, "{said}: negated twice");
    assert!((&negated + left).is_zero(), "{said}: the negation");
}

/// REQ-NUM-2: the reciprocal of a fraction other than zero -- that of zero
/// panics by design and is never asked: in lowest terms, of the same sign,
/// one divided by it, its product with it one, and its own reciprocal the
/// fraction.
fn check_rational_reciprocal(value: &Rational, case: &Case) {
    if value.is_zero() {
        return;
    }
    let said = format!("{case}: 1 / {value}");
    let reciprocal = value.clone().reciprocal();
    check_canonical(&reciprocal, case);
    let one = Rational::from(1);
    assert_eq!(reciprocal, &one / value, "{said}");
    assert_eq!(&reciprocal * value, one, "{said}");
    assert_eq!(
        reciprocal.numerator().sign(),
        value.numerator().sign(),
        "{said}"
    );
    assert_eq!(reciprocal.reciprocal(), *value, "{said}, twice");
}

/// REQ-NUM-2, REQ-NUM-5: `x^e` of a fraction. Where a part has two bits or
/// more, refused at the least exponent at which every such part passes
/// `Integer::MOST_BITS`, and at the greatest; within
/// `SMALL_RESULT_BITS`, in lowest terms, the powers of its parts,
/// `x^0 = 1` and `x^e = x^(e - 1) x`.
fn check_rational_power(value: &Rational, choice: i64, case: &Case) {
    let widths = [
        value.numerator().significant_bits(),
        value.denominator().significant_bits(),
    ];
    if let Some(narrowest) = widths.iter().copied().filter(|width| *width >= 2).min() {
        for exponent in [least_refused_exponent(narrowest), u32::MAX] {
            assert!(
                value.power(exponent).is_none(),
                "{case}: ({value})^{exponent} is not refused"
            );
        }
    }
    let widest = widths.iter().copied().max().unwrap_or(0);
    let exponent = small_exponent(choice);
    if widest.saturating_mul(u64::from(exponent)) > SMALL_RESULT_BITS {
        return;
    }
    let said = format!("{case}: ({value})^{exponent}");
    let Some(power) = value.power(exponent) else {
        panic!("{said} is refused");
    };
    check_canonical(&power, case);
    assert_eq!(
        Some(power.numerator()),
        value.numerator().power(exponent).as_ref(),
        "{said}: the numerator"
    );
    match exponent.checked_sub(1) {
        None => assert_eq!(power, Rational::from(1), "{said}"),
        Some(lower) => {
            let expected = value.power(lower).map(|lower| lower * value);
            assert_eq!(Some(power), expected, "{said}");
        }
    }
}

/// REQ-NUM-2: a fraction's text is its numerator alone where the
/// denominator is one and `n/d` otherwise, reads back to the fraction, and
/// a text not in lowest terms reads as the same fraction.
fn check_rational_text(value: &Rational, choice: i64, case: &Case) {
    let written = value.to_string();
    let said = format!("{case}: {value} is written {written}");
    let expected = if *value.denominator() == 1_i64 {
        value.numerator().to_string()
    } else {
        format!("{}/{}", value.numerator(), value.denominator())
    };
    assert_eq!(written, expected, "{said}");
    assert_eq!(
        Rational::read(&written).as_ref(),
        Ok(value),
        "{said}, read back"
    );
    let factor = Integer::from(choice.unsigned_abs() % 1000 + 1);
    let unreduced = format!(
        "{}/{}",
        value.numerator() * &factor,
        value.denominator() * &factor
    );
    assert_eq!(
        Rational::read(&unreduced).as_ref(),
        Ok(value),
        "{case}: {unreduced} read"
    );
}

/// REQ-NUM-2: the order of two fractions is that of their cross products,
/// their denominators being positive; antisymmetric; and equal exactly
/// where their lowest terms are.
fn check_rational_order(left: &Rational, right: &Rational, case: &Case) {
    let said = format!("{case}: {left} against {right}");
    let expected =
        (left.numerator() * right.denominator()).cmp(&(right.numerator() * left.denominator()));
    assert_eq!(left.cmp(right), expected, "{said}");
    assert_eq!(right.cmp(left), expected.reverse(), "{said}, and back");
    assert_eq!(
        left == right,
        left.numerator() == right.numerator() && left.denominator() == right.denominator(),
        "{said}: equal"
    );
}

/// One run: the operands made, the operation applied, and every result
/// held to the invariants.
fn exercise(data: &[u8]) {
    let mut input = Input { rest: data };
    let selector = usize::from(input.byte()) % OPERATIONS.len();
    let Some(&operation) = OPERATIONS.get(selector) else {
        return;
    };
    let precision = input.precision();
    let operands = [
        input.operand(),
        input.operand(),
        input.operand(),
        input.operand(),
    ];
    let integer = input.integer();
    let exponent = input.exponent();
    let case = Case {
        operation,
        precision,
        operands: operands.each_ref().map(Float::to_hexadecimal),
        integer,
        exponent,
    };
    for operand in &operands {
        check_float(operand, operand.precision(), &case);
    }
    let [a, b, c, d] = &operands;
    check_order(a, b, &case);
    let p = precision;
    let z = Complex::with_rounded_parts(a.precision(), a, b);
    let w = Complex::with_rounded_parts(c.precision(), c, d);
    check_complex(&z, a.precision(), &case);
    check_complex(&w, c.precision(), &case);
    let tame = operands.iter().all(is_tame);
    let narrow = is_narrow(&z);
    let [i, j, k, m] = [
        integer_of(a, integer),
        integer_of(b, integer),
        integer_of(c, exponent),
        integer_of(d, integer),
    ];
    let x = fraction_of(&i, &j);
    let y = fraction_of(&k, &m);
    match operation {
        Operation::Sum => {
            let (forward, backward) = (a.sum(b, p), b.sum(a, p));
            check_result(&forward, &[a, b], &case);
            check_result(&backward, &[a, b], &case);
            check_commutes(&forward, &backward, &case);
        }
        Operation::Product => {
            let (forward, backward) = (a.product(b, p), b.product(a, p));
            check_result(&forward, &[a, b], &case);
            check_result(&backward, &[a, b], &case);
            check_commutes(&forward, &backward, &case);
        }
        Operation::Difference => {
            check_result(&a.difference(b, p), &[a, b], &case);
            check_result(&b.difference(a, p), &[a, b], &case);
        }
        Operation::Quotient => {
            check_result(&a.quotient(b, p), &[a, b], &case);
            check_result(&b.quotient(a, p), &[a, b], &case);
        }
        Operation::Power if tame => {
            check_result(&a.power(b, p), &[a, b], &case);
            check_result(&b.power(a, p), &[a, b], &case);
        }
        Operation::PowerByInteger => {
            check_result(&a.power_by_integer(integer, p), &[a], &case);
        }
        Operation::ScaledByPowerOfTwo => {
            let scaled = a.scaled_by_power_of_two(integer, p);
            check_result(&scaled, &[a], &case);
            check_scaled(a, integer, &scaled, &case);
        }
        Operation::Absolute => check_result(&a.absolute(p), &[a], &case),
        Operation::SquareRoot => check_result(&a.square_root(p), &[a], &case),
        Operation::Exponential if tame => check_result(&a.exponential(p), &[a], &case),
        Operation::NaturalLogarithm => {
            let logarithm = a.natural_logarithm(p);
            check_result(&logarithm, &[a], &case);
            check_logarithm(a, &logarithm, &case);
        }
        Operation::Gamma if tame => check_result(&a.gamma(p), &[a], &case),
        Operation::Floor => check_integral(a, Integral::Floor, &case),
        Operation::FractionalPart => check_result(&a.fractional_part(p), &[a], &case),
        Operation::Reciprocal => check_result(&a.reciprocal(p), &[a], &case),
        Operation::Rounded => check_result(&a.rounded(p), &[a], &case),
        Operation::Negation => {
            let negated = -a.clone();
            check_float(&negated, a.precision(), &case);
            check_order(a, &negated, &case);
        }
        Operation::PowerOfTwo => check_power_of_two(exponent, &case),
        Operation::ComplexSum => {
            let (forward, backward) = (z.sum(&w, p), w.sum(&z, p));
            check_complex(&forward, p, &case);
            check_complex(&backward, p, &case);
            check_complex_commutes(&forward, &backward, &case);
        }
        Operation::ComplexProduct => {
            let (forward, backward) = (z.product(&w, p), w.product(&z, p));
            check_complex(&forward, p, &case);
            check_complex(&backward, p, &case);
            // MPC recovers an infinite product as C99's Annex G asks, but
            // not alike in both orders: (-inf - i)(-inf + inf i) is
            // inf - inf i one way and inf + NaN i the other, both the
            // complex infinity Annex G allows. Finite operands commute.
            if all_finite(&[&z, &w]) {
                check_complex_commutes(&forward, &backward, &case);
            }
        }
        Operation::ComplexDifference => {
            check_complex(&z.difference(&w, p), p, &case);
            check_complex(&w.difference(&z, p), p, &case);
        }
        Operation::ComplexQuotient if tame => {
            check_complex(&z.quotient(&w, p), p, &case);
            check_complex(&w.quotient(&z, p), p, &case);
        }
        Operation::ComplexPowerByInteger if tame => {
            check_complex(&z.power_by_integer(integer, p), p, &case);
        }
        Operation::ComplexProductByInteger => {
            check_complex(&z.product_by_integer(integer, p), p, &case);
        }
        Operation::ComplexProductByReal => {
            check_complex(&z.product_by_real(c, p), p, &case);
        }
        Operation::ComplexQuotientByNatural => {
            let divisor = u32::try_from(integer.unsigned_abs() % (1 << 32)).unwrap_or(0);
            check_complex(&z.quotient_by_natural(divisor, p), p, &case);
        }
        Operation::ComplexExponential if tame => check_complex(&z.exponential(p), p, &case),
        Operation::ComplexNaturalLogarithm if narrow => {
            check_complex(&z.natural_logarithm(p), p, &case);
        }
        Operation::ComplexSine if tame => {
            check_complex_function(&z, Complex::sine, Parity::Odd, &case);
        }
        Operation::ComplexMeasures => {
            let modulus = z.absolute(p);
            let argument = z.argument(p);
            check_result(&modulus, &[a, b], &case);
            check_result(&argument, &[], &case);
            check_measures(&z, &modulus, &argument, &case);
        }
        Operation::ComplexNegation => {
            check_complex(&z.negation(p), p, &case);
            check_complex(&z.conjugate(p), p, &case);
            // A real number moved in whole is itself and a +0.
            let (real, imaginary) = Complex::from_real(a.clone()).into_parts();
            assert!(
                bits(&real) == bits(a) && is_zero_of_sign(&imaginary, false),
                "{case}: {a:?} as a complex number is {real:?} and {imaginary:?}"
            );
        }
        Operation::DecimalLogarithm => check_decimal_logarithm(a, integer, &case),
        Operation::BinaryLogarithm => check_binary_logarithm(a, exponent, &case),
        Operation::LogarithmOfOnePlus => check_logarithm_of_one_plus(a, &case),
        Operation::LogarithmOfAbsoluteGamma if tame => check_logarithm_of_gamma(a, integer, &case),
        Operation::Root => check_root(a, integer, &case),
        Operation::DecidesRounding => check_decides_rounding(a, integer, &case),
        Operation::Ceiling => check_integral(a, Integral::Ceiling, &case),
        Operation::NearestInteger => check_integral(a, Integral::Nearest, &case),
        Operation::Truncation => check_integral(a, Integral::Truncation, &case),
        Operation::ToInteger => {
            for operand in &operands {
                check_to_integer(operand, &case);
            }
        }
        Operation::ToDouble => {
            for operand in &operands {
                check_narrowed(operand, &Float::from(operand.to_f64()), &DOUBLE, &case);
            }
        }
        Operation::ToSingle => {
            for operand in &operands {
                check_narrowed(operand, &Float::from(operand.to_f32()), &SINGLE, &case);
            }
        }
        Operation::FloorToUnsigned => {
            for operand in &operands {
                check_floor_to_u32(operand, &case);
            }
        }
        Operation::WithInteger => {
            for value in [&i, &j, &k, &m] {
                check_with_integer(value, &case);
            }
        }
        Operation::WithRational => {
            check_with_rational(&x, &case);
            check_with_rational(&y, &case);
        }
        Operation::ComplexCosine if tame => {
            check_complex_function(&z, Complex::cosine, Parity::Even, &case);
        }
        Operation::ComplexTangent if tame && narrow && cancels_little(z.imaginary()) => {
            check_complex_function(&z, Complex::tangent, Parity::Odd, &case);
        }
        Operation::ComplexHyperbolicSine if tame => {
            check_complex_function(&z, Complex::hyperbolic_sine, Parity::Odd, &case);
        }
        Operation::ComplexHyperbolicCosine if tame => {
            check_complex_function(&z, Complex::hyperbolic_cosine, Parity::Even, &case);
        }
        Operation::ComplexHyperbolicTangent if tame && narrow && cancels_little(z.real()) => {
            check_complex_function(&z, Complex::hyperbolic_tangent, Parity::Odd, &case);
        }
        Operation::ComplexInverseSine
        | Operation::ComplexInverseCosine
        | Operation::ComplexInverseTangent
        | Operation::ComplexInverseHyperbolicSine
        | Operation::ComplexInverseHyperbolicCosine
        | Operation::ComplexInverseHyperbolicTangent
            if tame && narrow =>
        {
            let (function, parity): (fn(&Complex, u32) -> Complex, Parity) = match operation {
                Operation::ComplexInverseSine => (Complex::inverse_sine, Parity::Odd),
                Operation::ComplexInverseCosine => (Complex::inverse_cosine, Parity::Neither),
                Operation::ComplexInverseTangent => (Complex::inverse_tangent, Parity::Odd),
                Operation::ComplexInverseHyperbolicSine => {
                    (Complex::inverse_hyperbolic_sine, Parity::Odd)
                }
                Operation::ComplexInverseHyperbolicCosine => {
                    (Complex::inverse_hyperbolic_cosine, Parity::Neither)
                }
                _ => (Complex::inverse_hyperbolic_tangent, Parity::Odd),
            };
            let value = check_complex_function(&z, function, parity, &case);
            check_strip(&value, operation, &case);
        }
        Operation::ComplexReciprocal if tame => check_complex_reciprocal(&z, &case),
        Operation::ComplexPower if tame && narrow && is_narrow(&w) => {
            check_complex_power(&z, &w, c, &case)
        }
        Operation::ComplexPowerByReal if tame && narrow => {
            check_complex_power_by_real(&z, c, integer, &case);
        }
        Operation::IntegerArithmetic => {
            check_integer_arithmetic(&i, &j, &case);
            check_integer_arithmetic(&k, &m, &case);
        }
        Operation::IntegerBits => {
            check_integer_bits(&i, &j, &case);
            check_integer_bits(&k, &m, &case);
        }
        Operation::IntegerMagnitude => {
            for value in [&i, &j, &k, &m] {
                check_integer_magnitude(value, &case);
            }
        }
        Operation::IntegerConversions => {
            for value in [&i, &j, &k, &m] {
                check_integer_conversions(value, &case);
            }
        }
        Operation::IntegerText => {
            let radix = u32::try_from(exponent.unsigned_abs() % 35).unwrap_or(0) + 2;
            for value in [&i, &k] {
                check_integer_text(value, radix, &case);
            }
        }
        Operation::IntegerPower => {
            check_integer_power(&i, integer, &case);
            check_integer_power(&k, integer, &case);
        }
        Operation::IntegerNaturalPower => check_natural_power(integer, exponent, &case),
        Operation::IntegerBinomial => check_binomial(&i, integer, &case),
        Operation::IntegerFactorial => check_factorial(integer, &case),
        Operation::IntegerPowerOfTwo => check_integer_power_of_two(integer, exponent, &case),
        Operation::IntegerDivisors => {
            check_divisors(&i, &j, &case);
            check_divisors(&k, &m, &case);
        }
        Operation::IntegerPowerModulo => {
            check_power_modulo(&i, &Integer::from(integer), &m, &case);
            check_power_modulo(&i, &k, &j, &case);
        }
        Operation::IntegerPrimality => check_primality(integer, exponent, &case),
        Operation::IntegerRemoveFactor => {
            check_remove_factor(&i, integer, &case);
            check_remove_factor(&k, integer, &case);
        }
        Operation::RationalFraction => {
            check_fraction(&i, &j, &x, &case);
            check_fraction(&k, &m, &y, &case);
        }
        Operation::RationalArithmetic => {
            check_rational_arithmetic(&x, &y, &case);
            check_rational_arithmetic(&y, &x, &case);
        }
        Operation::RationalReciprocal => {
            check_rational_reciprocal(&x, &case);
            check_rational_reciprocal(&y, &case);
        }
        Operation::RationalPower => {
            check_rational_power(&x, integer, &case);
            check_rational_power(&y, integer, &case);
        }
        Operation::RationalText => {
            check_rational_text(&x, integer, &case);
            check_rational_text(&y, integer, &case);
        }
        Operation::RationalOrder => {
            check_rational_order(&x, &y, &case);
            check_rational_order(&x, &x, &case);
        }
        Operation::Power
        | Operation::Exponential
        | Operation::Gamma
        | Operation::ComplexQuotient
        | Operation::ComplexPowerByInteger
        | Operation::ComplexExponential
        | Operation::ComplexNaturalLogarithm
        | Operation::ComplexSine
        | Operation::LogarithmOfAbsoluteGamma
        | Operation::ComplexCosine
        | Operation::ComplexTangent
        | Operation::ComplexHyperbolicSine
        | Operation::ComplexHyperbolicCosine
        | Operation::ComplexHyperbolicTangent
        | Operation::ComplexInverseSine
        | Operation::ComplexInverseCosine
        | Operation::ComplexInverseTangent
        | Operation::ComplexInverseHyperbolicSine
        | Operation::ComplexInverseHyperbolicCosine
        | Operation::ComplexInverseHyperbolicTangent
        | Operation::ComplexReciprocal
        | Operation::ComplexPower
        | Operation::ComplexPowerByReal => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
