// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-NUM-1, REQ-NUM-4. Technique: fuzz, property. Oracle: invariant.
//! The arithmetic of `atomos-multiprecision`'s floats and complex numbers,
//! whose values the Calculator counts with: operands of fuzzer-chosen
//! precisions, special values and the exponent range's edges among them,
//! combined in both orders. What is checked, and nothing more:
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
//!   (REQ-NUM-1).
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
//! The functions that reduce their argument by a multiple of pi or grow
//! their work with its size -- a float's power, exponential and gamma, a
//! complex number's exponential, sine, integer power and quotient -- are
//! asked only of operands within `2^TAME_EXPONENT`, so that every input
//! stays fast: the exponent range's edges reach only what bounds its work
//! by itself. MPC's quotient of numbers whose parts lie some `2^30`
//! binades apart -- a part of `2^(2^30 - 2)` beside parts near one and
//! below `2^-3000` -- ran past 120 s in a trial, and would only teach AFL
//! that it hangs.
//!
//! Checksums: none.

use std::cmp::Ordering;
use std::fmt;

use atomos_multiprecision::{Complex, Float};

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
}

/// Every operation, in the order the first byte counts them.
const OPERATIONS: [Operation; 31] = [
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
            check_result(&a.natural_logarithm(p), &[a], &case);
        }
        Operation::Gamma if tame => check_result(&a.gamma(p), &[a], &case),
        Operation::Floor => check_result(&a.floor(p), &[a], &case),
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
            if [z.real(), z.imaginary(), w.real(), w.imaginary()]
                .iter()
                .all(|part| part.is_finite())
            {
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
            check_complex(&z.power_by_integer(integer % 129, p), p, &case);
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
        Operation::ComplexNaturalLogarithm => {
            check_complex(&z.natural_logarithm(p), p, &case);
        }
        Operation::ComplexSine if tame => check_complex(&z.sine(p), p, &case),
        Operation::ComplexMeasures => {
            check_result(&z.absolute(p), &[a, b], &case);
            check_result(&z.argument(p), &[], &case);
        }
        Operation::ComplexNegation => {
            check_complex(&z.negation(p), p, &case);
            check_complex(&z.conjugate(p), p, &case);
        }
        Operation::Power
        | Operation::Exponential
        | Operation::Gamma
        | Operation::ComplexQuotient
        | Operation::ComplexPowerByInteger
        | Operation::ComplexExponential
        | Operation::ComplexSine => {}
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("combine_multiprecision_numbers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
