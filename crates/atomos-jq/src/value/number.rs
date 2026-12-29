// SPDX-License-Identifier: Apache-2.0
//
// From jaq-json 2.0.3's `src/num.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-json`: `src/num.rs`; a 64-bit integer or a double, no big
//! integers or decimals.
//!
//! jq's numbers: an integer of the machine's width where a number is one,
//! a double where it is not.
//!
//! An integer indexes an array and a string exactly, while the rest of
//! arithmetic is a double's. The sum, the difference, the product and the
//! remainder of two integers are an integer as long as the machine's width
//! holds it, and a double beyond it, as jaq's are, where jq 1.7.1 computes
//! every sum as a double (`9007199254740992 + 1` is `9007199254740992`
//! there); any other operation of two numbers is a double. Two numbers
//! compare by the values they are, exactly, as jq 1.7.1 compares the
//! numbers it reads. Integers beyond 64 bits and a
//! number kept as it was written wait for atomos-json's value as written
//! (roadmap M24.46).

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::{Add, Div, Mul, Neg, Rem, Sub};

/// A number of jq's: an integer, or a double.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Number {
    /// An integer of the machine's width.
    Integer(isize),
    /// A double.
    Double(f64),
}

/// An index into an array or a string, counted from its start or, where
/// negative, back from its end: whether it counts from the start, and its
/// magnitude.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Index(pub(crate) bool, pub(crate) usize);

impl Index {
    /// The index counted from the start of something `length` long: itself
    /// where it counts from the start, else `length` less its magnitude,
    /// none where that would fall before the start.
    pub(crate) fn wrap(self, length: usize) -> Option<usize> {
        let Self(forward, magnitude) = self;
        if forward {
            Some(magnitude)
        } else {
            length.checked_sub(magnitude)
        }
    }
}

impl Number {
    /// The number a literal of the language writes: an integer where its
    /// text is one the machine's width holds, else the double nearest it,
    /// and NaN where it is no number at all.
    pub(crate) fn read(text: &str) -> Self {
        text.parse::<isize>().map_or_else(
            |_| Self::Double(text.parse().unwrap_or(f64::NAN)),
            Self::Integer,
        )
    }

    /// The number of an integer of any width: an integer where the
    /// machine's width holds it, else the double nearest it.
    pub(crate) fn of_integer(integer: i128) -> Self {
        isize::try_from(integer).map_or_else(|_| Self::Double(as_double(integer)), Self::Integer)
    }

    /// Whether it is an integer.
    pub(crate) const fn is_integer(self) -> bool {
        matches!(self, Self::Integer(_))
    }

    /// The integer it is, if it is one.
    pub(crate) const fn as_integer(self) -> Option<isize> {
        match self {
            Self::Integer(integer) => Some(integer),
            Self::Double(_) => None,
        }
    }

    /// The number as an [`Index`]: an integer as it is, a double cut
    /// toward zero as jq's index of an array cuts it (`.[1.5]` is `.[1]`);
    /// `None` for a NaN or an infinity.
    pub(crate) fn as_index(self) -> Option<Index> {
        self.rounded_index(f64::trunc)
    }

    /// The number as the end of a slice: a double rounded up, as jq
    /// rounds a slice's end (`.[:1.5]` is `.[:2]`).
    pub(crate) fn as_end_index(self) -> Option<Index> {
        self.rounded_index(f64::ceil)
    }

    /// The number as an [`Index`], a double rounded by `round`.
    fn rounded_index(self, round: fn(f64) -> f64) -> Option<Index> {
        match self {
            Self::Integer(integer) => Some(Index(integer >= 0, integer.unsigned_abs())),
            Self::Double(double) if double.is_finite() => {
                let rounded = round(double);
                Some(Index(rounded >= 0.0, place_of(rounded.abs())))
            }
            Self::Double(_) => None,
        }
    }

    /// The double it is or is nearest.
    pub(crate) fn as_double(self) -> f64 {
        match self {
            Self::Integer(integer) => as_double(integer as i128),
            Self::Double(double) => double,
        }
    }

    /// Its magnitude: jq's `length` of a number.
    pub(crate) fn magnitude(self) -> Self {
        match self {
            Self::Integer(integer) => integer
                .checked_abs()
                .map_or_else(|| Self::Double(self.as_double().abs()), Self::Integer),
            Self::Double(double) => Self::Double(double.abs()),
        }
    }

    /// Two numbers combined: as integers by `integers` where both are
    /// integers and the result fits, else as doubles by `doubles`.
    fn combine(
        self,
        other: Self,
        integers: fn(isize, isize) -> Option<isize>,
        doubles: fn(f64, f64) -> f64,
    ) -> Self {
        if let (Self::Integer(left), Self::Integer(right)) = (self, other)
            && let Some(integer) = integers(left, right)
        {
            return Self::Integer(integer);
        }
        Self::Double(doubles(self.as_double(), other.as_double()))
    }
}

/// A whole double not below zero as a place, the largest place where it is
/// beyond them all.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the double is whole and not below zero, and the cast saturates: a place beyond memory is outside every array as the largest place is"
)]
fn place_of(double: f64) -> usize {
    double as usize
}

/// A whole double within the machine's width as the integer it is.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the double is whole and within the machine's width, so the cast is exact"
)]
fn whole_of(double: f64) -> isize {
    double as isize
}

/// An integer as the double nearest it.
#[expect(
    clippy::cast_precision_loss,
    reason = "the nearest double is what jq's arithmetic computes with; an integer beyond 2^53 rounds, as it does in jq"
)]
fn as_double(integer: i128) -> f64 {
    integer as f64
}

impl From<usize> for Number {
    fn from(integer: usize) -> Self {
        isize::try_from(integer)
            .map_or_else(|_| Self::Double(as_double(integer as i128)), Self::Integer)
    }
}

impl Add for Number {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        self.combine(other, isize::checked_add, |left, right| left + right)
    }
}

impl Sub for Number {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        self.combine(other, isize::checked_sub, |left, right| left - right)
    }
}

impl Mul for Number {
    type Output = Self;

    fn mul(self, other: Self) -> Self {
        self.combine(other, isize::checked_mul, |left, right| left * right)
    }
}

impl Div for Number {
    type Output = Self;

    fn div(self, other: Self) -> Self {
        Self::Double(self.as_double() / other.as_double())
    }
}

impl Rem for Number {
    type Output = Self;

    /// The remainder; of two integers an integer, `isize::MIN % -1` being
    /// 0. The division by an integer 0 is refused before it reaches here
    /// (the value's `%`).
    fn rem(self, other: Self) -> Self {
        self.combine(
            other,
            |left, right| Some(left.checked_rem(right).unwrap_or(0)),
            |left, right| left % right,
        )
    }
}

impl Neg for Number {
    type Output = Self;

    fn neg(self) -> Self {
        match self {
            Self::Integer(integer) => integer
                .checked_neg()
                .map_or_else(|| Self::Double(-self.as_double()), Self::Integer),
            Self::Double(double) => Self::Double(-double),
        }
    }
}

impl Hash for Number {
    /// An integer hashes as the double it equals, since the two compare
    /// equal; every number that is not finite hashes alike. The value's
    /// hash relies on a number's beginning with a byte below 2.
    fn hash<H: Hasher>(&self, state: &mut H) {
        let double = self.as_double();
        state.write_u8(0);
        if double.is_finite() {
            // 0.0 and -0.0 compare equal and hash alike.
            let double = if double == 0.0 { 0.0 } else { double };
            double.to_bits().hash(state);
        }
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Integer(left), Self::Integer(right)) => left == right,
            (Self::Integer(integer), Self::Double(double))
            | (Self::Double(double), Self::Integer(integer)) => {
                compare_exactly(*integer, *double).is_eq()
            }
            // A NaN equals nothing, itself neither, as in jq, though the
            // order holds two NaNs equal.
            (Self::Double(left), Self::Double(right)) => {
                !left.is_nan() && compare(*left, *right).is_eq()
            }
        }
    }
}

impl Eq for Number {}

impl PartialOrd for Number {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Number {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Integer(left), Self::Integer(right)) => left.cmp(right),
            (Self::Integer(integer), Self::Double(double)) => compare_exactly(*integer, *double),
            (Self::Double(double), Self::Integer(integer)) => {
                compare_exactly(*integer, *double).reverse()
            }
            (Self::Double(left), Self::Double(right)) => compare(*left, *right),
        }
    }
}

/// An integer and a double compared by the values they are, exactly, a
/// NaN below the integer.
///
/// Compared as doubles, an integer beyond 2^53 would equal the double it
/// rounds to and a neighbour of its as well -- `2^53 + 1` equal to
/// `2^53.0`, which equals `2^53`, though `2^53 + 1` is above `2^53` --
/// and an order that is not transitive lets Rust's sort panic. jq 1.7.1
/// compares the numbers it reads as exactly
/// (`[9007199254740993, 9007199254740992.0] | unique` keeps both).
fn compare_exactly(integer: isize, double: f64) -> Ordering {
    // The first double beyond every integer of the machine's width, the
    // magnitude of its smallest, which a double holds exactly.
    let beyond = -as_double(isize::MIN as i128);
    if double.is_nan() {
        Ordering::Greater
    } else if double >= beyond {
        Ordering::Less
    } else if double < -beyond {
        Ordering::Greater
    } else {
        // Within the machine's width the whole part is an integer of the
        // machine's width, and the cast is exact.
        let whole = double.trunc();
        integer
            .cmp(&whole_of(whole))
            .then_with(|| 0.0_f64.total_cmp(&(double - whole)))
    }
}

/// jq's order of doubles: the two zeros equal, a NaN below every number,
/// the rest by their value.
///
/// Two NaNs are equal in this order, where jq has each below the other
/// (`nan < nan` is `true` in jq 1.7.1): an order that is not total lets
/// Rust's sort panic, and `sort`, `unique` and `group_by` sort by it.
fn compare(left: f64, right: f64) -> Ordering {
    if (left == 0.0 && right == 0.0) || (left.is_nan() && right.is_nan()) {
        Ordering::Equal
    } else if left.is_nan() {
        // There are many NaNs, and which one a computation strikes is not
        // determined, so every NaN is below everything, as in jq.
        Ordering::Less
    } else if right.is_nan() {
        Ordering::Greater
    } else {
        left.total_cmp(&right)
    }
}

impl fmt::Display for Number {
    /// The number as jq's messages show it: an integer by its digits, a
    /// double as the shortest text that reads back to it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(integer) => write!(formatter, "{integer}"),
            Self::Double(double) if double.is_nan() => formatter.write_str("NaN"),
            Self::Double(double) if double.is_infinite() && *double > 0.0 => {
                formatter.write_str("Infinity")
            }
            Self::Double(double) if double.is_infinite() => formatter.write_str("-Infinity"),
            Self::Double(double) => write!(formatter, "{double:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    mod index {
        use crate::value::number::Index;

        /// Verifies: REQ-JQ-1. Technique: boundary, an index at and past
        /// each end. Oracle: specification (jq's manual: "negative indices
        /// count backwards from the end").
        #[test]
        fn an_index_from_the_start_is_itself_and_one_from_the_end_is_taken_from_the_length() {
            let length = 4;
            assert_eq!(Index(true, 0).wrap(length), Some(0));
            assert_eq!(Index(true, 8).wrap(length), Some(8));
            assert_eq!(Index(false, 1).wrap(length), Some(3));
            assert_eq!(Index(false, 4).wrap(length), Some(0));
            assert_eq!(Index(false, 8).wrap(length), None);
        }
    }

    mod arithmetic {
        use crate::value::number::Number;

        /// Verifies: REQ-JQ-5. Technique: boundary, the machine's widest
        /// and narrowest integers. Oracle: arithmetic (the sum and product
        /// beyond 64 bits are no 64-bit integer, so the double nearest it).
        #[test]
        fn integers_stay_integers_until_the_machine_s_width_overflows() {
            assert!(matches!(
                Number::Integer(2) + Number::Integer(3),
                Number::Integer(5)
            ));
            assert!(matches!(
                Number::Integer(isize::MAX) + Number::Integer(1),
                Number::Double(_)
            ));
            assert!(matches!(
                Number::Integer(isize::MIN) * Number::Integer(-1),
                Number::Double(_)
            ));
            assert!(matches!(-Number::Integer(isize::MIN), Number::Double(_)));
            assert!(matches!(
                Number::Integer(isize::MIN).magnitude(),
                Number::Double(_)
            ));
        }

        /// Verifies: REQ-JQ-6, REQ-JQ-5. Technique: boundary, the one
        /// remainder of two integers that overflows. Oracle: arithmetic
        /// (any integer modulo -1 is 0), where the machine's instruction
        /// traps.
        #[test]
        fn the_remainder_of_the_smallest_integer_by_minus_one_is_zero() {
            assert!(matches!(
                Number::Integer(isize::MIN) % Number::Integer(-1),
                Number::Integer(0)
            ));
            assert!(matches!(
                Number::Integer(7) % Number::Integer(3),
                Number::Integer(1)
            ));
        }

        /// Verifies: REQ-JQ-5. Technique: partition. Oracle: specification
        /// (jq's manual: "dividing ... always returns a number", a double
        /// in jq 1.7.1, `6 / 3` written `2` there and `2.0` here as
        /// ATTRIBUTION.md lists).
        #[test]
        fn a_division_is_a_double_whatever_it_divides() {
            assert!(matches!(
                Number::Integer(6) / Number::Integer(3),
                Number::Double(double) if double.to_bits() == 2.0_f64.to_bits()
            ));
        }

        /// Verifies: REQ-JQ-5. Technique: boundary, a literal past 64
        /// bits. Oracle: IEEE 754 (the nearest double of 10^20 is 1e20),
        /// and ATTRIBUTION.md's difference (integers beyond 64 bits read
        /// as doubles).
        #[test]
        fn a_literal_too_large_for_an_integer_is_the_double_nearest_it_and_no_number_is_nan() {
            assert!(matches!(
                Number::read("100000000000000000000"),
                Number::Double(double) if double.to_bits() == 1e20_f64.to_bits()
            ));
            assert!(
                matches!(Number::read("1.5"), Number::Double(double) if double.to_bits() == 1.5_f64.to_bits())
            );
            assert!(matches!(Number::read("x"), Number::Double(double) if double.is_nan()));
            assert!(matches!(
                Number::of_integer(i128::from(u64::MAX)),
                Number::Double(_)
            ));
            assert!(matches!(Number::from(usize::MAX), Number::Double(_)));
        }
    }

    mod order {
        use std::cmp::Ordering;
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        use proptest::prelude::*;

        use crate::value::number::Number;

        fn hash(number: Number) -> u64 {
            let mut hasher = DefaultHasher::new();
            number.hash(&mut hasher);
            hasher.finish()
        }

        /// Verifies: REQ-JQ-5. Technique: partition. Oracle: invariant
        /// (equal values hash alike; jq's manual: `1 == 1.0` is `true`).
        #[test]
        fn an_integer_equals_and_hashes_as_the_double_it_is() {
            assert_eq!(Number::Integer(4096), Number::Double(4096.0));
            assert_eq!(hash(Number::Integer(4096)), hash(Number::Double(4096.0)));
            assert_eq!(hash(Number::Double(0.0)), hash(Number::Double(-0.0)));
            assert_ne!(hash(Number::Double(0.2)), hash(Number::Double(0.4)));
            assert_ne!(Number::Integer(1), Number::Double(f64::INFINITY));
        }

        /// Verifies: REQ-JQ-5. Technique: partition, each number that is
        /// not finite. Oracle: specification, the hash's own comment.
        #[test]
        fn every_number_that_is_not_finite_hashes_alike() {
            let infinity = hash(Number::Double(f64::INFINITY));
            assert_eq!(infinity, hash(Number::Double(f64::NAN)));
            assert_eq!(infinity, hash(Number::Double(f64::NEG_INFINITY)));
            assert_ne!(infinity, hash(Number::Double(f64::MAX)));
        }

        /// Verifies: REQ-JQ-5. Technique: boundary. Oracle: jq 1.7.1 as a
        /// black box (`[nan,1,nan,-1] | sort` is `[null,null,-1,1]`, a case
        /// of `library-and-values.test`; IEEE 754: `0.0 == -0.0`).
        #[test]
        fn nan_is_below_every_number_and_the_zeros_are_equal() {
            assert!(Number::Double(f64::NAN) < Number::Integer(isize::MIN));
            assert!(Number::Integer(isize::MIN) > Number::Double(f64::NAN));
            assert_eq!(Number::Double(0.0), Number::Double(-0.0));
            assert!(Number::Integer(1) < Number::Double(1.5));
        }

        /// Verifies: REQ-JQ-6. Technique: boundary, NaNs among numbers.
        /// Oracle: invariant (a total order, so that Rust's sort neither
        /// panics nor leaves the list unsorted).
        #[test]
        fn the_order_is_total_two_nans_equal_in_it() {
            let nan = Number::Double(f64::NAN);
            assert_eq!(nan.cmp(&Number::Double(-f64::NAN)), Ordering::Equal);
            let mut numbers: Vec<_> = (0..64)
                .map(|n| match n % 3 {
                    0 => Number::Double(f64::NAN),
                    1 => Number::Integer(n),
                    _ => Number::Double(-0.5),
                })
                .collect();
            numbers.sort();
            assert!(numbers.is_sorted());
            assert!(numbers.iter().take(22).all(|n| n.as_double().is_nan()));
        }

        /// 2^53, the first integer whose neighbour above no double holds.
        const EXACT: isize = 1 << 53;

        /// Verifies: REQ-JQ-5. Technique: boundary, the integers about
        /// 2^53 and 2^63 against the doubles there. Oracle: arithmetic, the
        /// values the numbers are, and jq 1.7.1 as a black box
        /// (`9007199254740993 == 9007199254740992.0` is `false`,
        /// `4611686018427387905 > 4611686018427387904.0` is `true`).
        #[test]
        fn an_integer_and_a_double_compare_by_the_values_they_are() {
            let below_the_double = Number::Double(9_007_199_254_740_992.0);
            assert_eq!(Number::Integer(EXACT), below_the_double);
            assert!(Number::Integer(EXACT + 1) > below_the_double);
            assert!(below_the_double < Number::Integer(EXACT + 1));
            assert_ne!(Number::Integer(EXACT + 1), below_the_double);
            assert!(Number::Integer((1 << 62) + 1) > Number::Double(4_611_686_018_427_387_904.0));
            assert!(Number::Integer(-2) > Number::Double(-2.5));
            assert!(Number::Integer(-3) < Number::Double(-2.5));
            assert!(Number::Integer(2) < Number::Double(2.5));
            assert_eq!(Number::Integer(0), Number::Double(-0.0));
            let beyond = Number::Double(9_223_372_036_854_775_808.0);
            assert!(Number::Integer(isize::MAX) < beyond);
            assert!(beyond > Number::Integer(isize::MAX));
            assert_eq!(
                Number::Integer(isize::MIN),
                Number::Double(-9_223_372_036_854_775_808.0)
            );
            assert!(Number::Integer(isize::MIN) > Number::Double(-1e19));
            assert!(Number::Integer(isize::MIN) > Number::Double(f64::NEG_INFINITY));
            assert!(Number::Integer(isize::MAX) < Number::Double(f64::INFINITY));
            assert_ne!(Number::Integer(1), Number::Double(f64::NAN));
        }

        /// A number about 2^53 -- an integer, a double, a NaN -- or one
        /// about 1, where a double has a fraction.
        fn about_the_last_exact_integer() -> impl Strategy<Value = Number> {
            prop::sample::select(vec![
                Number::Integer(EXACT - 1),
                Number::Integer(EXACT),
                Number::Integer(EXACT + 1),
                Number::Integer(EXACT + 2),
                Number::Integer(EXACT + 3),
                Number::Double(9_007_199_254_740_991.0),
                Number::Double(9_007_199_254_740_992.0),
                Number::Double(9_007_199_254_740_994.0),
                Number::Double(9_007_199_254_740_996.0),
                Number::Integer(1),
                Number::Double(0.5),
                Number::Double(1.0),
                Number::Double(1.5),
                Number::Double(-0.0),
                Number::Integer(0),
                Number::Double(f64::NAN),
            ])
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-JQ-6, REQ-JQ-5. Technique: property, numbers
            /// about 2^53 where an integer and its nearest double differ.
            /// Oracle: invariant (a total order: antisymmetric, transitive,
            /// and a sort by it sorted, as Rust's sort needs not to panic;
            /// equal numbers hash alike).
            #[test]
            fn the_order_of_numbers_about_the_last_exact_integer_is_total(
                numbers in proptest::collection::vec(about_the_last_exact_integer(), 3..48),
            ) {
                for left in &numbers {
                    for right in &numbers {
                        prop_assert_eq!(left.cmp(right), right.cmp(left).reverse());
                        if left == right {
                            prop_assert_eq!(hash(*left), hash(*right));
                        }
                        for third in &numbers {
                            if left <= right && right <= third {
                                prop_assert!(left <= third, "{left:?} {right:?} {third:?}");
                            }
                        }
                    }
                }
                let mut sorted = numbers.clone();
                sorted.sort();
                prop_assert!(sorted.is_sorted());
            }
        }

        /// Verifies: REQ-JQ-1. Technique: partition, each kind of number.
        /// Oracle: specification (Rust's shortest text that reads back as
        /// the double, and jaq's names of the numbers that are not finite).
        #[test]
        fn a_number_shows_as_its_shortest_text() {
            assert_eq!(Number::Integer(-3).to_string(), "-3");
            assert_eq!(Number::Double(1.0).to_string(), "1.0");
            assert_eq!(Number::Double(f64::NAN).to_string(), "NaN");
            assert_eq!(Number::Double(f64::INFINITY).to_string(), "Infinity");
            assert_eq!(Number::Double(f64::NEG_INFINITY).to_string(), "-Infinity");
        }
    }
}
