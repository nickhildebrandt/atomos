// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, in place of the field rqrr 0.11.0 generated with the g2p
// procedural macro (ATTRIBUTION.md).

//! The Galois field GF(2^8) a QR code's Reed-Solomon codes count in
//! (ISO/IEC 18004:2015 section 7.5.2): the polynomials over GF(2) of degree
//! below eight, reduced modulo the primitive polynomial
//! x^8 + x^4 + x^3 + x^2 + 1, whose root alpha, the element 2, generates
//! the 255 nonzero elements. Addition is the exclusive or of the bits;
//! multiplication and division add and subtract logarithms to the base
//! alpha, read from two tables made at compile time.

use std::ops::{Add, AddAssign, Mul};

/// The field's primitive polynomial, x^8 + x^4 + x^3 + x^2 + 1.
const PRIMITIVE: u16 = 0x11d;

/// The order of the multiplicative group: alpha^255 is one.
const ORDER: usize = 255;

/// alpha^i for i from nought to 509: the group twice over, so that the sum
/// of two logarithms, each at most 254, indexes it without a reduction.
const POWERS: [u8; 2 * ORDER] = powers();

/// The logarithm to the base alpha of each nonzero element; nought has
/// none, and its entry is never read.
const LOGARITHMS: [u8; 256] = logarithms();

/// The powers of alpha: each the one before times alpha, reduced by the
/// primitive polynomial where it reaches the ninth bit.
const fn powers() -> [u8; 2 * ORDER] {
    let mut table = [0; 2 * ORDER];
    let mut value: u16 = 1;
    let mut exponent = 0;
    while exponent < 2 * ORDER {
        let [low, _] = value.to_le_bytes();
        table[exponent] = low;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= PRIMITIVE;
        }
        exponent += 1;
    }
    table
}

/// The logarithms: the inverse of the first 255 powers, which are the 255
/// nonzero elements each once, alpha being primitive.
const fn logarithms() -> [u8; 256] {
    let powers = powers();
    let mut table = [0; 256];
    let mut exponent: u8 = 0;
    while (exponent as usize) < ORDER {
        table[powers[exponent as usize] as usize] = exponent;
        exponent += 1;
    }
    table
}

/// An element of GF(2^8): a byte, its bits the coefficients of a
/// polynomial over GF(2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Element(pub(crate) u8);

impl Element {
    /// The additive identity.
    pub(crate) const ZERO: Self = Self(0);

    /// The multiplicative identity.
    pub(crate) const ONE: Self = Self(1);

    /// alpha raised to `exponent`, which may be any number: alpha's powers
    /// repeat every 255.
    pub(crate) fn alpha_power(exponent: usize) -> Self {
        Self(POWERS[exponent % ORDER])
    }

    /// The quotient of `self` by `divisor`, or `None` where the divisor
    /// is nought.
    pub(crate) fn quotient(self, divisor: Self) -> Option<Self> {
        if divisor == Self::ZERO {
            return None;
        }
        if self == Self::ZERO {
            return Some(Self::ZERO);
        }
        let dividend = usize::from(LOGARITHMS[usize::from(self.0)]);
        let divisor = usize::from(LOGARITHMS[usize::from(divisor.0)]);
        // Both logarithms are at most 254, so the place is within the
        // table's twice 255.
        Some(Self(POWERS[dividend + ORDER - divisor]))
    }
}

impl Add for Element {
    type Output = Self;

    #[expect(
        clippy::suspicious_arithmetic_impl,
        reason = "the sum of two polynomials over GF(2) is the exclusive or of their bits"
    )]
    fn add(self, other: Self) -> Self {
        Self(self.0 ^ other.0)
    }
}

impl AddAssign for Element {
    #[expect(
        clippy::suspicious_op_assign_impl,
        reason = "the sum of two polynomials over GF(2) is the exclusive or of their bits"
    )]
    fn add_assign(&mut self, other: Self) {
        self.0 ^= other.0;
    }
}

impl Mul for Element {
    type Output = Self;

    fn mul(self, other: Self) -> Self {
        if self == Self::ZERO || other == Self::ZERO {
            return Self::ZERO;
        }
        // Two logarithms of at most 254 each: within the table.
        let sum = usize::from(LOGARITHMS[usize::from(self.0)])
            + usize::from(LOGARITHMS[usize::from(other.0)]);
        Self(POWERS[sum])
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Element, LOGARITHMS, POWERS, logarithms, powers};

    /// The product as the field defines it, without tables: the carry-less
    /// product of the two polynomials, reduced bit by bit modulo
    /// x^8 + x^4 + x^3 + x^2 + 1 -- the oracle the tables are held to.
    fn product_by_definition(left: u8, right: u8) -> u8 {
        let mut product: u16 = 0;
        for bit in 0..8 {
            if right & (1 << bit) != 0 {
                product ^= u16::from(left) << bit;
            }
        }
        for bit in (8..16).rev() {
            if product & (1 << bit) != 0 {
                product ^= 0x11d << (bit - 8);
            }
        }
        u8::try_from(product).expect("reduced below the ninth bit")
    }

    /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
    #[test]
    fn alpha_generates_every_nonzero_element_once() {
        let mut seen = [false; 256];
        for exponent in 0..255 {
            let element = Element::alpha_power(exponent).0;
            assert_ne!(element, 0);
            assert!(
                !seen[usize::from(element)],
                "alpha^{exponent} came round early"
            );
            seen[usize::from(element)] = true;
        }
        assert_eq!(
            Element::alpha_power(255),
            Element::ONE,
            "the group's order is 255"
        );
        assert_eq!(
            Element::alpha_power(1),
            Element(2),
            "alpha is the element 2"
        );
        assert_eq!(
            Element::alpha_power(8),
            Element(0x1d),
            "alpha^8 is x^4 + x^3 + x^2 + 1"
        );
    }

    /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
    #[test]
    fn the_tables_made_at_compile_time_are_those_made_at_run_time() {
        assert_eq!(powers(), POWERS);
        assert_eq!(logarithms(), LOGARITHMS);
    }

    /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
    #[test]
    fn the_logarithms_invert_the_powers() {
        for element in 1..=255_u8 {
            assert_eq!(
                POWERS[usize::from(LOGARITHMS[usize::from(element)])],
                element
            );
        }
        assert_eq!(
            &POWERS[..255],
            &POWERS[255..],
            "the table holds the group twice"
        );
    }

    /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
    #[test]
    fn nought_divides_nothing_and_is_divided_to_nought() {
        assert_eq!(Element(7).quotient(Element::ZERO), None);
        assert_eq!(Element::ZERO.quotient(Element(7)), Some(Element::ZERO));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn the_product_is_the_reduced_polynomial_product(left in any::<u8>(), right in any::<u8>()) {
            prop_assert_eq!((Element(left) * Element(right)).0, product_by_definition(left, right));
        }

        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn addition_and_multiplication_are_associative(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
            let (a, b, c) = (Element(a), Element(b), Element(c));
            prop_assert_eq!((a + b) + c, a + (b + c));
            prop_assert_eq!((a * b) * c, a * (b * c));
        }

        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn addition_and_multiplication_are_commutative(a in any::<u8>(), b in any::<u8>()) {
            let (a, b) = (Element(a), Element(b));
            prop_assert_eq!(a + b, b + a);
            prop_assert_eq!(a * b, b * a);
        }

        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn multiplication_distributes_over_addition(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
            let (a, b, c) = (Element(a), Element(b), Element(c));
            prop_assert_eq!(a * (b + c), a * b + a * c);
        }

        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn every_element_has_its_inverses_and_identities(a in any::<u8>()) {
            let a = Element(a);
            prop_assert_eq!(a + Element::ZERO, a);
            prop_assert_eq!(a * Element::ONE, a);
            prop_assert_eq!(a + a, Element::ZERO, "each element is its own additive inverse");
            let mut sum = a;
            sum += a;
            prop_assert_eq!(sum, Element::ZERO);
            if a != Element::ZERO {
                let inverse = Element::ONE.quotient(a).expect("a nonzero divisor");
                prop_assert_eq!(a * inverse, Element::ONE);
            }
        }

        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn a_quotient_times_its_divisor_is_the_dividend(a in any::<u8>(), b in 1..=255_u8) {
            let (a, b) = (Element(a), Element(b));
            prop_assert_eq!(a.quotient(b).expect("a nonzero divisor") * b, a);
        }

        /// Verifies: REQ-QR-1. Technique: property, exhaustive. Oracle: specification.
        #[test]
        fn a_power_of_alpha_repeats_every_255(exponent in 0..100_000_usize) {
            prop_assert_eq!(Element::alpha_power(exponent), Element::alpha_power(exponent + 255));
            prop_assert_eq!(
                Element::alpha_power(exponent + 1),
                Element::alpha_power(exponent) * Element(2)
            );
        }
    }
}
