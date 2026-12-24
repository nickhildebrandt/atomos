// SPDX-License-Identifier: Apache-2.0

//! GF(2048), the field a code's words are the elements of: the
//! polynomials over GF(2) modulo the primitive x^11 + x^2 + 1, an element
//! eleven bits -- one word of a list of 2,048.
//!
//! Addition is the exclusive or of two elements. Multiplication and
//! division go through the tables of the powers of the generator `alpha`
//! (`x`) and of their logarithms, which the compiler makes from the
//! polynomial: nothing is computed at run time, and no table is written by
//! hand. That the polynomial is primitive -- `alpha`'s powers run through
//! all 2,047 elements but zero before they come back to one -- the
//! compiler proves as it makes the tables.

/// How many elements the field has: 2^11, one for each word of a list.
pub(crate) const SIZE: usize = 2048;

/// How many elements are not zero: the order of `alpha`.
pub(crate) const ORDER: usize = SIZE - 1;

/// x^11 + x^2 + 1, the field's modulus: primitive, so `x` generates the
/// field's multiplicative group.
const MODULUS: u16 = 0b1000_0000_0101;

/// The powers of `alpha`, twice over, so that a product's logarithms are
/// added without a reduction; and each element's logarithm, zero's unused.
struct Tables {
    powers: [u16; 2 * ORDER],
    logarithms: [u16; SIZE],
}

/// The tables, made by the compiler.
static TABLES: Tables = tables();

/// The tables of [`MODULUS`]: the powers of `x`, reduced, and their
/// logarithms. A power that came back to one early, or an element reached
/// twice, would make the polynomial no primitive one: the compiler refuses
/// it.
const fn tables() -> Tables {
    let mut powers = [0u16; 2 * ORDER];
    let mut logarithms = [0u16; SIZE];
    let mut element: u16 = 1;
    let mut exponent = 0;
    while exponent < ORDER {
        assert!(exponent == 0 || element != 1, "x^11 + x^2 + 1 is primitive");
        powers[exponent] = element;
        powers[exponent + ORDER] = element;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an exponent below 2,047 is eleven bits, and a const fn has no try_from"
        )]
        let logarithm = exponent as u16;
        logarithms[element as usize] = logarithm;
        element <<= 1;
        if element & (1 << 11) != 0 {
            element ^= MODULUS;
        }
        exponent += 1;
    }
    assert!(element == 1, "alpha's order is 2,047");
    Tables { powers, logarithms }
}

/// `alpha` to the power `exponent`, the exponent taken modulo 2,047.
pub(crate) fn power(exponent: usize) -> u16 {
    TABLES.powers[exponent % ORDER]
}

/// The logarithm of `element`, which is not zero: the exponent `alpha` is
/// raised to for it, below 2,047.
pub(crate) fn logarithm(element: u16) -> usize {
    usize::from(TABLES.logarithms[usize::from(element)])
}

/// The product of `one` and `other`.
pub(crate) fn product(one: u16, other: u16) -> u16 {
    if one == 0 || other == 0 {
        return 0;
    }
    TABLES.powers[logarithm(one) + logarithm(other)]
}

/// `dividend` divided by `divisor`, which is not zero.
pub(crate) fn quotient(dividend: u16, divisor: u16) -> u16 {
    if dividend == 0 {
        return 0;
    }
    TABLES.powers[logarithm(dividend) + ORDER - logarithm(divisor)]
}

#[cfg(test)]
mod tests {
    use super::{MODULUS, ORDER, SIZE, TABLES, logarithm, power, product, quotient, tables};

    #[test]
    fn the_tables_made_at_run_time_are_the_compiler_s() {
        // The compiler made them once; made again here, the same tables,
        // so the one function both run is measured.
        let made = tables();
        assert_eq!(made.powers, TABLES.powers);
        assert_eq!(made.logarithms, TABLES.logarithms);
    }

    /// The product by the definition: shift and add, reduced by the
    /// modulus bit by bit -- the oracle the tables are held to.
    fn multiplied(mut one: u16, mut other: u16) -> u16 {
        let mut out = 0u16;
        while other != 0 {
            if other & 1 == 1 {
                out ^= one;
            }
            other >>= 1;
            one <<= 1;
            if one & (1 << 11) != 0 {
                one ^= MODULUS;
            }
        }
        out
    }

    #[test]
    fn every_power_of_alpha_is_another_element_until_the_order() {
        let mut seen = vec![false; SIZE];
        for exponent in 0..ORDER {
            let element = power(exponent);
            assert!(element != 0 && usize::from(element) < SIZE);
            assert!(!seen[usize::from(element)], "x^{exponent} came round early");
            seen[usize::from(element)] = true;
            assert_eq!(logarithm(element), exponent);
        }
        assert_eq!(power(ORDER), 1);
        assert_eq!(power(ORDER + 5), power(5));
    }

    #[test]
    fn the_tables_multiply_and_divide_as_the_definition_does() {
        // Every element times a spread of others, against shift-and-add.
        for one in 0..u16::try_from(SIZE).expect("small") {
            for other in [0, 1, 2, 3, 0x400, 0x7ff, one, one ^ 0x155] {
                let other = other & 0x7ff;
                let made = product(one, other);
                assert_eq!(made, multiplied(one, other), "{one} * {other}");
                if other != 0 {
                    assert_eq!(quotient(made, other), one, "{made} / {other}");
                }
            }
        }
        assert_eq!(quotient(0, 7), 0);
        assert_eq!(product(0, 7), 0);
    }
}
