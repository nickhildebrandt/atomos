// SPDX-License-Identifier: Apache-2.0

//! The Galois field GF(2^8) the erasure code counts in, and each of its
//! elements as the matrix over GF(2) of the multiplication by it.
//!
//! An element is a polynomial over GF(2) of degree below eight, its
//! coefficients the bits of a byte; the field reduces products modulo the
//! primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d), whose root
//! alpha, the element 2, generates the 255 nonzero elements -- the
//! polynomial of Jerasure's, ISA-L's and a QR code's GF(2^8) alike.
//! Addition is the exclusive or of the bits; multiplication adds
//! logarithms to the base alpha, read from tables the compiler makes.
//!
//! **The XOR form.** Multiplying by an element `e` is a linear map of
//! GF(2)^8 onto itself, an 8 x 8 matrix of bits ([`bit_matrix`]): row `r`
//! says which bits of the factor are summed into bit `r` of the product.
//! The code applies that matrix to whole packets of bytes at once
//! (Blomer et al., 1995), so that the work of a multiplication is the
//! exclusive or of packets and no product is computed on the data.

/// The field's primitive polynomial, x^8 + x^4 + x^3 + x^2 + 1.
const PRIMITIVE: u16 = 0x11d;

/// The order of the multiplicative group: alpha^255 is one.
const ORDER: usize = 255;

/// alpha^i for i from nought to 509: the group twice over, so that the
/// sum of two logarithms, each at most 254, indexes it without a reduction.
const POWERS: [u8; 2 * ORDER] = powers();

/// The logarithm to the base alpha of each nonzero element; nought has
/// none, and its entry is never read.
const LOGARITHMS: [u8; 256] = logarithms();

/// The multiplicative inverse of each nonzero element; nought has none,
/// and its entry, nought, is what [`inverse`] answers for it.
const INVERSES: [u8; 256] = inverses();

/// The ones in each element's bit matrix: the exclusive ors of packets a
/// multiplication by it costs.
const WEIGHTS: [u32; 256] = weights();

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

/// The logarithms: the inverse map of the first 255 powers, which are the
/// 255 nonzero elements each once, alpha being primitive.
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

/// The inverses: alpha^(255 - log e) for each nonzero `e`.
const fn inverses() -> [u8; 256] {
    let powers = powers();
    let logarithms = logarithms();
    let mut table = [0; 256];
    let mut element = 1;
    while element < 256 {
        table[element] = powers[ORDER - logarithms[element] as usize];
        element += 1;
    }
    table
}

/// The weights: the ones of the eight products `e * 2^b`, which are the
/// columns of the bit matrix of `e`.
const fn weights() -> [u32; 256] {
    let mut table = [0; 256];
    let mut element: u16 = 0;
    while element < 256 {
        let [low, _] = element.to_le_bytes();
        let mut ones = 0;
        let mut bit = 0;
        while bit < 8 {
            ones += product(low, 1 << bit).count_ones();
            bit += 1;
        }
        table[low as usize] = ones;
        element += 1;
    }
    table
}

/// The product of two elements.
pub(crate) const fn product(factor: u8, other: u8) -> u8 {
    if factor == 0 || other == 0 {
        return 0;
    }
    POWERS[LOGARITHMS[factor as usize] as usize + LOGARITHMS[other as usize] as usize]
}

/// The multiplicative inverse of `element`; nought, which has none, is
/// answered with nought, a value no caller asks for (the matrices the code
/// inverts are invertible, `matrix::inverse`).
pub(crate) const fn inverse(element: u8) -> u8 {
    INVERSES[element as usize]
}

/// The ones in the bit matrix of `element`: the exclusive ors of packets
/// a multiplication by it costs.
pub(crate) const fn weight(element: u8) -> u32 {
    WEIGHTS[element as usize]
}

/// The bit matrix of the multiplication by `element`: entry `r` has bit
/// `b` set where bit `b` of a factor is summed into bit `r` of its
/// product, which is where bit `r` of `element * 2^b` is set.
pub(crate) const fn bit_matrix(element: u8) -> [u8; 8] {
    let mut rows = [0; 8];
    let mut bit = 0;
    while bit < 8 {
        let column = product(element, 1 << bit);
        let mut row = 0;
        while row < 8 {
            rows[row] |= ((column >> row) & 1) << bit;
            row += 1;
        }
        bit += 1;
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::{
        INVERSES, LOGARITHMS, POWERS, WEIGHTS, bit_matrix, inverse, inverses, logarithms, powers,
        product, weight, weights,
    };

    /// The product by the definition: shift and add, reducing by the
    /// primitive polynomial at each step (Russian peasant multiplication),
    /// with no table.
    fn reference_product(factor: u8, other: u8) -> u8 {
        let mut result: u16 = 0;
        let mut factor = u16::from(factor);
        let mut other = other;
        while other != 0 {
            if other & 1 == 1 {
                result ^= factor;
            }
            factor <<= 1;
            if factor & 0x100 != 0 {
                factor ^= 0x11d;
            }
            other >>= 1;
        }
        let [low, _] = result.to_le_bytes();
        low
    }

    /// Verifies: REQ-ERASURE-16. Technique: exhaustive, differential.
    /// Oracle: reference -- shift-and-add multiplication without tables.
    #[test]
    fn every_product_of_the_field_is_the_shift_and_add_product() {
        for factor in 0..=u8::MAX {
            for other in 0..=u8::MAX {
                assert_eq!(
                    product(factor, other),
                    reference_product(factor, other),
                    "{factor} * {other}"
                );
            }
        }
    }

    /// Verifies: REQ-ERASURE-16. Technique: exhaustive. Oracle:
    /// specification -- the field's axioms: commutativity, associativity,
    /// distributivity over the exclusive or, and one the identity.
    #[test]
    fn the_field_s_axioms_hold_for_every_element() {
        for first in 0..=u8::MAX {
            assert_eq!(product(first, 1), first);
            assert_eq!(product(first, 0), 0);
            for second in 0..=u8::MAX {
                assert_eq!(product(first, second), product(second, first));
            }
        }
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let both = product(first, second);
                for third in 0..=u8::MAX {
                    assert_eq!(product(both, third), product(first, product(second, third)));
                    assert_eq!(product(first, second ^ third), both ^ product(first, third));
                }
            }
        }
    }

    /// Verifies: REQ-ERASURE-16. Technique: exhaustive, differential.
    /// Oracle: reference -- each table, made again at run time, holds its
    /// definition by shift and add: alpha^i, the logarithm that gives each
    /// element back, the inverse, and the ones of the eight products by
    /// the powers of two; and the compiler's tables are those.
    #[test]
    fn every_table_holds_its_definition_however_it_is_made() {
        let (made_powers, made_logarithms) = (powers(), logarithms());
        let (made_inverses, made_weights) = (inverses(), weights());
        let mut power = 1;
        for (exponent, &made) in made_powers.iter().enumerate() {
            assert_eq!(made, power, "alpha^{exponent}");
            power = reference_product(power, 2);
        }
        for element in 1..=u8::MAX {
            let place = usize::from(element);
            assert_eq!(made_powers[usize::from(made_logarithms[place])], element);
            assert_eq!(reference_product(element, made_inverses[place]), 1);
        }
        for element in 0..=u8::MAX {
            let ones: u32 = (0..8)
                .map(|bit| reference_product(element, 1 << bit).count_ones())
                .sum();
            assert_eq!(made_weights[usize::from(element)], ones, "{element}");
        }
        assert_eq!(
            (made_powers, made_logarithms, made_inverses, made_weights),
            (POWERS, LOGARITHMS, INVERSES, WEIGHTS)
        );
    }

    /// Verifies: REQ-ERASURE-16. Technique: exhaustive. Oracle:
    /// specification -- e * e^-1 = 1 for every nonzero e, and nought's
    /// answer nought.
    #[test]
    fn every_nonzero_element_times_its_inverse_is_one() {
        assert_eq!(inverse(0), 0);
        for element in 1..=u8::MAX {
            assert_eq!(product(element, inverse(element)), 1, "{element}");
        }
    }

    /// Verifies: REQ-ERASURE-16. Technique: exhaustive, differential.
    /// Oracle: reference -- the bit matrix applied to every byte by its
    /// definition gives the shift-and-add product, and its weight is its
    /// count of ones.
    #[test]
    fn every_bit_matrix_multiplies_every_byte_as_the_field_does() {
        for element in 0..=u8::MAX {
            let rows = bit_matrix(element);
            assert_eq!(
                weight(element),
                rows.iter().map(|row| row.count_ones()).sum::<u32>(),
                "{element}"
            );
            for factor in 0..=u8::MAX {
                let mut result = 0;
                for (row, bits) in rows.iter().enumerate() {
                    let parity = (bits & factor).count_ones() & 1;
                    result |= u8::try_from(parity).unwrap_or(0) << row;
                }
                assert_eq!(result, reference_product(element, factor));
            }
        }
    }
}
