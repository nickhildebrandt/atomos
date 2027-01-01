// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `tests/lexical/math.rs`; changed for atomos, its tests
//! named for what they hold and its limb 64 bits.
//!
//! The big integer's arithmetic on its limbs: comparison, its high 64
//! bits, its bit length, addition and multiplication by a small integer,
//! and the left shift. The limb is 64 bits wide, as atomos-json builds it
//! on every target, so upstream's 32-bit variant of the helper is not
//! ported.

use std::cmp;

use crate::lexical::math::{Limb, Math};

/// A big integer of its limbs alone, least significant first.
#[derive(Clone, Default)]
struct Limbs {
    /// The limbs.
    data: Vec<Limb>,
}

impl Math for Limbs {
    fn data(&self) -> &Vec<Limb> {
        &self.data
    }

    fn data_mut(&mut self) -> &mut Vec<Limb> {
        &mut self.data
    }
}

/// The limbs of the number whose 32-bit words, least significant first,
/// are `x`.
fn from_u32(x: &[u32]) -> Vec<Limb> {
    x.chunks(2)
        .map(|words| {
            words
                .iter()
                .rev()
                .fold(0, |limb, word| (limb << 32) | Limb::from(*word))
        })
        .collect()
}

/// The big integer whose 32-bit words, least significant first, are `x`.
fn limbs(x: &[u32]) -> Limbs {
    Limbs { data: from_u32(x) }
}

/// Big integers compare by their most significant limb first, a longer
/// one being the greater.
#[test]
fn big_integers_compare_from_their_most_significant_limb() {
    let pairs: [(&[u32], &[u32]); 4] = [
        // Simple.
        (&[1], &[2]),
        // Of different lengths.
        (&[2], &[5, 1]),
        // The most significant limb decides.
        (&[6, 2, 8], &[5, 1, 9]),
        // Again, against a greater least significant word.
        (&[4294967295, 0, 9], &[0, 1, 9]),
    ];
    for (less, greater) in pairs {
        let (x, y) = (limbs(less), limbs(greater));
        assert_eq!(x.compare(&y), cmp::Ordering::Less);
        assert_eq!(x.compare(&x), cmp::Ordering::Equal);
        assert_eq!(y.compare(&x), cmp::Ordering::Greater);
    }
}

/// A big integer's high 64 bits are its value shifted up to the top bit,
/// with no bit left below them.
#[test]
fn the_high_64_bits_are_shifted_up_to_the_top_bit() {
    assert_eq!(Limbs::from_u64(0xA).hi64(), (0xA000000000000000, false));
    assert_eq!(Limbs::from_u64(0xAB).hi64(), (0xAB00000000000000, false));
    assert_eq!(
        Limbs::from_u64(0xAB00000000).hi64(),
        (0xAB00000000000000, false)
    );
    assert_eq!(
        Limbs::from_u64(0xA23456789A).hi64(),
        (0xA23456789A000000, false)
    );
}

/// A big integer's bit length counts up to its most significant set bit.
#[test]
fn the_bit_length_counts_up_to_the_top_set_bit() {
    assert_eq!(limbs(&[0, 0, 0, 1]).bit_length(), 97);
    assert_eq!(limbs(&[0, 0, 0, 3]).bit_length(), 98);
    assert_eq!(limbs(&[1 << 31]).bit_length(), 32);
}

/// Adding a small integer carries into the next limb, and into a new one
/// past the last.
#[test]
fn adding_a_small_integer_carries_across_limbs() {
    // An overflow of the one word.
    let mut x = limbs(&[4294967295]);
    x.iadd_small(5);
    assert_eq!(x.data, from_u32(&[4, 1]));

    // No overflow.
    let mut x = limbs(&[5]);
    x.iadd_small(7);
    assert_eq!(x.data, from_u32(&[12]));

    // One carry, within the limb.
    let mut x = Limbs::from_u64(0x80000000FFFFFFFF);
    x.iadd_small(7);
    assert_eq!(x.data, from_u32(&[6, 0x80000001]));

    // An overflow of the limb.
    let mut x = Limbs::from_u64(0xFFFFFFFFFFFFFFFF);
    x.iadd_small(7);
    assert_eq!(x.data, from_u32(&[6, 0, 1]));
}

/// Multiplying by a small integer carries into the next limb, and into a
/// new one past the last.
#[test]
fn multiplying_by_a_small_integer_carries_across_limbs() {
    let cases: [(Limbs, &[u32]); 5] = [
        // No overflow, one word.
        (limbs(&[5]), &[35]),
        // No overflow, two words.
        (Limbs::from_u64(0x4000000040000), &[0x00140000, 0x140000]),
        // An overflow, one carry.
        (limbs(&[0x33333334]), &[4, 1]),
        // An overflow, one carry within the limb.
        (Limbs::from_u64(0x133333334), &[4, 6]),
        // An overflow, two carries.
        (Limbs::from_u64(0x3333333333333334), &[4, 0, 1]),
    ];
    let factors = [7, 5, 5, 5, 5];
    for ((mut x, expected), factor) in cases.into_iter().zip(factors) {
        x.imul_small(factor);
        assert_eq!(x.data, from_u32(expected));
    }
}

/// Shifting left moves bits across limbs, by whole words and by parts of
/// one.
#[test]
fn shifting_left_moves_bits_across_limbs() {
    // The pattern of `''.join(["1" + "0" * i for i in range(20)])`.
    let mut big = limbs(&[0xD2210408]);
    big.ishl(5);
    assert_eq!(big.data, from_u32(&[0x44208100, 0x1A]));
    big.ishl(32);
    assert_eq!(big.data, from_u32(&[0, 0x44208100, 0x1A]));
    big.ishl(27);
    assert_eq!(big.data, from_u32(&[0, 0, 0xD2210408]));

    // 96 bits of the same pattern.
    let mut big = limbs(&[0x20020010, 0x8040100, 0xD2210408]);
    big.ishl(5);
    assert_eq!(big.data, from_u32(&[0x400200, 0x802004, 0x44208101, 0x1A]));
    big.ishl(32);
    assert_eq!(
        big.data,
        from_u32(&[0, 0x400200, 0x802004, 0x44208101, 0x1A])
    );
    big.ishl(27);
    assert_eq!(
        big.data,
        from_u32(&[0, 0, 0x20020010, 0x8040100, 0xD2210408])
    );
}

/// Zero is the big integer of no limbs: its high bits are 0 with none
/// below them, and a shift by whole limbs leaves it without any. atomos's
/// own, beside upstream's.
#[test]
fn zero_is_the_big_integer_of_no_limbs() {
    let mut zero = Limbs::from_u64(0);
    assert_eq!(zero.data, Vec::<Limb>::new());
    assert_eq!(zero.hi64(), (0, false));
    zero.ishl(128);
    assert_eq!(zero.data, Vec::<Limb>::new());
}

/// Of two big integers of unlike lengths, the longer is the greater,
/// whatever their limbs. atomos's own, beside upstream's.
#[test]
fn the_longer_big_integer_is_the_greater() {
    let (short, long) = (limbs(&[u32::MAX, u32::MAX]), limbs(&[0, 0, 1]));
    assert_eq!(short.compare(&long), cmp::Ordering::Less);
    assert_eq!(long.compare(&short), cmp::Ordering::Greater);
}
