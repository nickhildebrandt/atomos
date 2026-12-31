// SPDX-License-Identifier: MIT OR Apache-2.0

//! The tables against the definition: for any bytes, read eight at a step
//! or one, whole or in parts, the CRC is the bitwise long division's.

mod common;

use atomos_checksum::{CASTAGNOLI, Crc32, IEEE, ITU_T};
use proptest::prelude::*;

use common::bitwise;

/// The register after `bytes` by the definition of a CRC in its normal
/// form: the long division by `polynomial`, the most significant bit
/// first, a bit at a time.
fn normal_bitwise(polynomial: u16, register: u16, bytes: &[u8]) -> u16 {
    let mut register = register;
    for byte in bytes {
        register ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            register = if register & 0x8000 == 0 {
                register << 1
            } else {
                (register << 1) ^ polynomial
            };
        }
    }
    register
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_tables_agree_with_the_bitwise_definition(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        seed in any::<u32>(),
    ) {
        let catalogues: [(&Crc32, u32); 2] = [(&IEEE, 0xEDB8_8320), (&CASTAGNOLI, 0x82F6_3B78)];
        for (crc, polynomial) in catalogues {
            prop_assert_eq!(crc.update(seed, &bytes), bitwise(polynomial, seed, &bytes));
            prop_assert_eq!(crc.checksum(&bytes), !bitwise(polynomial, !0, &bytes));
        }
    }

    /// Verifies: REQ-FORMAT-251.
    /// Technique: property. Oracle: specification -- the long division
    /// ECMA-167 3/7.2.6 defines, x^16 + x^12 + x^5 + 1 from nought, the
    /// most significant bit first.
    #[test]
    fn the_crc_16_s_table_agrees_with_the_bitwise_definition(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        seed in any::<u16>(),
    ) {
        prop_assert_eq!(ITU_T.update(seed, &bytes), normal_bitwise(0x1021, seed, &bytes));
        prop_assert_eq!(ITU_T.checksum(&bytes), normal_bitwise(0x1021, 0, &bytes));
    }

    #[test]
    fn a_checksum_carried_over_parts_is_the_whole_ones(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        split in any::<prop::sample::Index>(),
    ) {
        let (head, tail) = bytes.split_at(split.index(bytes.len() + 1));
        prop_assert_eq!(!IEEE.update(IEEE.update(!0, head), tail), IEEE.checksum(&bytes));
        prop_assert_eq!(ITU_T.update(ITU_T.update(0, head), tail), ITU_T.checksum(&bytes));
    }
}
