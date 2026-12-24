// SPDX-License-Identifier: Apache-2.0

//! The tables against the definition: for any bytes, read eight at a step
//! or one, whole or in parts, the CRC is the bitwise long division's.

mod common;

use atomos_crc::{CASTAGNOLI, Crc32, IEEE};
use proptest::prelude::*;

use common::bitwise;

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

    #[test]
    fn a_checksum_carried_over_parts_is_the_whole_ones(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        split in any::<prop::sample::Index>(),
    ) {
        let (head, tail) = bytes.split_at(split.index(bytes.len() + 1));
        prop_assert_eq!(!IEEE.update(IEEE.update(!0, head), tail), IEEE.checksum(&bytes));
    }
}
