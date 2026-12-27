// SPDX-License-Identifier: Apache-2.0

//! The one CRC-32 of atomos and its one FNV-1a (§5d rule 28).
//!
//! A cyclic redundancy check divides the bytes, as a polynomial over the
//! field of two elements, by a generator and keeps the remainder. Two
//! generators are in use, both in their reflected form, which processes a
//! byte's least significant bit first:
//!
//! - [`IEEE`], 0xEDB88320 (IEEE 802.3): what a GUID partition table, a PNG
//!   chunk and a ZIP member are checked with;
//! - [`CASTAGNOLI`], 0x82F63B78 (RFC 3720's CRC-32C): what btrfs checksums
//!   its blocks and hashes its names with -- its one user, the btrfs
//!   writer, a stand-in that roadmap M19.12 removes, and this polynomial
//!   with it unless another user has come by then.
//!
//! The register is started at all ones and inverted at the end
//! ([`Crc32::checksum`]), as every one of those formats asks; btrfs's name
//! hash wants the register itself from a seed of its own
//! ([`Crc32::update`]).
//!
//! **Slicing by eight.** The bitwise definition costs eight shifts a byte.
//! A table of the remainders of the 256 bytes takes a byte a step; eight
//! tables -- the remainder of a byte followed by zero to seven zero bytes
//! -- take eight bytes a step, each looked up independently (Kounavis and
//! Berry, 2005). The tables are made by the compiler from the polynomial,
//! so nothing is computed at run time and no table is written by hand.
//!
//! **FNV-1a** ([`fnv`]), the workspace's one non-cryptographic hash beside
//! the CRCs (roadmap M0.296): what a cache epoch is made of, and what a
//! cache root's file, a USB device's mark and a QEMU test's directory are
//! named by. A leaf on nothing, so that a service of the product names a
//! thing by it without linking a reader of Cargo's files.

#![forbid(unsafe_code)]

pub mod fnv;

/// A CRC-32 of one reflected polynomial: its eight tables.
#[derive(Debug)]
pub struct Crc32 {
    tables: [[u32; 256]; 8],
}

/// CRC-32 of the reflected IEEE 802.3 polynomial, 0xEDB88320: GPT, PNG,
/// ZIP, zlib and Ethernet.
pub static IEEE: Crc32 = Crc32::reflected(0xEDB8_8320);

/// CRC-32C of the reflected Castagnoli polynomial, 0x82F63B78: btrfs,
/// iSCSI and ext4's metadata.
pub static CASTAGNOLI: Crc32 = Crc32::reflected(0x82F6_3B78);

impl Crc32 {
    /// The tables of the reflected `polynomial`: the first the remainder
    /// of each byte, each further one that of the byte followed by one
    /// more zero byte.
    #[must_use]
    pub const fn reflected(polynomial: u32) -> Self {
        let mut tables = [[0_u32; 256]; 8];
        let mut byte: u32 = 0;
        while byte < 256 {
            let mut remainder = byte;
            let mut bit = 0;
            while bit < 8 {
                remainder = if remainder & 1 == 1 {
                    (remainder >> 1) ^ polynomial
                } else {
                    remainder >> 1
                };
                bit += 1;
            }
            tables[0][byte as usize] = remainder;
            byte += 1;
        }
        let mut slice = 1;
        while slice < 8 {
            let mut byte = 0;
            while byte < 256 {
                let before = tables[slice - 1][byte];
                tables[slice][byte] = (before >> 8) ^ tables[0][(before & 0xff) as usize];
                byte += 1;
            }
            slice += 1;
        }
        Self { tables }
    }

    /// The register after `bytes`, from `register`, with nothing inverted:
    /// a checksum carried on over bytes that come in parts, or a hash with
    /// a seed of its own.
    #[must_use]
    pub fn update(&self, register: u32, bytes: &[u8]) -> u32 {
        let [first, second, third, fourth, fifth, sixth, seventh, eighth] = &self.tables;
        let (blocks, rest) = bytes.as_chunks::<8>();
        let mut register = register;
        for block in blocks {
            let low = register ^ u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
            register = eighth[usize::from(low.to_le_bytes()[0])]
                ^ seventh[usize::from(low.to_le_bytes()[1])]
                ^ sixth[usize::from(low.to_le_bytes()[2])]
                ^ fifth[usize::from(low.to_le_bytes()[3])]
                ^ fourth[usize::from(block[4])]
                ^ third[usize::from(block[5])]
                ^ second[usize::from(block[6])]
                ^ first[usize::from(block[7])];
        }
        for byte in rest {
            register = (register >> 8) ^ first[usize::from(register.to_le_bytes()[0] ^ byte)];
        }
        register
    }

    /// The checksum of `bytes`: the register started at all ones and
    /// inverted at the end.
    #[must_use]
    pub fn checksum(&self, bytes: &[u8]) -> u32 {
        !self.update(!0, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{CASTAGNOLI, Crc32, IEEE};

    #[test]
    fn the_published_check_values_hold() {
        // The check value of each catalogue: the CRC of the nine ASCII
        // digits "123456789".
        assert_eq!(IEEE.checksum(b"123456789"), 0xCBF4_3926);
        assert_eq!(CASTAGNOLI.checksum(b"123456789"), 0xE306_9283);
        assert_eq!(IEEE.checksum(b""), 0);
        assert_eq!(CASTAGNOLI.checksum(b""), 0);
    }

    #[test]
    fn a_table_made_at_run_time_is_the_static_one() {
        let made = Crc32::reflected(0xEDB8_8320);
        assert_eq!(made.tables, IEEE.tables);
        assert_eq!(IEEE.tables[0][1], 0x7707_3096);
    }
}
