// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's non-cryptographic checksums and hashes, each computed once
//! (§5d rule 28): the CRCs its own code computes, one CRC-32 and one
//! CRC-16; and its one FNV-1a. A checksum or a hash here finds a change,
//! never an attacker: what must withstand one is a SHA-256
//! (`atomos-cryptography`).
//!
//! A cyclic redundancy check divides the bytes, as a polynomial over the
//! field of two elements, by a generator and keeps the remainder. Two
//! generators of 32 bits are in use, both in their reflected form, which
//! processes a byte's least significant bit first:
//!
//! - [`IEEE`], 0xEDB88320 (IEEE 802.3): what a GUID partition table, a PNG
//!   chunk and a ZIP member are checked with;
//! - [`CASTAGNOLI`], 0x82F63B78 (RFC 7143's CRC-32C): what btrfs checksums
//!   its blocks and hashes its names with -- its one user, the btrfs
//!   writer, a stand-in that roadmap M19.12 removes, and this polynomial
//!   with it unless another user has come by then.
//!
//! The register is started at all ones and inverted at the end
//! ([`Crc32::checksum`]), as every one of those formats asks; btrfs's name
//! hash wants the register itself from a seed of its own
//! ([`Crc32::update`]).
//!
//! One generator of 16 bits is in use, in its normal form, which processes
//! a byte's most significant bit first: [`ITU_T`], ITU-T V.41's
//! x^16 + x^12 + x^5 + 1, which ECMA-167 checks a descriptor's tag with
//! (3/7.2.6), its register started at nought and nothing inverted
//! ([`Crc16::checksum`]).
//!
//! **Slicing by eight.** The bitwise definition costs eight shifts a byte.
//! A table of the remainders of the 256 bytes takes a byte a step; eight
//! tables -- the remainder of a byte followed by zero to seven zero bytes
//! -- take eight bytes a step, each looked up independently (Kounavis and
//! Berry, 2005). The CRC-16, which checks descriptors of a few hundred
//! bytes, takes a byte a step from the first table alone. The tables are
//! made by the compiler from the polynomial, so nothing is computed at run
//! time and no table is written by hand.
//!
//! ```
//! // The check value of each catalogue: the CRC of the nine ASCII digits.
//! assert_eq!(atomos_checksum::IEEE.checksum(b"123456789"), 0xCBF4_3926);
//! assert_eq!(atomos_checksum::ITU_T.checksum(b"123456789"), 0x31C3);
//! ```
//!
//! **FNV-1a** ([`fnv`]), the workspace's one non-cryptographic hash beside
//! the CRCs (roadmap M0.296): what a cache epoch is made of, and what a
//! cache root's file, a USB device's mark, a QEMU test's directory, the
//! seed of the search for unsteady tests and the synthetic project's
//! fingerprint are named by. A leaf on nothing, so that a service of the
//! product names a thing by it without linking a reader of Cargo's files.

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

/// A CRC-16 of one polynomial in its normal form: its table.
#[derive(Debug)]
pub struct Crc16 {
    table: [u16; 256],
}

/// CRC-16 of ITU-T V.41's polynomial x^16 + x^12 + x^5 + 1, 0x1021, the
/// most significant bit first, from nought and nothing inverted: what
/// ECMA-167 checks a descriptor's tag with (1/7.2.6, 3/7.2.6), and the CRC
/// catalogue's CRC-16/XMODEM.
pub static ITU_T: Crc16 = Crc16::normal(0x1021);

impl Crc16 {
    /// The table of `polynomial` in its normal form: the remainder of each
    /// byte, as the most significant of sixteen bits.
    #[must_use]
    pub const fn normal(polynomial: u16) -> Self {
        let mut table = [0_u16; 256];
        let mut byte: u16 = 0;
        while byte < 256 {
            let mut remainder = byte << 8;
            let mut bit = 0;
            while bit < 8 {
                remainder = if remainder & 0x8000 == 0 {
                    remainder << 1
                } else {
                    (remainder << 1) ^ polynomial
                };
                bit += 1;
            }
            table[byte as usize] = remainder;
            byte += 1;
        }
        Self { table }
    }

    /// The register after `bytes`, from `register`, with nothing inverted:
    /// a checksum carried on over bytes that come in parts.
    #[must_use]
    pub fn update(&self, register: u16, bytes: &[u8]) -> u16 {
        bytes.iter().fold(register, |register, byte| {
            (register << 8) ^ self.table[usize::from(register.to_be_bytes()[0] ^ byte)]
        })
    }

    /// The checksum of `bytes`: the register started at nought, nothing
    /// inverted at the end, as ECMA-167 asks.
    #[must_use]
    pub fn checksum(&self, bytes: &[u8]) -> u16 {
        self.update(0, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{CASTAGNOLI, Crc16, Crc32, IEEE, ITU_T};

    /// Verifies: REQ-FORMAT-251 (the CRC-16's; the CRC-32s' rows are owed).
    /// Technique: partition, one case per catalogue entry. Oracle: specification --
    /// each catalogue's check value, the CRC of the nine ASCII digits.
    #[test]
    fn the_published_check_values_hold() {
        // The check value of each catalogue: the CRC of the nine ASCII
        // digits "123456789".
        assert_eq!(IEEE.checksum(b"123456789"), 0xCBF4_3926);
        assert_eq!(CASTAGNOLI.checksum(b"123456789"), 0xE306_9283);
        assert_eq!(IEEE.checksum(b""), 0);
        assert_eq!(CASTAGNOLI.checksum(b""), 0);
        // CRC-16/XMODEM's: poly 0x1021, init 0, refin and refout false,
        // xorout 0, check 0x31C3.
        assert_eq!(ITU_T.checksum(b"123456789"), 0x31C3);
        assert_eq!(ITU_T.checksum(b""), 0);
    }

    /// Verifies: REQ-FORMAT-251.
    /// Technique: partition, the standard's own case. Oracle: specification --
    /// ECMA-167 3rd edition, 1/7.2.6: "the CRC of the three bytes #70 #6A
    /// #77 is #3299".
    #[test]
    fn the_crc_16_of_ecma_167_s_worked_example_is_its_value() {
        assert_eq!(ITU_T.checksum(&[0x70, 0x6A, 0x77]), 0x3299);
    }

    #[test]
    fn a_table_made_at_run_time_is_the_static_one() {
        let made = Crc32::reflected(0xEDB8_8320);
        assert_eq!(made.tables, IEEE.tables);
        assert_eq!(IEEE.tables[0][1], 0x7707_3096);
        let made = Crc16::normal(0x1021);
        assert_eq!(made.table, ITU_T.table);
        // The remainder of one bit, the lowest of the first byte: the
        // polynomial itself.
        assert_eq!(ITU_T.table[1], 0x1021);
    }
}
