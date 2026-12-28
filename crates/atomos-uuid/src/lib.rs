// SPDX-License-Identifier: Apache-2.0

//! The one UUID of atomos (RFC 9562): sixteen bytes, read from and written
//! as the text `8-4-4-4-12`, and stored as UEFI stores a GUID.
//!
//! **The text.** Thirty-two hexadecimal digits in five groups of 8, 4, 4,
//! 4 and 12, parted by hyphens (RFC 9562 §4): read in either case, as the
//! specification's ABNF allows, and written in lower case, as it
//! recommends and as the kernel and `blkid` say a partition's. Anything
//! else is refused at its character ([`Unread`]), so that a caller says
//! where a line went wrong.
//!
//! **The two byte orders.** A UUID's bytes are those its text writes, in
//! that order ([`Uuid::bytes`]). UEFI stores an `EFI_GUID` with its first
//! three groups little-endian and the last two as written (UEFI 2.10,
//! Appendix A): what a GUID partition table, a boot entry and a firmware's
//! event log hold. A table whose type GUIDs are byte-reversed is well
//! formed and names every partition as something else, so the conversion
//! is here, once: [`Uuid::gpt_bytes`] and [`Uuid::from_gpt_bytes`].
//!
//! A leaf on nothing of the workspace's, so that PID 1 and every crate that
//! reads or writes a UUID reach the one reader (coretech-r5, strand E).
//!
//! The EFI System Partition's type, as the specification writes it and as
//! a table stores it:
//!
//! ```
//! use atomos_uuid::Uuid;
//!
//! let esp: Uuid = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B".parse()?;
//! assert_eq!(esp.to_string(), "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
//! assert_eq!(
//!     esp.gpt_bytes()[..4],
//!     [0x28, 0x73, 0x2A, 0xC1],
//! );
//! assert_eq!(Uuid::from_gpt_bytes(esp.gpt_bytes()), esp);
//! # Ok::<(), atomos_uuid::Unread>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;

/// A UUID: its sixteen bytes in the order its text writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid([u8; 16]);

/// Where each hyphen of the text stands: after the groups of 8, 4, 4 and
/// 4 digits.
const HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// How long the text is: thirty-two digits and four hyphens.
const LENGTH: usize = 36;

/// A text that is no UUID, said at the place it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// Not thirty-six characters long.
    #[error("a UUID is 36 characters, 8-4-4-4-12 hexadecimal digits, not {0}")]
    Length(usize),
    /// A character that is not what its place holds.
    #[error("character {at} of the UUID is {found:?}, where it has {expected}")]
    Character {
        /// Its place, counted from 1.
        at: usize,
        /// What stands there.
        found: char,
        /// What the place holds: a hexadecimal digit, or a hyphen.
        expected: &'static str,
    },
}

impl Uuid {
    /// The UUID of these sixteen bytes, in the order its text writes them.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Its sixteen bytes, in the order its text writes them.
    #[must_use]
    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }

    /// Its sixteen bytes as UEFI stores an `EFI_GUID`: the first three
    /// groups little-endian, the last two as written (UEFI 2.10,
    /// Appendix A).
    #[must_use]
    pub const fn gpt_bytes(self) -> [u8; 16] {
        swapped(self.0)
    }

    /// The UUID of sixteen bytes stored as UEFI stores an `EFI_GUID`.
    #[must_use]
    pub const fn from_gpt_bytes(stored: [u8; 16]) -> Self {
        Self(swapped(stored))
    }

    /// The UUID `text` writes: `8-4-4-4-12` hexadecimal digits, in either
    /// case.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a text of another length, or with a character that
    /// is not what its place holds: the first of them.
    pub fn read(text: &str) -> Result<Self, Unread> {
        let length = text.chars().count();
        if length != LENGTH {
            return Err(Unread::Length(length));
        }
        let mut bytes = [0u8; 16];
        let mut held = 0;
        for (at, found) in text.chars().enumerate() {
            if HYPHENS.contains(&at) {
                if found != '-' {
                    return Err(Unread::Character {
                        at: at + 1,
                        found,
                        expected: "a hyphen",
                    });
                }
                continue;
            }
            let Some(digit) = found.to_digit(16) else {
                return Err(Unread::Character {
                    at: at + 1,
                    found,
                    expected: "a hexadecimal digit",
                });
            };
            // The high digit of a byte first, then the low (RFC 9562 §4).
            if let Some(byte) = bytes.get_mut(held / 2) {
                *byte = (*byte << 4) | u8::try_from(digit).unwrap_or_default();
            }
            held += 1;
        }
        Ok(Self(bytes))
    }
}

/// `bytes` with its first three groups reversed: the one conversion
/// between the written order and UEFI's, its own inverse.
const fn swapped(bytes: [u8; 16]) -> [u8; 16] {
    [
        bytes[3], bytes[2], bytes[1], bytes[0], bytes[5], bytes[4], bytes[7], bytes[6], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]
}

impl fmt::Display for Uuid {
    /// The text `8-4-4-4-12`, in lower case (RFC 9562 §4).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = hex::encode(self.0);
        write!(
            formatter,
            "{}-{}-{}-{}-{}",
            &text[..8],
            &text[8..12],
            &text[12..16],
            &text[16..20],
            &text[20..]
        )
    }
}

impl FromStr for Uuid {
    type Err = Unread;

    /// [`Uuid::read`].
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::read(text)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Unread, Uuid};

    /// The EFI System Partition's type as UEFI 2.10 §5.3.3 writes it.
    const ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";

    /// Verifies: REQ-BOOT-51. Technique: known answer. Oracle: specification
    /// (UEFI 2.10 §5.3.3 and Appendix A; the Discoverable Partitions
    /// Specification).
    /// The ESP's and x86-64's root partition's type GUIDs, read as the
    /// specifications write them, are the bytes a table stores them as: the
    /// first three groups reversed, the last two as written.
    #[test]
    fn the_specifications_type_guids_are_stored_with_three_groups_reversed() {
        let esp = Uuid::read(ESP).expect("the ESP's type");
        assert_eq!(
            esp.gpt_bytes(),
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B,
            ]
        );
        assert_eq!(
            esp.bytes(),
            [
                0xC1, 0x2A, 0x73, 0x28, 0xF8, 0x1F, 0x11, 0xD2, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B,
            ]
        );
        let root = Uuid::read("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709").expect("the root's type");
        assert_eq!(
            root.gpt_bytes(),
            [
                0xE3, 0xBC, 0x68, 0x4F, 0xCD, 0xE8, 0xB1, 0x4D, 0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84,
                0xB7, 0x09,
            ]
        );
    }

    /// Verifies: REQ-BOOT-51. Technique: partition. Oracle: specification
    /// (RFC 9562 §4: the ABNF reads either case, and the text is written in
    /// lower case).
    /// Upper and lower case read alike, and the text written is lower case.
    #[test]
    fn either_case_reads_and_lower_case_is_written() {
        let upper = Uuid::read(ESP).expect("upper case");
        let lower: Uuid = ESP.to_ascii_lowercase().parse().expect("lower case");
        assert_eq!(upper, lower);
        assert_eq!(upper.to_string(), ESP.to_ascii_lowercase());
    }

    /// Verifies: REQ-BOOT-51. Technique: partition, boundary. Oracle:
    /// specification (RFC 9562 §4: thirty-two hexadecimal digits in groups of
    /// 8, 4, 4, 4 and 12, parted by hyphens).
    /// Each class of text that is no UUID is refused at the place it fails:
    /// one character short and one over, a digit where a hyphen stands, a
    /// hyphen where a digit stands, a letter beyond `f`, and a character of
    /// more than one byte, counted as a character.
    #[test]
    fn a_text_that_is_no_uuid_is_refused_at_its_character() {
        assert_eq!(Uuid::read(&ESP[..35]), Err(Unread::Length(35)));
        assert_eq!(Uuid::read(&format!("{ESP}0")), Err(Unread::Length(37)));
        assert_eq!(Uuid::read(""), Err(Unread::Length(0)));
        let hyphen = ESP.replacen('-', "0", 1);
        assert_eq!(
            Uuid::read(&hyphen),
            Err(Unread::Character {
                at: 9,
                found: '0',
                expected: "a hyphen",
            })
        );
        let digit = format!("-{}", &ESP[1..]);
        assert_eq!(
            Uuid::read(&digit),
            Err(Unread::Character {
                at: 1,
                found: '-',
                expected: "a hexadecimal digit",
            })
        );
        let letter = ESP.replace("BA4B", "BA4G");
        assert_eq!(
            Uuid::read(&letter),
            Err(Unread::Character {
                at: 23,
                found: 'G',
                expected: "a hexadecimal digit",
            })
        );
        let wide = format!("{}\u{e9}", &ESP[..35]);
        assert_eq!(
            Uuid::read(&wide),
            Err(Unread::Character {
                at: 36,
                found: '\u{e9}',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            Unread::Length(35).to_string(),
            "a UUID is 36 characters, 8-4-4-4-12 hexadecimal digits, not 35"
        );
        assert_eq!(
            Uuid::read(&letter).map_err(|unread| unread.to_string()),
            Err("character 23 of the UUID is 'G', where it has a hexadecimal digit".to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-51. Technique: property. Oracle: invariant
        /// (written then read is the identity; UEFI's order taken twice is
        /// the identity, and a stored GUID read back is the UUID it stores).
        #[test]
        fn written_then_read_and_stored_then_read_are_the_identity(bytes in any::<[u8; 16]>()) {
            let uuid = Uuid::from_bytes(bytes);
            prop_assert_eq!(Uuid::read(&uuid.to_string()), Ok(uuid));
            prop_assert_eq!(Uuid::from_gpt_bytes(uuid.gpt_bytes()), uuid);
            prop_assert_eq!(Uuid::from_gpt_bytes(bytes).gpt_bytes(), bytes);
            prop_assert_eq!(uuid.bytes(), bytes);
        }

        /// Verifies: REQ-BOOT-51. Technique: property. Oracle: invariant
        /// (whatever the text, the reader answers, and a text it reads is
        /// thirty-six characters long).
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,40}") {
            if Uuid::read(&text).is_ok() {
                prop_assert_eq!(text.chars().count(), 36);
            }
        }
    }
}
