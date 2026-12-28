// SPDX-License-Identifier: Apache-2.0

//! The one UUID of atomos (RFC 9562): sixteen bytes, read from and written
//! as the text `8-4-4-4-12`, and stored as UEFI stores a GUID.
//!
//! **The text.** Thirty-two hexadecimal digits in five groups of 8, 4, 4,
//! 4 and 12, parted by hyphens (RFC 9562 §4): read in either case, as the
//! specification's ABNF allows, and written in lower case, as it
//! recommends and as the kernel and `blkid` say a partition's. A format
//! that holds its UUIDs in lower case alone -- a schema's pattern, a
//! settings key with one way to say it -- reads them by
//! [`Uuid::read_lower_case`]. Anything else is refused at its character
//! ([`Unread`]), so that a caller says where a line went wrong. The URN
//! (`urn:uuid:` and the text, RFC 9562 §4), which IPP and DNS-SD name a
//! device or a job by, is read by [`Uuid::read_urn`] and written by
//! [`Uuid::urn`].
//!
//! **The two byte orders.** A UUID's bytes are those its text writes, in
//! that order ([`Uuid::bytes`]). UEFI stores an `EFI_GUID` with its first
//! three groups little-endian and the last two as written (UEFI 2.10,
//! Appendix A): what a GUID partition table, a boot entry and a firmware's
//! event log hold. A table whose type GUIDs are byte-reversed is well
//! formed and names every partition as something else, so the conversion
//! is here, once: [`Uuid::gpt_bytes`] and [`Uuid::from_gpt_bytes`].
//!
//! **Made ones.** A random UUID is version 4 and one derived from a
//! digest version 8 (RFC 9562 §5.4, §5.8): [`Uuid::new_v4`] and
//! [`Uuid::new_v8`] set the version and the variant over the bytes a
//! caller drew or derived, so that no caller sets the bits by hand.
//!
//! **The machine's ID** ([`MachineId`]) is the same sixteen bytes in the
//! form `machine-id(5)` writes them: thirty-two lower-case digits and no
//! hyphens, never all noughts.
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

mod machine_id;

use std::fmt;
use std::str::FromStr;

pub use machine_id::{MachineId, UnreadMachineId};

/// A UUID: its sixteen bytes in the order its text writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid([u8; 16]);

/// Where each hyphen of the text stands: after the groups of 8, 4, 4 and
/// 4 digits.
const HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// How long the text is: thirty-two digits and four hyphens.
const LENGTH: usize = 36;

/// What a URN of a UUID begins with (RFC 9562 §4): the scheme and the
/// namespace, each read in either case (RFC 8141 §3.1).
const URN: &str = "urn:uuid:";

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
    /// A URN that does not begin `urn:uuid:`.
    #[error("a UUID's URN begins `urn:uuid:`")]
    Unprefixed,
}

/// Which letters a reader takes for the digits ten to fifteen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Case {
    /// `a` to `f` and `A` to `F`, as RFC 9562's ABNF reads them.
    Either,
    /// `a` to `f` alone, as the text is written.
    Lower,
}

impl Case {
    /// What a place of a digit holds, as a refusal says it.
    const fn expected(self) -> &'static str {
        match self {
            Self::Either => "a hexadecimal digit",
            Self::Lower => "a lower-case hexadecimal digit",
        }
    }

    /// Whether this case takes `found` for a digit.
    pub(crate) const fn takes(self, found: char) -> bool {
        matches!(
            (found, self),
            ('0'..='9' | 'a'..='f', _) | ('A'..='F', Self::Either)
        )
    }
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

    /// A random UUID (RFC 9562 §5.4): version 4 and the variant of RFC
    /// 9562 set over the 122 other bits of `random`, which the caller drew
    /// from the system's random source.
    #[must_use]
    pub const fn new_v4(random: [u8; 16]) -> Self {
        Self::versioned(random, 4)
    }

    /// A UUID of the caller's own layout (RFC 9562 §5.8): version 8 and the
    /// variant set over the 122 other bits of `custom` -- the first bytes of
    /// a digest of what the UUID names, so that the same thing is named the
    /// same each time.
    #[must_use]
    pub const fn new_v8(custom: [u8; 16]) -> Self {
        Self::versioned(custom, 8)
    }

    /// Its version: the high four bits of its seventh byte (RFC 9562 §4.2).
    #[must_use]
    pub const fn version(self) -> u8 {
        self.0[6] >> 4
    }

    /// `bytes` with `version` in the high four bits of the seventh byte and
    /// the variant `10` in the high two bits of the ninth (RFC 9562 §4.1,
    /// §4.2).
    const fn versioned(mut bytes: [u8; 16], version: u8) -> Self {
        bytes[6] = (bytes[6] & 0x0F) | (version << 4);
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Self(bytes)
    }

    /// The UUID `text` writes: `8-4-4-4-12` hexadecimal digits, in either
    /// case.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a text of another length, or with a character that
    /// is not what its place holds: the first of them.
    pub fn read(text: &str) -> Result<Self, Unread> {
        read_in(text, Case::Either)
    }

    /// The UUID `text` writes as this type writes one: `8-4-4-4-12`
    /// hexadecimal digits in lower case, for a format that holds its UUIDs
    /// in that one form.
    ///
    /// # Errors
    ///
    /// [`Unread`] as [`Uuid::read`], and for an upper-case letter at its
    /// place.
    pub fn read_lower_case(text: &str) -> Result<Self, Unread> {
        read_in(text, Case::Lower)
    }

    /// Whether `text` is a UUID as this type writes one -- what
    /// [`Uuid::read_lower_case`] reads -- answered by a `const fn`, for a
    /// table of UUIDs the build itself checks.
    #[must_use]
    pub const fn is_lower_case_text(text: &str) -> bool {
        let bytes = text.as_bytes();
        if bytes.len() != LENGTH {
            return false;
        }
        let mut at = 0;
        while at < LENGTH {
            let fits =
                if at == HYPHENS[0] || at == HYPHENS[1] || at == HYPHENS[2] || at == HYPHENS[3] {
                    bytes[at] == b'-'
                } else {
                    matches!(bytes[at], b'0'..=b'9' | b'a'..=b'f')
                };
            if !fits {
                return false;
            }
            at += 1;
        }
        true
    }

    /// The UUID of its URN (RFC 9562 §4): `urn:uuid:`, in either case, and
    /// the text [`Uuid::read`] reads. A place a refusal names is counted
    /// over the whole URN.
    ///
    /// # Errors
    ///
    /// [`Unread::Unprefixed`] for a text that does not begin `urn:uuid:`,
    /// and [`Unread`] as [`Uuid::read`] for what follows it.
    pub fn read_urn(text: &str) -> Result<Self, Unread> {
        let Some(uuid) = text
            .get(..URN.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(URN))
            .and_then(|_| text.get(URN.len()..))
        else {
            return Err(Unread::Unprefixed);
        };
        Self::read(uuid).map_err(|error| match error {
            Unread::Character {
                at,
                found,
                expected,
            } => Unread::Character {
                at: at + URN.len(),
                found,
                expected,
            },
            other => other,
        })
    }

    /// Its URN, `urn:uuid:` and its text in lower case (RFC 9562 §4).
    #[must_use]
    pub fn urn(self) -> String {
        format!("{URN}{self}")
    }
}

/// The UUID `text` writes, its letters read in `case`.
fn read_in(text: &str, case: Case) -> Result<Uuid, Unread> {
    // Each place first, so that a text that goes wrong early is refused
    // where it does, whatever its length; then the length.
    for (at, found) in text.chars().take(LENGTH).enumerate() {
        let (fits, expected) = if HYPHENS.contains(&at) {
            (found == '-', "a hyphen")
        } else {
            (case.takes(found), case.expected())
        };
        if !fits {
            return Err(Unread::Character {
                at: at + 1,
                found,
                expected,
            });
        }
    }
    let length = text.chars().count();
    if length != LENGTH {
        return Err(Unread::Length(length));
    }
    // Every place holds what it has: thirty-two digits, the high digit of
    // each byte first (RFC 9562 §4), which the one hexadecimal codec takes
    // (decision 0053), their case held above. It refuses none of them; its
    // refusal would be of the digits' number, which is the text's length.
    atomos_hexadecimal::decode_either_case(text.replace('-', ""))
        .map(Uuid)
        .map_err(|_| Unread::Length(length))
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
        let text = atomos_hexadecimal::encode(self.0);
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

    use super::{LENGTH, Unread, Uuid};

    /// The EFI System Partition's type as UEFI 2.10 §5.3.3 writes it.
    const ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";

    /// Verifies: REQ-BOOT-232. Technique: known answer. Oracle: specification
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

    /// Verifies: REQ-BOOT-232. Technique: partition. Oracle: specification
    /// (RFC 9562 §4: the ABNF reads either case, and the text is written in
    /// lower case).
    /// Upper and lower case read alike, and the text written is lower case;
    /// the reader of the lower-case form takes that form alone.
    #[test]
    fn either_case_reads_and_lower_case_is_written() {
        let upper = Uuid::read(ESP).expect("upper case");
        let lower: Uuid = ESP.to_ascii_lowercase().parse().expect("lower case");
        assert_eq!(upper, lower);
        assert_eq!(upper.to_string(), ESP.to_ascii_lowercase());
        assert_eq!(Uuid::read_lower_case(&ESP.to_ascii_lowercase()), Ok(lower));
        assert!(Uuid::is_lower_case_text(&ESP.to_ascii_lowercase()));
        assert!(!Uuid::is_lower_case_text(ESP));
        assert!(!Uuid::is_lower_case_text(&ESP.to_ascii_lowercase()[1..]));
        assert!(!Uuid::is_lower_case_text(
            &ESP.to_ascii_lowercase().replacen('-', "0", 1)
        ));
        assert_eq!(
            Uuid::read_lower_case(ESP),
            Err(Unread::Character {
                at: 1,
                found: 'C',
                expected: "a lower-case hexadecimal digit",
            })
        );
        let mixed = format!("{}{}", &ESP.to_ascii_lowercase()[..35], 'B');
        assert_eq!(
            Uuid::read_lower_case(&mixed),
            Err(Unread::Character {
                at: 36,
                found: 'B',
                expected: "a lower-case hexadecimal digit",
            })
        );
    }

    /// Verifies: REQ-BOOT-232. Technique: partition, boundary. Oracle:
    /// specification (RFC 9562 §4: thirty-two hexadecimal digits in groups of
    /// 8, 4, 4, 4 and 12, parted by hyphens).
    /// Each class of text that is no UUID is refused at the place it fails,
    /// a short text at its first wrong character: one character short and
    /// one over, a digit where a hyphen stands, a
    /// hyphen where a digit stands, a letter beyond `f`, and a character of
    /// more than one byte, counted as a character.
    #[test]
    fn a_text_that_is_no_uuid_is_refused_at_its_character() {
        assert_eq!(Uuid::read(&ESP[..35]), Err(Unread::Length(35)));
        assert_eq!(
            Uuid::read("../etc"),
            Err(Unread::Character {
                at: 1,
                found: '.',
                expected: "a hexadecimal digit",
            })
        );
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

    /// Verifies: REQ-BOOT-232. Technique: partition. Oracle: specification
    /// (RFC 9562 §4, the URN `urn:uuid:`; RFC 8141 §3.1, its scheme and
    /// namespace read in either case).
    /// A URN reads with its prefix in either case and is written in lower
    /// case; one without the prefix is refused as such, and a fault after
    /// it is placed over the whole URN.
    #[test]
    fn a_urn_reads_with_its_prefix_in_either_case_and_is_written_in_lower_case() {
        let esp = Uuid::read(ESP).expect("the ESP's type");
        assert_eq!(Uuid::read_urn(&format!("urn:uuid:{ESP}")), Ok(esp));
        assert_eq!(Uuid::read_urn(&format!("URN:UUID:{ESP}")), Ok(esp));
        assert_eq!(esp.urn(), format!("urn:uuid:{}", ESP.to_ascii_lowercase()));
        assert_eq!(Uuid::read_urn(ESP), Err(Unread::Unprefixed));
        assert_eq!(Uuid::read_urn("urn:uui"), Err(Unread::Unprefixed));
        assert_eq!(Uuid::read_urn("urn:oid:2.5.4.3"), Err(Unread::Unprefixed));
        assert_eq!(Uuid::read_urn("urn:uuid:"), Err(Unread::Length(0)));
        let letter = format!("urn:uuid:{}", ESP.replace("BA4B", "BA4G"));
        assert_eq!(
            Uuid::read_urn(&letter),
            Err(Unread::Character {
                at: 32,
                found: 'G',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            Unread::Unprefixed.to_string(),
            "a UUID's URN begins `urn:uuid:`"
        );
    }

    /// Verifies: REQ-BOOT-232. Technique: known answer. Oracle: specification
    /// (RFC 9562 §4.1, §4.2, §5.4 and §5.8: the version in the high four
    /// bits of octet 6, the variant `10` in the high two bits of octet 8).
    /// A version 4 and a version 8 UUID carry their version and variant
    /// where the RFC lays them, every other bit as given: bytes whose
    /// version and variant bits are other values come out with exactly
    /// those two fields rewritten, worked by hand.
    #[test]
    fn versions_four_and_eight_set_their_version_and_variant_over_the_bytes_given() {
        // Octet 6 is 0x03 (version 0) and octet 8 0x1B (variant `00`).
        let random = [
            0x91, 0x91, 0x08, 0xF7, 0x52, 0xD1, 0x03, 0x20, 0x1B, 0xAC, 0xF8, 0x47, 0xDB, 0x41,
            0x48, 0xA8,
        ];
        let four = Uuid::new_v4(random);
        assert_eq!(four.to_string(), "919108f7-52d1-4320-9bac-f847db4148a8");
        assert_eq!(four.version(), 4);
        // Octet 6 is 0x0A (version 0) and octet 8 0x13 (variant `00`).
        let custom = [
            0x5C, 0x14, 0x6B, 0x14, 0x3C, 0x52, 0x0A, 0xFD, 0x13, 0x8A, 0x37, 0x5D, 0x0D, 0xF1,
            0xFB, 0xF6,
        ];
        let eight = Uuid::new_v8(custom);
        assert_eq!(eight.to_string(), "5c146b14-3c52-8afd-938a-375d0df1fbf6");
        assert_eq!(eight.version(), 8);
        // Every bit set: only the version's and the variant's change.
        assert_eq!(
            Uuid::new_v4([0xFF; 16]).to_string(),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
        assert_eq!(
            Uuid::new_v8([0x00; 16]).to_string(),
            "00000000-0000-8000-8000-000000000000"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-232. Technique: property. Oracle: invariant
        /// (written then read is the identity; UEFI's order taken twice is
        /// the identity, and a stored GUID read back is the UUID it stores).
        #[test]
        fn written_then_read_and_stored_then_read_are_the_identity(bytes in any::<[u8; 16]>()) {
            let uuid = Uuid::from_bytes(bytes);
            prop_assert_eq!(Uuid::read(&uuid.to_string()), Ok(uuid));
            prop_assert_eq!(Uuid::read_lower_case(&uuid.to_string()), Ok(uuid));
            prop_assert_eq!(Uuid::read_urn(&uuid.urn()), Ok(uuid));
            prop_assert_eq!(Uuid::from_gpt_bytes(uuid.gpt_bytes()), uuid);
            prop_assert_eq!(Uuid::from_gpt_bytes(bytes).gpt_bytes(), bytes);
            prop_assert_eq!(uuid.bytes(), bytes);
        }

        /// Verifies: REQ-BOOT-232. Technique: property. Oracle: invariant
        /// (RFC 9562 §4.1, §4.2: a made UUID's version is the one asked for,
        /// its variant `10`, and the 122 other bits are the ones given).
        #[test]
        fn a_made_uuid_keeps_every_bit_but_its_version_and_variant(bytes in any::<[u8; 16]>()) {
            for (made, version) in [(Uuid::new_v4(bytes), 4), (Uuid::new_v8(bytes), 8)] {
                prop_assert_eq!(made.version(), version);
                let made = made.bytes();
                prop_assert_eq!(made[8] >> 6, 0b10);
                prop_assert_eq!(made[6] & 0x0F, bytes[6] & 0x0F);
                prop_assert_eq!(made[8] & 0x3F, bytes[8] & 0x3F);
                for index in (0..16).filter(|index| !matches!(index, 6 | 8)) {
                    prop_assert_eq!(made[index], bytes[index]);
                }
            }
        }

        /// Verifies: REQ-BOOT-232. Technique: property. Oracle: invariant
        /// (whatever the text, the reader answers, and a text it reads is
        /// thirty-six characters long and written back in lower case).
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,40}") {
            if let Ok(uuid) = Uuid::read(&text) {
                prop_assert_eq!(text.chars().count(), 36);
                prop_assert_eq!(uuid.to_string(), text.to_ascii_lowercase());
            }
            prop_assert_eq!(Uuid::is_lower_case_text(&text), Uuid::read_lower_case(&text).is_ok());
        }

        /// Verifies: REQ-BOOT-232. Technique: property, boundary. Oracle:
        /// invariant (the `const` check of a lower-case UUID's text, which
        /// atomos-compliance's table is evaluated by at build time, says
        /// what [`Uuid::read_lower_case`] says, on a written UUID with any
        /// one place changed to any character, or cut or lengthened by one
        /// -- the texts that lie next to a UUID, which random text never
        /// reaches); and a text it reads is written back as itself.
        #[test]
        fn the_const_check_is_the_lower_case_reader_beside_every_uuid(
            bytes in any::<[u8; 16]>(),
            at in 0..LENGTH,
            put in prop::sample::select(vec![
                '0', '9', 'a', 'f', 'A', 'F', 'g', '-', ' ', '\n', '\u{e9}', '\u{0}',
            ]),
            change in 0..3_u8,
        ) {
            let written = Uuid::from_bytes(bytes).to_string();
            let text: String = match change {
                0 => written
                    .chars()
                    .enumerate()
                    .map(|(place, character)| if place == at { put } else { character })
                    .collect(),
                1 => written.chars().take(at).chain(written.chars().skip(at + 1)).collect(),
                _ => written.chars().take(at).chain([put]).chain(written.chars().skip(at)).collect(),
            };
            prop_assert!(Uuid::is_lower_case_text(&written));
            let read = Uuid::read_lower_case(&text);
            prop_assert_eq!(Uuid::is_lower_case_text(&text), read.is_ok(), "{:?}", text);
            if let Ok(uuid) = read {
                prop_assert_eq!(uuid.to_string(), text);
            }
        }
    }
}
