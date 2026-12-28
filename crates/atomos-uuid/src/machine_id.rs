// SPDX-License-Identifier: Apache-2.0

//! The machine's ID as `machine-id(5)` writes it: the sixteen bytes of a
//! UUID as thirty-two lower-case hexadecimal digits, no hyphens, and a
//! newline after them in the file. All noughts is no ID: systemd reads it
//! as none (`sd_id128_is_null`), and a machine that held it would share
//! its identity with every other machine that does.

use std::fmt;

use crate::{Case, Uuid};

/// A machine's ID: a UUID that is not all noughts, written as
/// `machine-id(5)` writes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MachineId(Uuid);

/// How many digits the ID is written in.
const DIGITS: usize = 32;

/// A text that is no machine's ID, said at the place it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnreadMachineId {
    /// Not thirty-two characters long, a newline after them not counted.
    #[error("a machine ID is 32 lower-case hexadecimal digits, not {0} characters")]
    Length(usize),
    /// A character that is no lower-case hexadecimal digit.
    #[error(
        "character {at} of the machine ID is {found:?}, where it has a lower-case hexadecimal digit"
    )]
    Character {
        /// Its place, counted from 1.
        at: usize,
        /// What stands there.
        found: char,
    },
    /// All noughts: no machine's ID.
    #[error("a machine ID of all noughts is no machine's")]
    Null,
}

impl MachineId {
    /// A new machine ID out of sixteen random bytes the caller drew, as
    /// systemd makes one: a version 4 UUID (RFC 9562 §5.4), which is never
    /// all noughts.
    #[must_use]
    pub const fn new(random: [u8; 16]) -> Self {
        Self(Uuid::new_v4(random))
    }

    /// The ID `text` says, as the file holds it: thirty-two lower-case
    /// hexadecimal digits and, at most, the one newline that ends the
    /// file.
    ///
    /// # Errors
    ///
    /// [`UnreadMachineId`] for a text of another length, a character that
    /// is no lower-case hexadecimal digit (the first), or all noughts.
    pub fn read(text: &str) -> Result<Self, UnreadMachineId> {
        let digits = text.strip_suffix('\n').unwrap_or(text);
        // Each place first, then the length, as a UUID is read.
        if let Some((at, found)) = digits
            .chars()
            .take(DIGITS)
            .enumerate()
            .find(|(_, found)| !Case::Lower.takes(*found))
        {
            return Err(UnreadMachineId::Character { at: at + 1, found });
        }
        let length = digits.chars().count();
        if length != DIGITS {
            return Err(UnreadMachineId::Length(length));
        }
        // Thirty-two digits, which the one hexadecimal codec takes (decision
        // 0053); its refusal would be of their number, the text's length.
        let bytes: [u8; 16] = atomos_hexadecimal::decode_either_case(digits)
            .map_err(|_| UnreadMachineId::Length(length))?;
        if bytes == [0; 16] {
            return Err(UnreadMachineId::Null);
        }
        Ok(Self(Uuid::from_bytes(bytes)))
    }

    /// The UUID it is.
    #[must_use]
    pub const fn uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for MachineId {
    /// Thirty-two lower-case hexadecimal digits, without the file's
    /// newline.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0.bytes()))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MachineId, UnreadMachineId};

    /// An ID as `machine-id(5)` writes one.
    const ID: &str = "0123456789abcdef0123456789abcdef";

    /// Verifies: REQ-BOOT-232. Technique: partition, boundary. Oracle:
    /// specification (`machine-id(5)`: 32 lower-case hexadecimal
    /// characters, newline-terminated; all noughts is null).
    /// The ID reads with and without the file's newline and is written
    /// without it; each class of text that is no ID is refused at the place
    /// it fails: 31 and 33 digits, a second newline, upper case, a hyphen,
    /// a character of more than one byte, the word systemd writes for a
    /// machine with none yet, and all noughts.
    #[test]
    fn a_machine_id_is_thirty_two_lower_case_digits_and_never_all_noughts() {
        let id = MachineId::read(&format!("{ID}\n")).expect("an ID and its newline");
        assert_eq!(MachineId::read(ID), Ok(id));
        assert_eq!(id.to_string(), ID);
        assert_eq!(
            id.uuid().to_string(),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        assert_eq!(MachineId::read(&ID[..31]), Err(UnreadMachineId::Length(31)));
        assert_eq!(
            MachineId::read(&format!("{ID}0")),
            Err(UnreadMachineId::Length(33))
        );
        assert_eq!(
            MachineId::read(&format!("{ID}\n\n")),
            Err(UnreadMachineId::Length(33))
        );
        assert_eq!(
            MachineId::read("uninitialized\n"),
            Err(UnreadMachineId::Character { at: 1, found: 'u' })
        );
        assert_eq!(MachineId::read("0123\n"), Err(UnreadMachineId::Length(4)));
        assert_eq!(MachineId::read(""), Err(UnreadMachineId::Length(0)));
        assert_eq!(
            MachineId::read(&ID.to_ascii_uppercase()),
            Err(UnreadMachineId::Character { at: 11, found: 'A' })
        );
        assert_eq!(
            MachineId::read(&format!("{}-{}", &ID[..8], &ID[9..])),
            Err(UnreadMachineId::Character { at: 9, found: '-' })
        );
        let wide = format!("{}\u{e9}", &ID[..31]);
        assert_eq!(
            MachineId::read(&wide),
            Err(UnreadMachineId::Character {
                at: 32,
                found: '\u{e9}'
            })
        );
        assert_eq!(MachineId::read(&"0".repeat(32)), Err(UnreadMachineId::Null));
        assert_eq!(
            UnreadMachineId::Character { at: 11, found: 'A' }.to_string(),
            "character 11 of the machine ID is 'A', where it has a lower-case hexadecimal digit"
        );
        assert_eq!(
            UnreadMachineId::Length(4).to_string(),
            "a machine ID is 32 lower-case hexadecimal digits, not 4 characters"
        );
        assert_eq!(
            UnreadMachineId::Null.to_string(),
            "a machine ID of all noughts is no machine's"
        );
    }

    /// Verifies: REQ-BOOT-232. Technique: known answer. Oracle: specification
    /// (systemd makes a machine ID as a version 4 UUID, RFC 9562 §5.4).
    /// A new ID out of no random bits at all is still an ID: its version
    /// and variant bits make it no null.
    #[test]
    fn a_new_machine_id_is_a_version_four_uuid_even_of_noughts() {
        let id = MachineId::new([0; 16]);
        assert_eq!(id.to_string(), "00000000000040008000000000000000");
        assert_eq!(id.uuid().version(), 4);
        assert_eq!(MachineId::read(&id.to_string()), Ok(id));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-232. Technique: property. Oracle: invariant
        /// (a new ID written, with its newline or without, reads back as
        /// itself).
        #[test]
        fn a_new_machine_id_written_reads_back(random in any::<[u8; 16]>()) {
            let id = MachineId::new(random);
            prop_assert_eq!(MachineId::read(&id.to_string()), Ok(id));
            prop_assert_eq!(MachineId::read(&format!("{id}\n")), Ok(id));
        }

        /// Verifies: REQ-BOOT-232. Technique: property. Oracle: invariant
        /// (whatever the text, the reader answers, and an ID it reads is
        /// the text written back, its newline aside).
        #[test]
        fn any_text_is_read_or_refused_as_a_machine_id(text in "\\PC{0,34}\n?") {
            if let Ok(id) = MachineId::read(&text) {
                prop_assert_eq!(id.to_string(), text.trim_end_matches('\n'));
            }
        }
    }
}
