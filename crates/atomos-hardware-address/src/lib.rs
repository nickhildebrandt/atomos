// SPDX-License-Identifier: Apache-2.0

//! The one hardware address of atomos: an IEEE 802 MAC address of 48 bits
//! (EUI-48), six bytes, read from and written as the text Linux writes.
//!
//! **The text.** Six pairs of hexadecimal digits joined by colons,
//! `52:54:00:12:34:56`: what the kernel writes in sysfs, `ip`, Kea's
//! leases, QEMU's `mac=` and the settings hold. IEEE 802's own form joins
//! the pairs by hyphens in upper case; no source atomos reads writes it,
//! so no reader here takes it. The text is read in either case, as every
//! reader on Linux reads it (`ether_aton(3)`, systemd's
//! `parse_ether_addr`), and written in lower case, as the kernel writes
//! it. A format that holds its addresses in that one form -- the settings
//! -- reads them by [`HardwareAddress::read_lower_case`]. Anything else is
//! refused at its character ([`Unread`]).
//!
//! A leaf on nothing of the workspace's, so that DHCP's codec, the Network
//! Manager, the configuration, the XDP ingress, QEMU's machine and the
//! tests reach the one type (coretech C-4a).
//!
//! ```
//! use atomos_hardware_address::HardwareAddress;
//!
//! let card: HardwareAddress = "52:54:00:AB:cd:01".parse()?;
//! assert_eq!(card.0, [0x52, 0x54, 0x00, 0xAB, 0xCD, 0x01]);
//! assert_eq!(card.to_string(), "52:54:00:ab:cd:01");
//! # Ok::<(), atomos_hardware_address::Unread>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;

/// An EUI-48 hardware address: its six bytes in the order they go on the
/// wire and are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HardwareAddress(pub [u8; 6]);

/// How long the text is: twelve digits and five colons.
const LENGTH: usize = 17;

/// A text that is no hardware address, said at the place it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// Not seventeen characters long.
    #[error(
        "a hardware address is 17 characters, six pairs of hexadecimal digits joined by colons, \
         not {0}"
    )]
    Length(usize),
    /// A character that is not what its place holds.
    #[error("character {at} of the hardware address is {found:?}, where it has {expected}")]
    Character {
        /// Its place, counted from 1.
        at: usize,
        /// What stands there.
        found: char,
        /// What the place holds: a hexadecimal digit, or a colon.
        expected: &'static str,
    },
}

/// Which letters a reader takes for the digits ten to fifteen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// `a` to `f` and `A` to `F`.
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
    const fn takes(self, found: char) -> bool {
        matches!(
            (found, self),
            ('0'..='9' | 'a'..='f', _) | ('A'..='F', Self::Either)
        )
    }
}

impl HardwareAddress {
    /// Every card's: the broadcast address.
    pub const BROADCAST: Self = Self([0xFF; 6]);

    /// The address `text` writes: six pairs of hexadecimal digits, in
    /// either case, joined by colons.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a text of another length, or with a character that
    /// is not what its place holds: the first of them.
    pub fn read(text: &str) -> Result<Self, Unread> {
        read_in(text, Case::Either)
    }

    /// The address `text` writes as this type writes one: six pairs of
    /// lower-case hexadecimal digits joined by colons, for a format that
    /// holds its addresses in that one form.
    ///
    /// # Errors
    ///
    /// [`Unread`] as [`HardwareAddress::read`], and for an upper-case
    /// letter at its place.
    pub fn read_lower_case(text: &str) -> Result<Self, Unread> {
        read_in(text, Case::Lower)
    }
}

/// The address `text` writes, its letters read in `case`.
fn read_in(text: &str, case: Case) -> Result<HardwareAddress, Unread> {
    // Each place first, so that a text that goes wrong early is refused
    // where it does, whatever its length; then the length.
    for (at, found) in text.chars().take(LENGTH).enumerate() {
        // Every third character, from the third, is a colon.
        let (fits, expected) = if at % 3 == 2 {
            (found == ':', "a colon")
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
    // Six pairs of digits, the high digit of each byte first, which the one
    // hexadecimal codec takes (decision 0053), their case held above; its
    // refusal would be of the digits' number, which is the text's length.
    atomos_hexadecimal::decode_either_case(text.replace(':', ""))
        .map(HardwareAddress)
        .map_err(|_| Unread::Length(length))
}

impl fmt::Display for HardwareAddress {
    /// Six pairs of lower-case hexadecimal digits joined by colons.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, octet) in self.0.iter().enumerate() {
            if index > 0 {
                formatter.write_str(":")?;
            }
            formatter.write_str(&atomos_hexadecimal::encode([*octet]))?;
        }
        Ok(())
    }
}

impl FromStr for HardwareAddress {
    type Err = Unread;

    /// [`HardwareAddress::read`].
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::read(text)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{HardwareAddress, Unread};

    /// Verifies: REQ-NET-826. Technique: known answer. Oracle: specification
    /// (QEMU's network cards take the prefix `52:54:00`, a locally
    /// administered unicast prefix by IEEE 802's two low bits of the first
    /// byte; the broadcast address is every bit set).
    /// QEMU's prefix reads as the three bytes QEMU gives every card it
    /// makes, written back as QEMU writes them; its first byte has the
    /// locally administered bit and not the group bit; broadcast is
    /// `ff:ff:ff:ff:ff:ff`.
    #[test]
    fn qemu_s_prefix_and_broadcast_read_and_write_as_their_bytes() {
        let card = HardwareAddress::read("52:54:00:12:34:56").expect("QEMU's card");
        assert_eq!(card.0, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert_eq!(card.0[0] & 0b10, 0b10, "locally administered");
        assert_eq!(card.0[0] & 0b01, 0, "unicast");
        assert_eq!(card.to_string(), "52:54:00:12:34:56");
        assert_eq!(HardwareAddress::BROADCAST.to_string(), "ff:ff:ff:ff:ff:ff");
        assert_eq!(HardwareAddress::default().to_string(), "00:00:00:00:00:00");
    }

    /// Verifies: REQ-NET-826. Technique: partition. Oracle: specification
    /// (`ether_aton(3)` reads either case; the kernel writes lower case).
    /// Upper and lower case read alike and lower case is written; the
    /// reader of the written form takes lower case alone.
    #[test]
    fn either_case_reads_and_lower_case_is_written() {
        let upper = HardwareAddress::read("A4:BB:6D:00:1F:01").expect("upper case");
        let lower: HardwareAddress = "a4:bb:6d:00:1f:01".parse().expect("lower case");
        assert_eq!(upper, lower);
        assert_eq!(upper.to_string(), "a4:bb:6d:00:1f:01");
        assert_eq!(
            HardwareAddress::read_lower_case("a4:bb:6d:00:1f:01"),
            Ok(lower)
        );
        assert_eq!(
            HardwareAddress::read_lower_case("a4:bb:6d:00:1F:01"),
            Err(Unread::Character {
                at: 14,
                found: 'F',
                expected: "a lower-case hexadecimal digit",
            })
        );
    }

    /// Verifies: REQ-NET-826. Technique: partition, boundary. Oracle:
    /// specification (six pairs of hexadecimal digits joined by colons).
    /// Each class of text that is no address is refused at the place it
    /// fails: one character short and one over, IEEE 802's hyphens, a
    /// single digit where a pair stands, a letter beyond `f`, a sign, and a
    /// character of more than one byte, counted as a character.
    #[test]
    fn a_text_that_is_no_hardware_address_is_refused_at_its_character() {
        assert_eq!(
            HardwareAddress::read("52:54:00:12:34:5"),
            Err(Unread::Length(16))
        );
        assert_eq!(
            HardwareAddress::read("52:54:00:12:34:567"),
            Err(Unread::Length(18))
        );
        assert_eq!(HardwareAddress::read(""), Err(Unread::Length(0)));
        assert_eq!(
            HardwareAddress::read("eth0"),
            Err(Unread::Character {
                at: 2,
                found: 't',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            HardwareAddress::read("52-54-00-12-34-56"),
            Err(Unread::Character {
                at: 3,
                found: '-',
                expected: "a colon",
            })
        );
        assert_eq!(
            HardwareAddress::read("52:54:0:012:34:56"),
            Err(Unread::Character {
                at: 8,
                found: ':',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            HardwareAddress::read("52:54:00:12:34:5g"),
            Err(Unread::Character {
                at: 17,
                found: 'g',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            HardwareAddress::read("+2:54:00:12:34:56"),
            Err(Unread::Character {
                at: 1,
                found: '+',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            HardwareAddress::read("52:54:00:12:34:5\u{e9}"),
            Err(Unread::Character {
                at: 17,
                found: '\u{e9}',
                expected: "a hexadecimal digit",
            })
        );
        assert_eq!(
            Unread::Length(16).to_string(),
            "a hardware address is 17 characters, six pairs of hexadecimal digits joined by \
             colons, not 16"
        );
        assert_eq!(
            HardwareAddress::read("52-54-00-12-34-56").map_err(|unread| unread.to_string()),
            Err("character 3 of the hardware address is '-', where it has a colon".to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NET-826. Technique: property. Oracle: invariant
        /// (written then read is the identity, by either reader).
        #[test]
        fn written_then_read_is_the_identity(octets in any::<[u8; 6]>()) {
            let address = HardwareAddress(octets);
            prop_assert_eq!(HardwareAddress::read(&address.to_string()), Ok(address));
            prop_assert_eq!(HardwareAddress::read_lower_case(&address.to_string()), Ok(address));
        }

        /// Verifies: REQ-NET-826. Technique: property. Oracle: invariant
        /// (whatever the text, the reader answers, and an address it reads
        /// is the text written back in lower case).
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,20}") {
            if let Ok(address) = HardwareAddress::read(&text) {
                prop_assert_eq!(address.to_string(), text.to_ascii_lowercase());
            }
        }
    }
}
