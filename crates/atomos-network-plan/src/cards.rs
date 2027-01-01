// SPDX-License-Identifier: Apache-2.0

//! How the hardware knows a card: by the permanent hardware address it
//! reports, or by its place on the bus -- the two things a machine's
//! settings bind a network to (Q-052, Q-119), and the two `[Match]` keys a
//! `.link` file names a card by (systemd.link(5): `PermanentMACAddress=`,
//! `Path=`).
//!
//! The typed form of [`crate::sockets`]' one rule of both forms, which the
//! configuration's schema, the settings and the plan are held to, so that a
//! socket one of them takes is one each of the others takes (roadmap
//! M21.1: one Rust definition of the network's entities). A card's identity is what the hardware's own enumeration
//! answers to -- the kernel's PCI devices, the cards' permanent addresses
//! -- whatever the card is named and whether its driver has made it yet
//! (netcardevents' decision 1).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::sockets::{A_SOCKET, is_hardware_address, is_pci_path};

/// A card, by how the hardware knows it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Card {
    /// By the hardware address the card reports as its own, which nothing
    /// on the machine changes: a bond's member wears its bond's address,
    /// and keeps this one (the kernel's `IFLA_PERM_ADDRESS`).
    PermanentAddress(HardwareAddress),
    /// By the slot it is in, the same on every machine of one build, which
    /// a hardware address is not (Q-119).
    Path(DevicePath),
}

impl fmt::Display for Card {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermanentAddress(address) => address.fmt(formatter),
            Self::Path(path) => path.fmt(formatter),
        }
    }
}

atomos_error::error! {
    /// Why a text is no card's identity.
    #[error("{written:?} names no card: a card is named by {A_SOCKET}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unidentified {
        /// The text as it was given.
        pub written: String,
    }
}

impl FromStr for Card {
    type Err = Unidentified;

    fn from_str(written: &str) -> Result<Self, Unidentified> {
        written
            .parse()
            .map(Self::PermanentAddress)
            .or_else(|_| written.parse().map(Self::Path))
            .map_err(|_| Unidentified {
                written: written.to_owned(),
            })
    }
}

/// A hardware address of six bytes (IEEE 802), written as every tool on a
/// Linux machine writes one: six pairs of lowercase hex digits apart by
/// colons, `a4:bb:6d:00:1f:01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HardwareAddress([u8; 6]);

impl HardwareAddress {
    /// The address's bytes, in the order they go on the wire.
    #[must_use]
    pub fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl From<[u8; 6]> for HardwareAddress {
    fn from(octets: [u8; 6]) -> Self {
        Self(octets)
    }
}

impl FromStr for HardwareAddress {
    type Err = Unidentified;

    fn from_str(written: &str) -> Result<Self, Unidentified> {
        if !is_hardware_address(written) {
            return Err(Unidentified {
                written: written.to_owned(),
            });
        }
        // Six pairs of lowercase hex digits, as the rule has just held them:
        // each pair its octet, high digit first.
        let mut octets = [0; 6];
        for (octet, pair) in octets.iter_mut().zip(written.split(':')) {
            *octet = pair
                .bytes()
                .fold(0, |value, digit| (value << 4) | hex_digit(digit));
        }
        Ok(Self(octets))
    }
}

impl TryFrom<String> for HardwareAddress {
    type Error = Unidentified;

    fn try_from(written: String) -> Result<Self, Unidentified> {
        written.parse()
    }
}

impl From<HardwareAddress> for String {
    fn from(address: HardwareAddress) -> Self {
        address.to_string()
    }
}

impl fmt::Display for HardwareAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let octets: Vec<String> = self
            .0
            .iter()
            .map(|octet| atomos_hexadecimal::encode([*octet]))
            .collect();
        formatter.write_str(&octets.join(":"))
    }
}

/// A card's place on the PCI bus as udev writes its `ID_PATH`:
/// `pci-0000:03:00.0` -- the domain in four hex digits, the bus in two, the
/// device, one of thirty-two, in two, and the function, one of eight, all
/// in lower case as the kernel writes them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DevicePath(String);

impl DevicePath {
    /// What udev writes before the slot.
    const BUS: &'static str = "pci-";

    /// The slot as the kernel names the device under `/sys/bus/pci/devices`:
    /// `0000:03:00.0`.
    #[must_use]
    pub fn slot(&self) -> &str {
        &self.0[Self::BUS.len()..]
    }
}

impl FromStr for DevicePath {
    type Err = Unidentified;

    fn from_str(written: &str) -> Result<Self, Unidentified> {
        let placed = is_pci_path(written);
        if placed {
            Ok(Self(written.to_owned()))
        } else {
            Err(Unidentified {
                written: written.to_owned(),
            })
        }
    }
}

impl TryFrom<String> for DevicePath {
    type Error = Unidentified;

    fn try_from(written: String) -> Result<Self, Unidentified> {
        written.parse()
    }
}

impl From<DevicePath> for String {
    fn from(path: DevicePath) -> Self {
        path.0
    }
}

impl fmt::Display for DevicePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The value of `digit`, one of `0-9a-f` as [`is_hardware_address`] holds
/// every digit of an address to.
fn hex_digit(digit: u8) -> u8 {
    if digit.is_ascii_digit() {
        digit - b'0'
    } else {
        digit - b'a' + 10
    }
}

#[cfg(test)]
mod tests {
    use super::{Card, DevicePath, HardwareAddress};

    #[test]
    fn a_hardware_address_is_six_lowercase_pairs_and_written_back_as_read() {
        // Requirement: decision 0338 item 4 -- a card known by the address
        // its maker gave it, as udev's `PermanentMACAddress=` and the
        // settings write it. Technique: partition and boundary values over
        // IEEE 802's written form. Oracle: IEEE 802's six octets, written
        // in lowercase hexadecimal pairs.
        for good in [
            "a4:bb:6d:00:1f:01",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
        ] {
            let address: HardwareAddress = good.parse().expect(good);
            assert_eq!(address.to_string(), good);
            assert_eq!(String::from(address), good);
            assert_eq!(HardwareAddress::from(address.octets()), address);
        }
        assert_eq!(
            "a4:bb:6d:00:1f:01"
                .parse::<HardwareAddress>()
                .expect("an address")
                .octets(),
            [0xa4, 0xbb, 0x6d, 0x00, 0x1f, 0x01]
        );
        for bad in [
            "",
            "A4:BB:6D:00:1F:01",
            "a4:bb:6d:00:1f",
            "a4:bb:6d:00:1f:01:02",
            "a4-bb-6d-00-1f-01",
            "a4:bb:6d:00:1f:1",
            "a4:bb:6d:00:1f:0g",
            "+4:bb:6d:00:1f:01",
        ] {
            let refused = bad.parse::<HardwareAddress>().expect_err(bad);
            assert_eq!(refused.written, bad);
        }
    }

    #[test]
    fn a_path_is_a_pci_slot_as_udev_writes_it() {
        // Requirement: decision 0338 item 4 -- a card known by its slot, as
        // udev's `ID_PATH` writes it. Technique: partition and boundary
        // values (the domain's, the device's and the function's bounds).
        // Oracle: the PCI slot's written form, `pci-DDDD:BB:DD.F`.
        for good in ["pci-0000:03:00.0", "pci-ffff:ff:1f.7"] {
            let path: DevicePath = good.parse().expect(good);
            assert_eq!(path.to_string(), good);
            assert_eq!(path.slot(), &good[4..]);
            assert_eq!(String::from(path), good);
        }
        for bad in [
            "",
            "0000:03:00.0",
            "pci-0000:03:00",
            "pci-0000:03:20.0",
            "pci-0000:03:00.8",
            "pci-0000:3:00.0",
            "pci-0000:03:00:00.0",
            "pci-0000:03:0A.0",
            "usb-0:2:1.0",
        ] {
            let refused = bad.parse::<DevicePath>().expect_err(bad);
            assert_eq!(refused.written, bad);
        }
    }

    #[test]
    fn a_card_is_either_form_and_nothing_else() {
        // Requirement: decision 0338 item 4 -- a card is its permanent
        // address or its path, and nothing else. Technique: partition by
        // form. Oracle: the two forms above.
        assert_eq!(
            "a4:bb:6d:00:1f:01".parse::<Card>().expect("an address"),
            Card::PermanentAddress("a4:bb:6d:00:1f:01".parse().expect("an address"))
        );
        assert_eq!(
            "pci-0000:03:00.0".parse::<Card>().expect("a path"),
            Card::Path("pci-0000:03:00.0".parse().expect("a path"))
        );
        for written in ["a4:bb:6d:00:1f:01", "pci-0000:03:00.0"] {
            assert_eq!(written.parse::<Card>().expect(written).to_string(), written);
        }
        let refused = "bond0".parse::<Card>().expect_err("a bond's name");
        assert_eq!(refused.written, "bond0");
        assert!(refused.to_string().contains("pci-0000:03:00.0"));
    }
}
