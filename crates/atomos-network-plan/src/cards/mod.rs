// SPDX-License-Identifier: Apache-2.0

//! How the hardware knows a card: by the permanent hardware address it
//! reports and where the machine found it, or by its place on the bus --
//! the two things a machine's settings bind a network to (Q-052, Q-119),
//! and the one rule every match of a card is made by: a `.link` file's
//! `[Match]` (systemd.link(5)), a bond's port's keyfile, and the plan's
//! own judgement of a card the kernel has ([`Card::is`]).
//!
//! The typed form of [`crate::sockets`]' one rule of both forms, which the
//! configuration's schema, the settings and the plan are held to, so that a
//! socket one of them takes is one each of the others takes (roadmap
//! M21.1: one Rust definition of the network's entities). A card's
//! identity is what the hardware's own enumeration answers to -- the
//! kernel's PCI devices, the cards' permanent addresses -- whatever the
//! card is named and whether its driver has made it yet (netcardevents'
//! decision 1).
//!
//! **An address alone is no card's** (attack-r13-2). A USB network card
//! says its own address: `cdc_ether` reads it from the device's descriptor,
//! and the kernel records it as permanent. A card known by its address is
//! therefore known by where it was found as well ([`Found`]): on PCI, by
//! the address and a PCI slot, any slot, so that a card moved to another
//! keeps its network as Q-119 gives an address that freedom; on USB, by the
//! address and the device's vendor, product and serial as udev records
//! them (attack-r13 decision 1, ruled (a) on 2026-12-30), so that a card
//! moved to another port keeps its network too. A copy of all four passes,
//! the trust decision 0310's "a perfect clone passes" states. And no link
//! the machine makes for itself meets either match (speed-r29-1): a
//! `passthru` macvlan above a card wears the card's permanent address
//! (the kernel's `eth_hw_addr_inherit` copies its type), but lies under
//! `/sys/devices/virtual`, on neither bus.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::sockets::{A_SOCKET, is_hardware_address, is_pci_path};

/// A card, by how the hardware knows it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Card {
    /// By the hardware address the card reports as its own, which nothing
    /// on the machine changes -- a bond's member wears its bond's address,
    /// and keeps this one (the kernel's `IFLA_PERM_ADDRESS`) -- and by
    /// where it was found, which the address alone does not say.
    PermanentAddress {
        /// The address.
        address: HardwareAddress,
        /// Where the machine found the card.
        found: Found,
    },
    /// By the slot it is in, the same on every machine of one build, which
    /// a hardware address is not (Q-119).
    Path(DevicePath),
    /// A card no settings bind, by the permanent address the kernel says of
    /// it, all noughts where it says none: one a person may join with on a
    /// machine where persons sit, which the atomos Network Manager takes as
    /// the kernel has it. In no plan -- a card a plan declares is bound,
    /// and the plan's reader refuses this one -- and so matched by nothing
    /// and named by no file.
    Unbound(HardwareAddress),
}

/// The pattern of a PCI card's udev `ID_PATH`, any slot's: `pci-`, the
/// domain, the bus, the device and the function, and nothing after them.
/// A card on a bus beneath a PCI controller -- USB's `-usb-0:2:1.0` -- has
/// more after them, and a link of the machine's own has no `ID_PATH`.
pub const ANY_PCI_SLOT: &str = "pci-????:??:??.?";

impl Card {
    /// The card the socket `socket` names -- its PCI slot, or its hardware
    /// address -- where one named by its address was found as `found`
    /// records it.
    ///
    /// # Errors
    ///
    /// [`Unidentified::Unnamed`] for a text that is neither form, and
    /// [`Unidentified::Unrecorded`] for an address `found` records nothing
    /// of.
    pub fn of(
        socket: &str,
        found: impl FnOnce(HardwareAddress) -> Option<Found>,
    ) -> Result<Self, Unidentified> {
        if let Ok(path) = socket.parse::<DevicePath>() {
            return Ok(Self::Path(path));
        }
        let address: HardwareAddress = socket.parse()?;
        let found = found(address).ok_or(Unidentified::Unrecorded { address })?;
        Ok(Self::PermanentAddress { address, found })
    }

    /// Whether `seen`, a card the kernel has, is this card: at this slot;
    /// or with this permanent address, found where this card was -- on
    /// PCI, at any slot, and on USB as a device of this vendor, product
    /// and serial, at any port -- of this vendor and product alone where
    /// the device was recorded with no serial. What `.link` file [`Card::link_match`]
    /// writes matches the same cards, as udev reads them. A card no
    /// settings bind is no card's match.
    #[must_use]
    pub fn is(&self, seen: &Seen) -> bool {
        match self {
            Self::Unbound(_) => false,
            Self::Path(path) => matches!(&seen.on, Bus::Pci(slot) if slot == path),
            Self::PermanentAddress { address, found } => {
                seen.permanent == Some(*address)
                    && match (found, &seen.on) {
                        (Found::Pci, Bus::Pci(_)) => true,
                        // A device recorded with no serial is matched
                        // without one, as its link file's `Property=`
                        // matches it: any serial the adapter says.
                        (Found::Usb(recorded), Bus::Usb(device)) => {
                            recorded.vendor == device.vendor
                                && recorded.product == device.product
                                && (recorded.serial.is_none() || recorded.serial == device.serial)
                        }
                        _ => false,
                    }
            }
        }
    }

    /// The keys of a `.link` file's `[Match]` section that udev matches
    /// this card by and nothing else (systemd.link(5)), one to a line: its
    /// slot, as `ID_PATH` is written; or its permanent address and
    /// [`ANY_PCI_SLOT`], or its address and the USB device's properties,
    /// as `75-net-description.rules` imports them before any link file is
    /// read (`usb_id`: `ID_BUS`, `ID_VENDOR_ID`, `ID_MODEL_ID`,
    /// `ID_SERIAL_SHORT`). Every key a link file names must match, and a
    /// `Property=` holds each of its pairs: a card that reports no serial
    /// is matched without one. None for a card no settings bind, which no
    /// file names.
    #[must_use]
    pub fn link_match(&self) -> Option<String> {
        Some(match self {
            Self::Unbound(_) => return None,
            Self::Path(path) => format!("Path={path}"),
            Self::PermanentAddress { address, found } => {
                let place = match found {
                    Found::Pci => format!("Path={ANY_PCI_SLOT}"),
                    Found::Usb(device) => format!(
                        "Property=ID_BUS=usb ID_VENDOR_ID={} ID_MODEL_ID={}{}",
                        device.vendor,
                        device.product,
                        device
                            .serial
                            .as_ref()
                            .map_or_default(|serial| format!(" ID_SERIAL_SHORT={serial}"))
                    ),
                };
                format!("PermanentMACAddress={address}\n{place}")
            }
        })
    }

    /// The card as one word of a program's command line says it, where
    /// found as well ([`Card::of_word`]): its slot; or its address and
    /// `~pci`, or `~usb~`, the vendor, `~`, the product and, where the
    /// device reports one, `~` and the serial in lowercase hex -- a serial
    /// may hold the `+` and `=` of the words around it. None for a card no
    /// settings bind, which nothing names.
    #[must_use]
    pub fn word(&self) -> Option<String> {
        Some(match self {
            Self::Unbound(_) => return None,
            Self::Path(path) => path.to_string(),
            Self::PermanentAddress {
                address,
                found: Found::Pci,
            } => format!("{address}~pci"),
            Self::PermanentAddress {
                address,
                found: Found::Usb(device),
            } => format!(
                "{address}~usb~{}~{}{}",
                device.vendor,
                device.product,
                device.serial.as_ref().map_or_default(|serial| format!(
                    "~{}",
                    atomos_hexadecimal::encode(serial.0.as_bytes())
                ))
            ),
        })
    }

    /// The card the word `word` says ([`Card::word`]).
    ///
    /// # Errors
    ///
    /// [`Unidentified::Unworded`] for a word that says no card so.
    pub fn of_word(word: &str) -> Result<Self, Unidentified> {
        let unworded = || Unidentified::Unworded {
            written: word.to_owned(),
        };
        if let Ok(path) = word.parse::<DevicePath>() {
            return Ok(Self::Path(path));
        }
        let mut parts = word.split('~');
        let address: HardwareAddress = parts
            .next()
            .unwrap_or_default()
            .parse()
            .map_err(|_| unworded())?;
        let found = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("pci"), None, None, None) => Found::Pci,
            (Some("usb"), Some(vendor), Some(product), serial) => Found::Usb(UsbDevice {
                vendor: vendor.parse().map_err(|_| unworded())?,
                product: product.parse().map_err(|_| unworded())?,
                serial: serial
                    .map(|hex| {
                        atomos_hexadecimal::decode::<Vec<u8>>(hex)
                            .ok()
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                            .and_then(|said| said.parse().ok())
                            .ok_or_else(unworded)
                    })
                    .transpose()?,
            }),
            _ => return Err(unworded()),
        };
        if parts.next().is_some() {
            return Err(unworded());
        }
        Ok(Self::PermanentAddress { address, found })
    }
}

impl fmt::Display for Card {
    /// The card as a socket names it: its address or its slot.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermanentAddress { address, .. } | Self::Unbound(address) => {
                address.fmt(formatter)
            }
            Self::Path(path) => path.fmt(formatter),
        }
    }
}

/// Where the machine found a card it knows by its hardware address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Found {
    /// In a PCI slot: built in, or a card in the machine.
    Pci,
    /// On USB: a dock's, an adapter's.
    Usb(UsbDevice),
}

impl fmt::Display for Found {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pci => formatter.write_str("on PCI"),
            Self::Usb(device) => write!(formatter, "on USB as {device}"),
        }
    }
}

/// A USB device, as udev records it of a card on one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbDevice {
    /// Its vendor (`idVendor`, udev's `ID_VENDOR_ID`).
    pub vendor: UsbId,
    /// Its product (`idProduct`, udev's `ID_MODEL_ID`).
    pub product: UsbId,
    /// Its serial number, where it reports one (`iSerialNumber`, udev's
    /// `ID_SERIAL_SHORT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<UsbSerial>,
}

impl fmt::Display for UsbDevice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.vendor, self.product)?;
        match &self.serial {
            Some(serial) => write!(formatter, ", serial {serial}"),
            None => formatter.write_str(", no serial"),
        }
    }
}

/// A USB vendor's or product's number, as udev and `lsusb` write it: four
/// lowercase hex digits, `0bda`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UsbId(u16);

impl UsbId {
    /// The number.
    #[must_use]
    pub fn number(self) -> u16 {
        self.0
    }
}

impl From<u16> for UsbId {
    fn from(number: u16) -> Self {
        Self(number)
    }
}

impl FromStr for UsbId {
    type Err = Unidentified;

    fn from_str(written: &str) -> Result<Self, Unidentified> {
        let lower = written.len() == 4
            && written
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !lower {
            return Err(Unidentified::NoUsbId {
                written: written.to_owned(),
            });
        }
        Ok(Self(written.bytes().fold(0, |value, digit| {
            (value << 4) | u16::from(hex_digit(digit))
        })))
    }
}

impl TryFrom<String> for UsbId {
    type Error = Unidentified;

    fn try_from(written: String) -> Result<Self, Unidentified> {
        written.parse()
    }
}

impl From<UsbId> for String {
    fn from(id: UsbId) -> Self {
        id.to_string()
    }
}

impl fmt::Display for UsbId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0.to_be_bytes()))
    }
}

/// A USB device's serial number as udev records it (`ID_SERIAL_SHORT`):
/// the descriptor's string, its white space and every character outside
/// `0-9A-Za-z#+-.:=@_` made `_` (udev's `udev_replace_whitespace` and
/// `udev_replace_chars`), so that no value holds a space, a quote or a
/// glob's character; one to 126 characters, a string descriptor's most.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UsbSerial(String);

impl UsbSerial {
    /// The most characters a USB string descriptor holds: 126 of UTF-16.
    pub const LONGEST: usize = 126;

    /// The serial number udev records of a device whose descriptor says
    /// `said` (the device's `serial` in sysfs), as `usb_id` records it:
    /// none where a character is a control character, beyond ASCII or a
    /// comma; otherwise the spaces at either end taken off and each run of
    /// them within made one `_` (`udev_replace_whitespace`), then each
    /// character outside `0-9A-Za-z#+-.:=@_` made `_`, but a `\x` escape,
    /// which udev keeps (`udev_replace_chars`). None where nothing is left,
    /// as udev then records none.
    ///
    /// # Errors
    ///
    /// [`Unidentified::NoSerial`] for one udev records with an escape kept,
    /// which no record holds.
    pub fn of_descriptor(said: &str) -> Result<Option<Self>, Unidentified> {
        if said
            .chars()
            .any(|character| !(' '..='\u{7f}').contains(&character) || character == ',')
        {
            return Ok(None);
        }
        let words: Vec<&str> = said.split(' ').filter(|word| !word.is_empty()).collect();
        let joined: Vec<char> = words.join("_").chars().collect();
        let recorded: String = joined
            .iter()
            .enumerate()
            .map(|(at, character)| {
                // A `\x` escape is kept whole: its `x` as a letter.
                let escape = *character == '\\' && joined.get(at + 1) == Some(&'x');
                let kept =
                    character.is_ascii_alphanumeric() || "#+-.:=@_".contains(*character) || escape;
                if kept { *character } else { '_' }
            })
            .collect();
        if recorded.is_empty() {
            return Ok(None);
        }
        recorded.parse().map(Some)
    }
}

impl FromStr for UsbSerial {
    type Err = Unidentified;

    fn from_str(written: &str) -> Result<Self, Unidentified> {
        let recorded = (1..=Self::LONGEST).contains(&written.len())
            && written
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"#+-.:=@_".contains(&byte));
        if recorded {
            Ok(Self(written.to_owned()))
        } else {
            Err(Unidentified::NoSerial {
                written: written.to_owned(),
            })
        }
    }
}

impl TryFrom<String> for UsbSerial {
    type Error = Unidentified;

    fn try_from(written: String) -> Result<Self, Unidentified> {
        written.parse()
    }
}

impl From<UsbSerial> for String {
    fn from(serial: UsbSerial) -> Self {
        serial.0
    }
}

impl fmt::Display for UsbSerial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A card the kernel has, as the machine sees it: what [`Card::is`]
/// judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The permanent hardware address its driver reports: none where it
    /// reports none.
    pub permanent: Option<HardwareAddress>,
    /// The bus its device is on.
    pub on: Bus,
}

/// The bus a card the kernel has is on, as udev's `ID_PATH` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bus {
    /// A PCI slot, its own device's: `ID_PATH` the slot and nothing after.
    Pci(DevicePath),
    /// A USB device, whatever port and controller it is on.
    Usb(UsbDevice),
    /// Neither: a link of the machine's own, with no device, or a device
    /// on another bus.
    Other,
}

impl Bus {
    /// The bus the device at `device` (a link's `device` in sysfs,
    /// resolved) is on, as udev says it of a network card: [`Bus::Pci`]
    /// where the nearest device above it of a bus is a PCI device, or is
    /// reached through virtio's alone (`ID_PATH` the slot and nothing
    /// after it, as `path_id` writes it); [`Bus::Usb`] where it is a USB
    /// device's, with what `usb_id` records of the USB device above it --
    /// `idVendor`, `idProduct`, and `serial` as
    /// [`UsbSerial::of_descriptor`] records it; [`Bus::Other`] otherwise,
    /// and where any of that cannot be read or held. The one reading of a
    /// card's bus, for the installer and the atomos Network Manager alike.
    #[must_use]
    pub fn of_device(device: &Path) -> Self {
        let subsystem = |at: &Path| {
            std::fs::read_link(at.join("subsystem"))
                .ok()
                .and_then(|link| Some(link.file_name()?.to_string_lossy().into_owned()))
        };
        // The nearest device above of a bus other than virtio's: the root
        // is of none, so there is always one.
        let nearest = device
            .ancestors()
            .map(|at| (at, subsystem(at)))
            .find(|(_, bus)| bus.as_deref() != Some("virtio"));
        match nearest {
            Some((at, Some(bus))) if bus == "pci" => at
                .file_name()
                .and_then(|slot| format!("pci-{}", slot.to_string_lossy()).parse().ok())
                .map_or(Self::Other, Self::Pci),
            Some((at, Some(bus))) if bus == "usb" => at
                .ancestors()
                .find(|above| above.join("idVendor").is_file())
                .and_then(usb_device)
                .map_or(Self::Other, Self::Usb),
            _ => Self::Other,
        }
    }
}

impl Seen {
    /// The card the kernel's link at `link` (`/sys/class/net/<name>`) is:
    /// its permanent address -- its `address`, where the kernel says it was
    /// given no other (`addr_assign_type` 0, `NET_ADDR_PERM`); none where
    /// it was, as a bond's member wears its bond's -- and the bus of its
    /// device ([`Bus::of_device`]). None where the link has no device -- a
    /// link of the machine's own -- or went while it was read.
    #[must_use]
    pub fn of_link(link: &Path) -> Option<Self> {
        let device = std::fs::canonicalize(link.join("device")).ok()?;
        let read = |file: &str| std::fs::read_to_string(link.join(file)).ok();
        let permanent = read("addr_assign_type")
            .filter(|assigned| assigned.trim() == "0")
            .and_then(|_| read("address"))
            .and_then(|address| address.trim().parse().ok());
        Some(Self {
            permanent,
            on: Bus::of_device(&device),
        })
    }
}

/// The USB device at `at`, as `usb_id` records it: none where its numbers
/// cannot be read or its serial is one no record holds.
fn usb_device(at: &Path) -> Option<UsbDevice> {
    let read = |file: &str| std::fs::read_to_string(at.join(file)).ok();
    let number = |file: &str| read(file)?.trim_end_matches('\n').parse().ok();
    let serial = match read("serial") {
        Some(said) => UsbSerial::of_descriptor(said.trim_end_matches('\n')).ok()?,
        None => None,
    };
    Some(UsbDevice {
        vendor: number("idVendor")?,
        product: number("idProduct")?,
        serial,
    })
}

/// Why a text is no card's identity, or a card named by its address is
/// none the settings know.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unidentified {
    /// Neither form of a socket.
    #[error("{written:?} names no card: a card is named by {A_SOCKET}")]
    Unnamed {
        /// The text as it was given.
        written: String,
    },
    /// A card named by its address that nothing records where it was found.
    #[error(
        "the card {address} is named by its hardware address, and no entry of `adapters` \
         says where it was found: an address alone is any adapter's that says it"
    )]
    Unrecorded {
        /// The address.
        address: HardwareAddress,
    },
    /// No card as a word of a program's command line says one
    /// ([`Card::word`]).
    #[error(
        "{written:?} says no card: its slot, or its address and where it was found -- ~pci, or \
         ~usb~<vendor>~<product> and ~<serial in hex> where it reports one"
    )]
    Unworded {
        /// The text as it was given.
        written: String,
    },
    /// No USB vendor's or product's number.
    #[error("{written:?} is no USB vendor or product: four lowercase hex digits, 0bda")]
    NoUsbId {
        /// The text as it was given.
        written: String,
    },
    /// No serial number as udev records one.
    #[error(
        "{written:?} is no serial number as udev records one: 1 to 126 of 0-9, A-Z, a-z and \
         #+-.:=@_"
    )]
    NoSerial {
        /// The text as it was given.
        written: String,
    },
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
            return Err(Unidentified::Unnamed {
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
            Err(Unidentified::Unnamed {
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
mod tests;
