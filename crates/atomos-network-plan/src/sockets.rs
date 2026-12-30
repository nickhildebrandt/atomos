// SPDX-License-Identifier: Apache-2.0

//! A socket -- the port a network's cable is plugged into -- by either of
//! the two things that name one on every machine (Q-116, Q-119): its
//! hardware address, or the PCI slot its card is in. The configuration's
//! bonds and networks and the settings file's are held to these one rules,
//! so that a socket one of them takes the other takes too.

use std::fmt;

use atomos_hardware_address::HardwareAddress;

/// What a socket is written as, for a refusal that names the form.
pub const A_SOCKET: &str = "a hardware address as six lowercase hex pairs, a4:bb:6d:00:1f:01, \
                            or the PCI slot as udev writes it, pci-0000:03:00.0";

/// Whether `value` is a socket by the PCI slot it is in, as udev writes its
/// `ID_PATH`: `pci-0000:03:00.0` -- domain, bus, device and function. The
/// same slot on every machine of one build, which a hardware address is not
/// (Q-119).
#[must_use]
pub fn is_pci_path(value: &str) -> bool {
    let Some(address) = value.strip_prefix("pci-") else {
        return false;
    };
    let Some((slot, function)) = address.split_once('.') else {
        return false;
    };
    let parts: Vec<&str> = slot.split(':').collect();
    let [domain, bus, device] = parts[..] else {
        return false;
    };
    lower_hex(domain, 4)
        && lower_hex(bus, 2)
        && lower_hex(device, 2)
        // Thirty-two devices on a bus, and eight functions on a device.
        && u8::from_str_radix(device, 16).is_ok_and(|device| device < 32)
        && matches!(function, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7")
}

/// Whether `value` names a socket by either of the two things that name
/// one, rather than a bond: its card's hardware address as the kernel
/// writes it, six pairs of lower-case hex digits read by the one reader of
/// them (roadmap M3.339), or the PCI slot it is in.
#[must_use]
pub fn is_socket(value: &str) -> bool {
    HardwareAddress::read_lower_case(value).is_ok() || is_pci_path(value)
}

/// A socket as a machine's settings name it, read once where they are
/// read: a card by its hardware address, a PCI slot, or neither -- a
/// bond's name -- as [`is_socket`] tells them, so that every later check
/// takes what was read rather than the text again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// The text, as the settings write it.
    written: String,
    /// The card's hardware address, where it names a card by it.
    card: Option<HardwareAddress>,
    /// Whether it names the PCI slot a card is in.
    slot: bool,
}

impl Socket {
    /// `written`, read.
    #[must_use]
    pub fn read(written: String) -> Self {
        let card = HardwareAddress::read_lower_case(&written).ok();
        let slot = card.is_none() && is_pci_path(&written);
        Self {
            written,
            card,
            slot,
        }
    }

    /// The text, as the settings write it.
    #[must_use]
    pub fn written(&self) -> &str {
        &self.written
    }

    /// The card's hardware address, where it names a card by it.
    #[must_use]
    pub fn card(&self) -> Option<HardwareAddress> {
        self.card
    }

    /// Whether it names a socket rather than a bond: [`is_socket`] of its
    /// text.
    #[must_use]
    pub fn is_socket(&self) -> bool {
        self.card.is_some() || self.slot
    }
}

impl From<&str> for Socket {
    fn from(written: &str) -> Self {
        Self::read(written.to_owned())
    }
}

impl From<String> for Socket {
    fn from(written: String) -> Self {
        Self::read(written)
    }
}

impl fmt::Display for Socket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

/// Exactly `digits` hex digits, in lower case, as the kernel writes them.
fn lower_hex(text: &str, digits: usize) -> bool {
    text.len() == digits
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{Socket, is_pci_path, is_socket};

    /// Verifies: Q-119, REQ-NET-826. Technique: partition, boundary. Oracle:
    /// specification -- the kernel's `%pM` (six pairs, lower case) and
    /// udev's `ID_PATH` of a PCI card (`pci-%04x:%02x:%02x.%x`, a device
    /// below 32 and a function below 8, the PCI Local Bus Specification's
    /// bounds).
    #[test]
    fn a_socket_is_its_address_or_its_slot_as_the_kernel_writes_them() {
        for socket in [
            "a4:bb:6d:00:1f:01",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
        ] {
            assert!(is_socket(socket), "{socket}");
        }
        for socket in ["pci-0000:03:00.0", "pci-0001:1f:1f.7", "pci-ffff:ff:00.0"] {
            assert!(is_pci_path(socket), "{socket}");
            assert!(is_socket(socket), "{socket}");
        }
        for wrong in [
            "A4:BB:6D:00:1F:01",
            "a4:bb:6d:00:1f",
            "a4:bb:6d:00:1f:01:02",
            "a4-bb-6d-00-1f-01",
            "a4:bb:6d:00:1f:0g",
            "a4:bb:6d:00:1f:001",
            "",
        ] {
            assert!(!is_socket(wrong), "{wrong}");
        }
        for wrong in [
            "pci-0000:03:20.0",
            "pci-0000:03:00.8",
            "pci-03:00.0",
            "pci-0000:03:00",
            "pci-0000:03:00.00",
            "pci-0000:03:0A.0",
            "pci-0000:03:0g.0",
            "pci-0000:3:00.0",
            "pci-0000:03:00:00.0",
            "PCI-0000:03:00.0",
            "0000:03:00.0",
        ] {
            assert!(!is_pci_path(wrong), "{wrong}");
        }
        for neither in ["enp3s0", "trunk", "a4:bb:6d:00:1f", "pci-0000:03:00.8"] {
            assert!(!is_socket(neither), "{neither}");
        }
    }

    /// Verifies: Q-119, REQ-NET-826. Technique: partition, each kind of
    /// socket and what is none. Oracle: [`is_socket`], which a socket read
    /// once tells alike.
    #[test]
    fn a_socket_read_once_is_what_its_text_is() {
        for (written, card, socket) in [
            ("a4:bb:6d:00:1f:01", true, true),
            ("pci-0000:03:00.0", false, true),
            ("A4:BB:6D:00:1F:01", false, false),
            ("pci-0000:03:00.8", false, false),
            ("trunk", false, false),
            ("", false, false),
        ] {
            let read = Socket::from(written);
            assert_eq!(read.written(), written);
            assert_eq!(read.to_string(), written);
            assert_eq!(read.card().is_some(), card, "{written}");
            assert_eq!(read.is_socket(), socket, "{written}");
            assert_eq!(read.is_socket(), is_socket(written), "{written}");
        }
    }
}
