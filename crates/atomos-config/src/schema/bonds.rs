// SPDX-License-Identifier: Apache-2.0

//! Sockets bundled into one port, written in the configuration (Q-116, Q-119).
//!
//! A bond is the settings file's to declare when only the machine in front of
//! the installer knows its sockets. It is the configuration's when every
//! machine it builds has the same ones -- identical machines, whose sockets
//! are known by their PCI slots or, for one machine, by their hardware
//! addresses. Either way it is the same thing: a name a network's `port`
//! uses, a mode, and two or more sockets; and the rules that hold it -- the
//! port rule, a socket in one bond, no bond nobody uses -- are the settings'
//! one set, which the command line holds the configuration's bindings to.
//!
//! What is checked here is each declaration on its own terms: a name a
//! device can have, a mode that exists, and sockets written as sockets.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// Two or more sockets bundled into one port.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bond {
    /// What a network's `port` calls it.
    pub name: Spanned<String>,

    /// How the sockets share the traffic. LACP when left out.
    #[serde(default)]
    pub mode: Option<Spanned<Mode>>,

    /// The sockets, each by its hardware address or its PCI slot.
    pub ports: Vec<Spanned<String>>,
}

impl Bond {
    /// The mode, written or defaulted.
    #[must_use]
    pub fn mode_or_default(&self) -> Mode {
        self.mode.as_ref().map_or(Mode::Lacp, |mode| mode.value)
    }
}

/// How a bond's sockets share the traffic, under the settings file's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// IEEE 802.3ad, negotiated with the switch. The default.
    Lacp,
    /// One socket at a time, another taking over.
    ActiveBackup,
    /// Packet by packet, each socket in turn.
    BalanceRr,
    /// By a hash of the addresses.
    BalanceXor,
    /// Outgoing by load.
    BalanceTlb,
    /// Both directions by load.
    BalanceAlb,
}

impl Mode {
    /// The word the configuration and the settings file write.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Lacp => "lacp",
            Self::ActiveBackup => "active-backup",
            Self::BalanceRr => "balance-rr",
            Self::BalanceXor => "balance-xor",
            Self::BalanceTlb => "balance-tlb",
            Self::BalanceAlb => "balance-alb",
        }
    }
}

/// A hardware address, as every tool on a Linux machine writes one: six pairs
/// of lowercase hex digits.
///
/// The settings file holds its ports to the same form, and a test in the
/// command line, which reads both, keeps the two one rule.
#[must_use]
pub fn is_hardware_address(value: &str) -> bool {
    let pairs: Vec<&str> = value.split(':').collect();
    pairs.len() == 6 && pairs.iter().all(|pair| lower_hex(pair, 2))
}

/// A socket by the PCI slot it is in, as udev writes its `ID_PATH`:
/// `pci-0000:03:00.0` -- domain, bus, device and function.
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

/// Exactly this many hex digits, in lower case, as the kernel writes them.
fn lower_hex(text: &str, digits: usize) -> bool {
    text.len() == digits
        && text
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// What a socket is written as, for a refusal.
pub(crate) const A_SOCKET: &str = "a hardware address as six lowercase hex pairs, \
                                   a4:bb:6d:00:1f:01, or the PCI slot as udev writes it, \
                                   pci-0000:03:00.0";

/// Check every bond on its own terms: a name a device can have, said once,
/// and sockets written as sockets.
///
/// # Errors
///
/// The first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, bonds: &[Bond]) -> Result<(), ConfigError> {
    let mut seen: Vec<&str> = Vec::new();
    for bond in bonds {
        let name = &bond.name.value;
        let usable = name.len() <= 15
            && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !usable {
            return Err(invalid(
                path,
                &bond.name,
                "bonds.name",
                "not a usable bond name",
                "1 to 15 characters of a-z, 0-9 and underscore, starting with a letter",
                "a network's `port` names the bond by it, as it names a network by its name",
            ));
        }
        if seen.contains(&name.as_str()) {
            return Err(invalid(
                path,
                &bond.name,
                "bonds.name",
                "a bond declared twice",
                "each bond once",
                "two bonds of one name are one port twice: merge them, or name one differently",
            ));
        }
        seen.push(name);
        for port in &bond.ports {
            if !is_hardware_address(&port.value) && !is_pci_path(&port.value) {
                return Err(invalid(
                    path,
                    port,
                    "bonds.ports",
                    "not a socket",
                    A_SOCKET,
                    "a bond bundles sockets, named by what does not change with the order the \
                     kernel found them in -- `ip link` shows the address, `udevadm info` the \
                     slot as ID_PATH",
                ));
            }
        }
    }
    Ok(())
}

fn invalid(
    path: &str,
    value: &Spanned<String>,
    field: &str,
    problem: &str,
    expected: &str,
    remedy: &str,
) -> ConfigError {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: format!("{:?}", value.value),
        remedy: remedy.to_owned(),
    }
    .at()
}

#[cfg(test)]
mod tests {
    use super::{is_hardware_address, is_pci_path};

    #[test]
    fn a_socket_is_its_address_or_its_slot_as_the_kernel_writes_them() {
        assert!(is_hardware_address("a4:bb:6d:00:1f:01"));
        assert!(!is_hardware_address("A4:BB:6D:00:1F:01"));
        assert!(is_pci_path("pci-0000:03:00.0"));
        assert!(is_pci_path("pci-0001:1f:1f.7"));
        for slot in [
            "pci-03:00.0",
            "pci-0000:03:0A.0",
            "pci-0000:03:20.0",
            "pci-0000:03:00.8",
            "0000:03:00.0",
            "pci-0000:03:00",
        ] {
            assert!(!is_pci_path(slot), "{slot}");
        }
    }
}
