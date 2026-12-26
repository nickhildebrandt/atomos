// SPDX-License-Identifier: Apache-2.0

//! Sockets bundled into one, written in the configuration (Q-116, Q-119).
//!
//! A bond is the settings file's to declare when only the machine in front of
//! the installer knows its sockets. It is the configuration's when every
//! machine it builds has the same ones -- identical machines, whose sockets
//! are known by their PCI slots or, for one machine, by their hardware
//! addresses. Either way it is the same thing: a name a network's `socket`
//! uses, a mode, and two or more sockets; and the rules that hold it -- the
//! socket rule, a socket in one bond, no bond nobody uses -- are the settings'
//! one set, which the command line holds the configuration's bindings to.
//!
//! What is checked here is each declaration on its own terms: a name a
//! device can have, a mode that exists, and sockets written as sockets.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// Two or more sockets bundled into one, which a network's `socket` names.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bond {
    /// What a network's `socket` calls it.
    pub name: Spanned<String>,

    /// How the sockets share the traffic: a fact of the switch the bond is
    /// plugged into, written on every bond (decision 0100) -- a bond whose
    /// mode the switch does not share never comes up.
    pub mode: Spanned<Mode>,

    /// The sockets, each by its hardware address or its PCI slot.
    pub sockets: Vec<Spanned<String>>,

    /// How many independent switches its sockets reach: a fact of the
    /// wiring atomos cannot know ([`SWITCHES`]).
    #[serde(default)]
    pub switches: Option<Spanned<u8>>,
}

/// What a bond's `switches` states (Q-613, roadmap M4.95): how many
/// independent switches its sockets are plugged into -- two where a switch
/// lost leaves the bond a socket on the other. A fact of the wiring, which
/// atomos cannot know (rules.md, the classes): absent, one is assumed, the
/// assumption that makes the risk analysis stricter (D5). A network on a
/// socket that is no bond reaches one switch, derived and never asked
/// (D8); a single switch that machines others depend on reach their
/// networks through is a finding of the analysis
/// ([`crate::warnings::SINGLE_SWITCH`]).
pub const SWITCHES: &str = "how many independent switches the bond's sockets reach";

impl Described for Bond {
    const BLOCK: &'static Block = {
        let (name, mode, sockets, switches) = match None::<&Self> {
            Some(Self {
                name,
                mode,
                sockets,
                switches,
            }) => (Some(name), Some(mode), Some(sockets), Some(switches)),
            None => (None, None, None, None),
        };
        &Block {
            name: "Bond",
            help: "Two or more sockets bundled into one, which a network's `socket` names.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("how a network's `socket` names the bond"),
                    "What a network's `socket` calls it.",
                ),
                Field::of(
                    mode,
                    "mode",
                    Kind::Fact,
                    Absence::Refused(
                        "what the switch the bond is plugged into is set to, a fact atomos does \
                            not guess -- a bond whose mode the switch does not share never comes \
                            up (decision 0100)",
                    ),
                    "How the sockets share the traffic: a fact of the switch the bond is plugged \
                        into, written on every bond (decision 0100) -- a bond whose mode the \
                        switch does not share never comes up.",
                ),
                Field::of(
                    sockets,
                    "sockets",
                    Kind::Fact,
                    Absence::Refused(
                        "which sockets the bond bundles; atomos cannot know the machine's wiring",
                    ),
                    "The sockets, each by its hardware address or its PCI slot.",
                ),
                Field::of(
                    switches,
                    "switches",
                    Kind::Fact,
                    Absence::Assumed(
                        "one switch, the assumption that makes the analysis of single points \
                            stricter (D5)",
                    ),
                    "How many independent switches the bond's sockets are plugged into: two \
                        where losing one switch leaves the bond a socket on the other.",
                ),
            ],
        }
    };
}

/// How a bond's sockets share the traffic, under the settings file's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// IEEE 802.3ad, negotiated with the switch.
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

impl Shaped for Mode {
    const SHAPE: Shape = {
        let (Some(
            Self::Lacp
            | Self::ActiveBackup
            | Self::BalanceRr
            | Self::BalanceXor
            | Self::BalanceTlb
            | Self::BalanceAlb,
        )
        | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Lacp.word(),
                help: "IEEE 802.3ad, negotiated with the switch.",
            },
            Word {
                word: Self::ActiveBackup.word(),
                help: "One socket at a time, another taking over.",
            },
            Word {
                word: Self::BalanceRr.word(),
                help: "Packet by packet, each socket in turn.",
            },
            Word {
                word: Self::BalanceXor.word(),
                help: "By a hash of the addresses.",
            },
            Word {
                word: Self::BalanceTlb.word(),
                help: "Outgoing by load.",
            },
            Word {
                word: Self::BalanceAlb.word(),
                help: "Both directions by load.",
            },
        ]))
    };
}

impl Mode {
    /// The word the configuration and the settings file write.
    #[must_use]
    pub const fn word(self) -> &'static str {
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
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, bonds: &[Bond]) -> Result<(), Error> {
    let mut seen: Vec<&str> = Vec::new();
    for bond in bonds {
        let name = &bond.name.value;
        super::units::named(
            path,
            "bonds.name",
            &bond.name,
            super::units::NETWORK_NAME,
            "becomes an interface's name, and a network's `socket` names the bond by it",
        )?;
        super::units::not_a_pod_s(path, "bonds.name", &bond.name)?;
        if seen.contains(&name.as_str()) {
            return Err(invalid(
                path,
                &bond.name,
                "bonds.name",
                "a bond declared twice",
                "each bond once",
                "two bonds of one name are one socket twice: merge them, or name one differently",
            ));
        }
        seen.push(name);
        for port in &bond.sockets {
            if !is_hardware_address(&port.value) && !is_pci_path(&port.value) {
                return Err(invalid(
                    path,
                    port,
                    "bonds.sockets",
                    "not a socket",
                    A_SOCKET,
                    "a bond bundles sockets, named by what does not change with the order the \
                     kernel found them in -- `ip link` shows the address, `udevadm info` the \
                     slot as ID_PATH",
                ));
            }
        }
        if let Some(switches) = &bond.switches {
            reached(path, bond, switches)?;
        }
    }
    Ok(())
}

/// A bond's `switches` against its sockets: one switch at least, and no
/// more than it has sockets to plug into them.
fn reached(path: &str, bond: &Bond, switches: &Spanned<u8>) -> Result<(), Error> {
    let sockets = bond.sockets.len();
    if switches.value > 0 && usize::from(switches.value) <= sockets {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(switches),
        field: "bonds.switches".to_owned(),
        problem: if switches.value == 0 {
            "a bond that reaches no switch".to_owned()
        } else {
            format!(
                "{} switches reached through {sockets} socket{}",
                switches.value,
                if sockets == 1 { "" } else { "s" }
            )
        },
        expected: format!("{SWITCHES}: one at least, and no more than its sockets"),
        found: switches.value.to_string(),
        remedy: "count the switches the bond's sockets are plugged into: each socket reaches \
                 one, and two sockets on two switches are two"
            .to_owned(),
    }
    .at())
}

fn invalid(
    path: &str,
    value: &Spanned<String>,
    field: &str,
    problem: &str,
    expected: &str,
    remedy: &str,
) -> Error {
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
    use super::{Mode, is_hardware_address, is_pci_path};

    /// Verifies: S-VALUE-1. Technique: exhaustive. Oracle: reference.
    ///
    /// Each mode's word, as the schema and the settings file write it, is
    /// the one serde reads back as that mode, and no other mode's.
    #[test]
    fn each_mode_s_word_is_read_back_as_that_mode() {
        let every = [
            Mode::Lacp,
            Mode::ActiveBackup,
            Mode::BalanceRr,
            Mode::BalanceXor,
            Mode::BalanceTlb,
            Mode::BalanceAlb,
        ];
        for mode in every {
            let read: Mode = atomos_yaml::read(mode.word()).expect("a mode's word");
            assert_eq!(read, mode, "{}", mode.word());
        }
        let words: std::collections::BTreeSet<&str> =
            every.iter().map(|mode| mode.word()).collect();
        assert_eq!(words.len(), every.len());
    }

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
