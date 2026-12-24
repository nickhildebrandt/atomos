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

use atomos_network_plan::Card;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;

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

/// What a socket is written as, for a refusal: the plan's one form of a
/// card (roadmap M21.1).
pub(crate) const A_SOCKET: &str = atomos_network_plan::A_CARD;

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
            if port.value.parse::<Card>().is_err() {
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
