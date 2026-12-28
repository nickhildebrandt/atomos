// SPDX-License-Identifier: Apache-2.0

//! A virtual machine's settings, derived as the project is assembled
//! (roadmap M11.8; Q-034 as Q-404 amended it, Q-424): which machines have
//! them, and every card's address held to be its own across the project
//! (REQ-CONFIG-505).
//!
//! A single virtual machine -- `target: vm`, one machine or a member of a
//! router pair -- is given its hardware by whoever attaches it, so its
//! settings are known when it is built: each wired network its file binds
//! to no socket (Q-119) is on a card of its own, at the address
//! [`atomos_settings::hardware_address`] derives from the project's, the
//! machine's and the network's names. A class's machines are told apart by
//! whoever makes each, never by its image (rule 4), so a class derives
//! none; nor does a machine whose every network its file binds. A wireless
//! network is joined by a radio, whose address is its maker's and no
//! hypervisor's to choose: its file binds it by `socket:`, or its settings
//! do. A virtual machine a workload names is built generalized for a VM
//! set's instances (decision 0377, roadmap M11.2, not built): it is no
//! single machine, and derives none when that is built.
//!
//! What derives them is this one function, so that what `atomos validate`
//! holds to be the machine's hardware is what `atomos build` binds the image
//! by and writes beside it.

use atomos_hardware_address::HardwareAddress;
use atomos_settings::Settings;

use super::{Entry, Instances, Project};
use crate::error::{Anchor, Contradiction, Error};
use crate::schema::{Config, Target, at};

/// The settings `config`, the machine `entry` of `project`, is derived:
/// none but for a single virtual machine with a network its file binds to
/// no socket.
pub(super) fn derived(project: &Project, entry: &Entry, config: &Config) -> Option<Settings> {
    if config.target.value != Target::Vm || entry.instances.value == Instances::Many {
        return None;
    }
    let unbound: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| {
            network.socket.is_none() && network.wifi.is_none() && !config.is_tunnel(network)
        })
        .map(|network| network.name.value.as_str())
        .collect();
    (!unbound.is_empty())
        .then(|| Settings::derived(&project.name.value, entry.name.value.host_name(), unbound))
}

/// A card's address, whose it is and where that is said.
struct Card<'a> {
    address: &'a str,
    /// The machine's file.
    file: &'a str,
    /// The machine.
    machine: &'a str,
    /// The network it is on, or the bond it is in.
    on: &'a str,
    /// Where it is said: the network's name, for an address derived; its
    /// `socket` or the bond's socket, for one written.
    anchor: Anchor,
    derived: bool,
}

impl Card<'_> {
    /// The card, said in a sentence.
    fn who(&self) -> String {
        if self.derived {
            format!("the card derived for {}'s {}", self.machine, self.on)
        } else {
            format!("the socket {}'s file writes for {}", self.machine, self.on)
        }
    }

    /// Its anchor, its file named where it is another than `primary`.
    fn anchored(&self, primary: &str) -> Anchor {
        Anchor {
            file: (self.file != primary).then(|| self.file.to_owned()),
            ..self.anchor.clone()
        }
    }
}

/// Every card's hardware address of `machines` -- each derived, each a
/// network's or a bond's socket written as one -- in the project's order.
fn cards<'a>(machines: &'a [(&Entry, String, Config)]) -> Vec<Card<'a>> {
    let mut cards = Vec::new();
    for (entry, file, config) in machines {
        let machine = entry.name.value.host_name();
        for network in &config.networks {
            let written = network
                .socket
                .as_ref()
                .filter(|socket| HardwareAddress::read_lower_case(&socket.value).is_ok());
            let derived = config
                .derived_settings
                .iter()
                .flat_map(|settings| &settings.networks)
                .find(|wiring| wiring.network == network.name.value);
            let (address, anchor) = match (written, derived) {
                (Some(socket), _) => (
                    socket.value.as_str(),
                    Anchor {
                        file: None,
                        location: at(socket),
                        field: "networks.socket".to_owned(),
                        note: format!("the socket {}, written", socket.value),
                    },
                ),
                (None, Some(wiring)) => (
                    wiring.socket.as_str(),
                    Anchor {
                        file: None,
                        location: at(&network.name),
                        field: "networks.name".to_owned(),
                        note: format!(
                            "on a card at {}, derived from the project's, {machine}'s and the \
                             network's names",
                            wiring.socket
                        ),
                    },
                ),
                (None, None) => continue,
            };
            cards.push(Card {
                address,
                file,
                machine,
                on: &network.name.value,
                anchor,
                derived: written.is_none(),
            });
        }
        for bond in &config.bonds {
            for socket in bond
                .sockets
                .iter()
                .filter(|socket| HardwareAddress::read_lower_case(&socket.value).is_ok())
            {
                cards.push(Card {
                    address: &socket.value,
                    file,
                    machine,
                    on: &bond.name.value,
                    anchor: Anchor {
                        file: None,
                        location: at(socket),
                        field: "bonds.sockets".to_owned(),
                        note: format!("the socket {}, written", socket.value),
                    },
                    derived: false,
                });
            }
        }
    }
    cards
}

/// Every address derived for a virtual machine's card is that card's alone
/// in the project: no other card derived, and no socket a machine's file
/// writes, has it (REQ-CONFIG-505). Two cards of one address on one
/// network take each other's frames, and a hypervisor refuses the second.
///
/// # Errors
///
/// The first address derived that another card of the project has, at the
/// later of the two cards in the project's order, the other beside it.
pub(super) fn addresses_held_once(machines: &[(&Entry, String, Config)]) -> Result<(), Error> {
    let cards = cards(machines);
    for (index, here) in cards.iter().enumerate() {
        let Some(there) = cards[..index]
            .iter()
            .find(|there| there.address == here.address && (here.derived || there.derived))
        else {
            continue;
        };
        let remedy = if here.derived && there.derived {
            "a card's address is derived from the project's, the machine's and the network's \
             names, and these two names give one: rename one of the two machines or networks, \
             or bind one of the two networks by its `socket:`"
        } else {
            "a socket written in a file is one card's: write the address of the card that is \
             there, or bind the virtual machine's network by its own `socket:`"
        };
        return Err(Contradiction {
            path: here.file.to_owned(),
            problem: format!(
                "{} is the hardware address of two cards of the project: {}, and {}",
                here.address,
                there.who(),
                here.who()
            ),
            primary: here.anchored(here.file),
            related: vec![there.anchored(here.file)],
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}
