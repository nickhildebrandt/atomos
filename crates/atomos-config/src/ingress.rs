// SPDX-License-Identifier: Apache-2.0

//! Where a machine's XDP ingress program is attached, and what it does
//! there (decision 0086), derived from its networks: no field says it.
//!
//! The program is attached to the interface of every network whose frames
//! are Ethernet's -- a wire, a VLAN on one, a bond, a wireless network --
//! and to none whose interface is a tunnel or a PPPoE session, which carry
//! no hardware address:
//!
//! - **early** on each: what the ruleset's early chain drops on every
//!   interface anyway, dropped before the stack.
//! - **dhcp** on each network Kea serves -- one this machine provides with
//!   a range to hand out: a client's messages held to their budgets per
//!   source, per port and in total, the limit the ruleset cannot give Kea's
//!   packet socket (Q-408). A client is known by a lease in the subnet Kea
//!   serves there, which the attachment names by its first address -- Kea's
//!   number for it. Nothing here is bridged yet; a bridged network gets its
//!   limit from the ruleset again (decision 0086).
//! - **storm** on each network this machine provides: broadcast and
//!   multicast held to theirs. A network somebody else runs is theirs to
//!   keep quiet, and its multicast -- a provider's television among it -- is
//!   not this machine's to count.
//!
//! Each attachment carries the network's number -- its place among the
//! configuration's networks, from 1 -- by which the program keeps a
//! network's clients and budgets apart from every other's on one port. An
//! attachment to a network that arrives tagged names its VLAN, as the
//! configuration declares it: the program judges the VLAN's frames on its
//! port by it, and the attaching unit asks the kernel only which port that
//! is. On a machine the build is bound to, it names the sockets the network
//! arrives on as the settings name them -- its card, or every card of its
//! bond: the program judges a bond's networks on its cards, and the boot's
//! assessment tells an interface NetworkManager did not make from hardware
//! that is not there by them. Each card of a bond is judged by a unit of
//! its own as it appears ([`cards`]).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_ingress_definition::attachment::{Attachment, Protection};

use crate::schema::Config;
use crate::schema::networks::{Fixed, Network, Role, mask};

/// Each interface the program is attached to, in the networks' order, each
/// numbered by its network's place among them all.
#[must_use]
pub fn attachments(config: &Config) -> Vec<Attachment> {
    attached(config)
        .into_iter()
        .map(|(_, attachment)| attachment)
        .collect()
}

/// The units of the program whose stop takes it off a port
/// ([`crate::protection::held`]): the one that loads and pins it, whose
/// stop unpins all of it; the file system it is pinned in, named by its
/// path, whose unmount takes every pin with it; each network's, whose stop
/// takes its entries and its links away; and each card's of a bond of
/// `cards` ([`cards`]), whose stop takes the program off the card, by its
/// name ([`card_name`](atomos_ingress_definition::units::card_name)). None
/// for no attachment, where
/// nothing of the program runs. The one that tells it the clients holding a
/// lease is not among them: its stop leaves the program and every budget
/// in place, the clients it was told kept, and the boot's assessment judges
/// and holds nothing on a running machine.
#[must_use]
pub fn held(attachments: &[Attachment], cards: &[String]) -> Vec<crate::protection::Held> {
    use atomos_ingress_definition::layout::{PINS, PINS_MOUNT};
    use atomos_ingress_definition::units::{UNIT, card_instance, card_name, instance};

    use crate::protection::{Held, Layer, Taken};

    if attachments.is_empty() {
        return Vec::new();
    }
    [
        (UNIT.to_owned(), UNIT.to_owned()),
        (PINS_MOUNT.to_owned(), PINS.to_owned()),
    ]
    .into_iter()
    .chain(attachments.iter().map(|attachment| {
        let unit = instance(&attachment.interface);
        (unit.clone(), unit)
    }))
    .chain(
        cards
            .iter()
            .filter_map(|socket| card_name(attachments, socket))
            .map(|name| {
                let unit = card_instance(&name);
                (unit.clone(), unit)
            }),
    )
    .map(|(unit, named)| Held {
        unit,
        named,
        layer: Layer::RateLimit,
        taken: Taken::Ingress,
    })
    .collect()
}

/// Each card of a bond the program is attached for, by the socket the
/// machine's binding names it by, in the networks' order and each once: a
/// card's own unit judges every network on its bond on the card as it
/// appears, and takes what it judged away as it goes, while the bond and
/// its networks' Kea run on (decision 0086). None on a machine with no
/// binding or no bond.
#[must_use]
pub fn cards(config: &Config) -> Vec<String> {
    let Some(machine) = config.machine.as_ref() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (network, _) in attached(config) {
        let Some(bond) = machine.bond_of(&network.name.value) else {
            continue;
        };
        for socket in &bond.sockets {
            if atomos_ingress_definition::attachment::socket_named(socket) && !out.contains(socket)
            {
                out.push(socket.clone());
            }
        }
    }
    out
}

/// Each network the program is attached for, with its attachment, as
/// [`attachments`] says them.
#[must_use]
pub fn attached(config: &Config) -> Vec<(&Network, Attachment)> {
    config
        .networks
        .iter()
        .zip(1_u32..)
        .filter(|(network, _)| network.pppoe.is_none() && !config.is_tunnel(network))
        .map(|(network, number)| {
            let provides = network.role.value == Role::Provider;
            let mut protections = BTreeSet::from([Protection::Early]);
            if provides {
                protections.insert(Protection::Storm);
            }
            // Kea's subnet: the check step refuses a served network whose
            // address is none, and DHCP is limited only where there is one.
            let subnet = network
                .address
                .value
                .fixed()
                .map(Fixed::cidr)
                .filter(|_| provides && network.dhcp.is_some())
                .map(|(octets, prefix)| Ipv4Addr::from(u32::from_be_bytes(octets) & mask(prefix)));
            if subnet.is_some() {
                protections.insert(Protection::Dhcp);
            }
            let attachment = Attachment {
                number,
                interface: network.name.value.clone(),
                vlan: config.tagged_vlan(network),
                // A bond's name, where the settings bind a network to a bond
                // no untagged network is, names no hardware.
                sockets: config
                    .machine
                    .as_ref()
                    .map_or_default(|machine| machine.hardware_of(&network.name.value))
                    .into_iter()
                    .filter(|socket| atomos_ingress_definition::attachment::socket_named(socket))
                    .collect(),
                protections,
                subnet,
            };
            (network, attachment)
        })
        .collect()
}
