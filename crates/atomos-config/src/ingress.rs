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
//! that is not there by them.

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
/// path, whose unmount takes every pin with it; and each network's, whose stop
/// takes its entries and its links away. None for no attachment, where
/// nothing of the program runs. The one that tells it the clients holding a
/// lease is not among them: its stop leaves the program and every budget
/// in place, the clients it was told kept, and the boot's assessment judges
/// and holds nothing on a running machine.
#[must_use]
pub fn held(attachments: &[Attachment]) -> Vec<crate::protection::Held> {
    use atomos_ingress_definition::layout::{PINS, PINS_MOUNT};
    use atomos_ingress_definition::units::{UNIT, instance};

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
    .map(|(unit, named)| Held {
        unit,
        named,
        area: "ingress",
        layer: Layer::RateLimit,
        taken: Taken::Ingress,
    })
    .collect()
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
