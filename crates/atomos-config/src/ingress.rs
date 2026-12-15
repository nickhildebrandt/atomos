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
//! An attachment to a network that arrives tagged names its VLAN, as the
//! configuration declares it: the loader judges the VLAN's frames on its
//! port by it, and asks the kernel only which port that is.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_node::xdp::{Attachment, Protection};

use crate::schema::Config;
use crate::schema::networks::{Role, mask, parse_cidr};

/// Each interface the program is attached to, in the networks' order.
#[must_use]
pub fn attachments(config: &Config) -> Vec<Attachment> {
    config
        .networks
        .iter()
        .filter(|network| network.pppoe.is_none() && !config.is_tunnel(network))
        .map(|network| {
            let provides = network.role.value == Role::Provider;
            let mut protections = BTreeSet::from([Protection::Early]);
            if provides {
                protections.insert(Protection::Storm);
            }
            // Kea's subnet: the check step refuses a served network whose
            // address is none, and DHCP is limited only where there is one.
            let subnet = parse_cidr(&network.address.value)
                .filter(|_| provides && network.dhcp.is_some())
                .map(|(octets, prefix)| Ipv4Addr::from(u32::from_be_bytes(octets) & mask(prefix)));
            if subnet.is_some() {
                protections.insert(Protection::Dhcp);
            }
            Attachment {
                interface: network.name.value.clone(),
                vlan: config.tagged_vlan(network),
                protections,
                subnet,
            }
        })
        .collect()
}
