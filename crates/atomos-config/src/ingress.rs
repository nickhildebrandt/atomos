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
//!
//! The program judges a network's frames at each place they arrive -- its
//! port, or each card of a bond, with its VLAN -- by an entry of its table of
//! interfaces, which holds [`NETWORKS`] and no flood can grow: a machine whose
//! networks would take more is refused ([`room`]) when the configuration is
//! validated, and again once the machine's settings bind its bonds' cards,
//! before anything is built -- never left to the kernel's refusal of the
//! entry past it at boot.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_ingress_definition::attachment::{Attachment, Protection};
use atomos_ingress_definition::layout::NETWORKS;

use crate::error::{Anchor, Contradiction, Error};
use crate::schema::networks::{Fixed, Network, Role, mask};
use crate::schema::{Config, at};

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

/// The places the program judges `network`'s frames at, `attachment` its
/// attachment, each an entry of its table of interfaces: each card the
/// machine's binding names for it -- its own, or its bond's -- or, where no
/// machine binds it, each socket of the configuration's bond its `socket`
/// names; one where neither says, its port.
fn places(config: &Config, network: &Network, attachment: &Attachment) -> usize {
    if !attachment.sockets.is_empty() {
        return attachment.sockets.len();
    }
    network
        .socket
        .as_ref()
        .and_then(|socket| {
            config
                .bonds
                .iter()
                .find(|bond| bond.name.value == socket.value)
        })
        .map_or(1, |bond| bond.sockets.len())
}

/// That the program has room for every place it judges this machine's
/// networks at: at most [`NETWORKS`] -- a PPPoE session and a tunnel take
/// none, as the program is attached for neither.
///
/// # Errors
///
/// [`Error::Contradiction`] naming the places, the limit, the first network
/// whose places run past it and the last within it.
pub fn room(path: &str, config: &Config) -> Result<(), Error> {
    let attached = attached(config);
    let fits = |taken: usize| u32::try_from(taken).is_ok_and(|taken| taken <= NETWORKS);
    let counted: Vec<(&Network, usize)> = attached
        .iter()
        .map(|(network, attachment)| (*network, places(config, network, attachment)))
        .collect();
    let total = counted.iter().map(|(_, places)| places).sum();
    if fits(total) {
        return Ok(());
    }
    let mut taken = 0;
    let past = counted
        .iter()
        .position(|(_, places)| {
            taken += places;
            !fits(taken)
        })
        .unwrap_or_default();
    let (network, _) = counted[past];
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the XDP ingress program would judge this machine's networks at {total} places -- \
             a port or a bond's card, each with its VLAN -- and its table holds {NETWORKS}"
        ),
        primary: Anchor {
            file: None,
            location: at(&network.name),
            field: "networks.name".to_owned(),
            note: format!(
                "{:?}: its places run past the {NETWORKS} the table holds",
                network.name.value
            ),
        },
        related: counted[..past]
            .last()
            .map(|(last, _)| Anchor {
                file: None,
                location: at(&last.name),
                field: "networks.name".to_owned(),
                note: format!(
                    "{:?}: the last network the table has room for",
                    last.name.value
                ),
            })
            .into_iter()
            .collect(),
        remedy: format!(
            "a machine's XDP ingress program judges its networks at {NETWORKS} places at the \
             most -- PPPoE sessions and tunnels take none: give the networks past it to another \
             machine, or carry them on a bond of fewer cards"
        ),
    }
    .at())
}
