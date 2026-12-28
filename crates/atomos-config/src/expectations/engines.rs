// SPDX-License-Identifier: Apache-2.0

//! What a machine whose links the atomos Network Manager owns claims of its
//! links' engines (roadmap M21.6): an engine's unit under its ceiling, each
//! link whose neighbours the plan hears holding the neighbour on its wire,
//! and never a neighbour of another wire.
//!
//! The neighbour is the test world's: the prober tells it by LLDP on every
//! wire it stands on where a claim asks for one (docs/boot/testd.md,
//! `neighbour-told`), describing itself as the prober on that wire's
//! network. What the machine holds of it is read from the reconciler's
//! model, as root reads it -- the engine heard it, the reconciler hosted
//! the engine and took what it told.
//!
//! [`engines`] is called by the derivation of an image whose links the
//! atomos Network Manager owns, with the networks whose links the network
//! plan hears neighbours on (`Plan::neighbours_heard`): the image that
//! carries the engines' units is 46-netimage's, and until it lands no
//! derivation calls it.

use super::unit_files::Section;
use super::{Breaker, Check, Expectation, Level, Origin, Outcome, dropped_in, quoted};
use crate::schema::Config;

/// The engines' units' name: `atomos-network-manager-engine.socket`, and
/// the template `atomos-network-manager-engine@.service` an instance of
/// which serves each connection (`atomos_modules::network_engines::UNIT`).
pub const ENGINE_UNIT: &str = "atomos-network-manager-engine";

/// What a breaker gives an engine's unit: the reconciler's capability to
/// read a link's frames, `CAP_NET_RAW`, ambient and in its bounding set --
/// an exposure over [`super::ENGINE_EXPOSURE`], as the build's oracle of
/// the template measures (REQ-PERM-267).
const GIVEN_RAW_SOCKETS: &str =
    "AmbientCapabilities=CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_RAW\n";

/// The claims of the engines of a machine of `config` whose links the
/// atomos Network Manager owns, `heard` the networks whose links the
/// network plan hears neighbours on -- each a network on a card of its
/// own, its link named as it is.
#[must_use]
pub fn engines(config: &Config, heard: &[&str]) -> Vec<Expectation> {
    let networks: Vec<_> = config
        .networks
        .iter()
        .filter(|network| heard.contains(&network.name.value.as_str()))
        .collect();
    let Some(first) = networks.first() else {
        return Vec::new();
    };
    let mut out = vec![Expectation {
        breaker: dropped_in(
            &format!("{ENGINE_UNIT}@.service"),
            Section::Service,
            GIVEN_RAW_SOCKETS,
        ),
        id: format!("hardening:confined/{ENGINE_UNIT}@.service"),
        level: Level::Three,
        origin: Origin::declared("networks.name", first.name.defined.line()),
        // An instance as each connection's is, read from the template.
        check: Check::CommandSucceeds {
            argv: vec![
                "systemd-analyze".to_owned(),
                "security".to_owned(),
                format!("--threshold={}", super::ENGINE_EXPOSURE),
                format!("{ENGINE_UNIT}@0.service"),
            ],
        },
    }];
    for network in networks {
        let link = network.name.value.as_str();
        let origin = Origin::declared("networks.name", network.name.defined.line());
        out.push(Expectation {
            // No engine to connect to: each that serves stopped with the
            // socket, and the reconciler's next start refused until the
            // socket listens again.
            breaker: Breaker::Commands {
                breaks: format!(
                    "systemctl stop {ENGINE_UNIT}.socket {}",
                    quoted(&format!("{ENGINE_UNIT}@*.service"))
                ),
                mends: format!("systemctl start {ENGINE_UNIT}.socket"),
                outcome: Outcome::Otherwise,
            },
            id: format!("networks:neighbour_heard/{link}"),
            level: Level::Four,
            origin: origin.clone(),
            check: Check::NeighbourTold {
                link: link.to_owned(),
                network: link.to_owned(),
                told: true,
            },
        });
        // Another network the prober stands on, whose neighbour this link
        // never hears: its frames reach another card.
        let Some(other) = config
            .networks
            .iter()
            .map(|other| other.name.value.as_str())
            .find(|other| *other != link)
        else {
            continue;
        };
        out.push(Expectation {
            // The other card's LLDP frames mirrored onto this link as they
            // arrive, as an engine whose socket were bound to the other
            // card would read them.
            breaker: Breaker::Commands {
                breaks: format!(
                    "tc qdisc add dev {other} handle ffff: ingress && tc filter add dev {other} \
                     parent ffff: protocol 0x88cc matchall action mirred ingress mirror dev \
                     {link}",
                    other = quoted(other),
                    link = quoted(link)
                ),
                mends: format!("tc qdisc del dev {} handle ffff: ingress", quoted(other)),
                outcome: Outcome::Otherwise,
            },
            id: format!("networks:neighbour_apart/{link}"),
            level: Level::Four,
            origin,
            check: Check::NeighbourTold {
                link: link.to_owned(),
                network: other.to_owned(),
                told: false,
            },
        });
    }
    out
}
