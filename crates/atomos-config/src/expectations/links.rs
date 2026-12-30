// SPDX-License-Identifier: Apache-2.0

//! A link between sites, claimed on each of its ends (round 15, Q-274).
//!
//! Asked of the kernel by the daemon over WireGuard's generic family, as an
//! access is -- no product image carries `wg` (the prober's alone, the test
//! world's device): the link's tunnel answers
//! on its port, holds a key -- which only the keyring can have given
//! NetworkManager -- lets the other end in from the other site's networks
//! and from nowhere else, and routes the other end through the tunnel --
//! whose reverse path the firewall filters loosely, and claims
//! (`firewall:reverse_path/<tunnel>`). And asked of the link itself: the
//! other end answers an echo through it, from this end's address there to
//! its own -- the one thing each end lets the other ask it, which only a
//! tunnel that carries both ways can answer.
//!
//! Each is said of the link's lines in the project file, which declares it
//! once for both ends: the port it answers on of its `port` where written,
//! the other end let in and routed to of where `between` names it, the rest
//! -- and a port its name leads to -- of its name.

use super::{Breaker, Check, Expectation, Level, Origin, unreachable};
use crate::project::LinkEnd;
use crate::schema::Config;

/// The claims of each link between sites this machine is an end of.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config
        .links
        .iter()
        .flat_map(|link| claimed(config, link))
        .collect()
}

/// Another port for a moment: one nothing else of this machine's answers
/// on, as the kernel lets the tunnel move to any.
fn another_port(config: &Config, link: &LinkEnd) -> u16 {
    (1..=u16::MAX)
        .map(|step| link.port.wrapping_add(step).max(1))
        .find(|candidate| {
            !config
                .wireguard
                .iter()
                .any(|access| access.port_or_default() == *candidate)
                && !config.links.iter().any(|link| link.port == *candidate)
        })
        .unwrap_or(link.port)
}

/// Every claim of one end of one link.
fn claimed(config: &Config, link: &LinkEnd) -> Vec<Expectation> {
    let device = link.name.as_str();
    let origin = Origin::in_the_project("links.name", Some(link.entered.line));
    // The port of its `port` where written, else of its name, which leads
    // to it.
    let ported = link.port_at.map_or_else(
        || origin.clone(),
        |at| Origin::in_the_project("links.port", Some(at.line)),
    );
    let between = Origin::in_the_project("links.between", Some(link.peer.named.line));
    let own = link.address.split('/').next().unwrap_or(&link.address);
    let theirs = link.peer.address.as_str();
    let key = link.peer.key.clone().unwrap_or_default();
    let other = another_port(config, link);
    let claim =
        |id: &str, origin: &Origin, level: Level, check: Check, breaker: Breaker| Expectation {
            id: format!("links:{id}/{device}"),
            level,
            origin: origin.clone(),
            check,
            breaker,
        };
    vec![
        claim(
            "listens",
            &ported,
            Level::Three,
            // Another port for a moment, and the one it was.
            Check::WireguardListens {
                device: device.to_owned(),
                port: link.port,
                another: other,
            },
            Breaker::OfItsKind,
        ),
        claim(
            "keyed",
            &origin,
            Level::Three,
            // A key: the vault's, handed over by the keyring.
            Check::WireguardKeyed {
                device: device.to_owned(),
            },
            Breaker::OfItsKind,
        ),
        claim(
            "peer",
            &between,
            Level::Two,
            // The other end, from each network the other site provides.
            Check::WireguardPeer {
                device: device.to_owned(),
                key: Some(key),
                exactly: false,
                allowed: link.peer.carries.clone(),
            },
            Breaker::OfItsKind,
        ),
        claim(
            "routed",
            &between,
            Level::Two,
            // What is sent to the other end leaves through the tunnel.
            Check::CommandOutputContains {
                argv: ["ip", "-4", "-o", "route", "get", theirs]
                    .map(str::to_owned)
                    .to_vec(),
                needle: format!(" dev {device} "),
            },
            unreachable(theirs),
        ),
        // Its reverse path, the firewall's to filter loosely.
        super::firewall::loosely_filtered(device, origin.clone()),
        claim(
            "carries",
            &origin,
            Level::Four,
            // The other end, through the tunnel and back: from this end's
            // address there to its own.
            Check::CommandSucceeds {
                argv: ["ping", "-c", "1", "-W", "3", "-I", own, theirs]
                    .map(str::to_owned)
                    .to_vec(),
            },
            super::dropped_on_the_way_out(&format!("oifname '\"{device}\"'")),
        ),
    ]
}
