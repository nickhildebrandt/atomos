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
//! And what crosses it (realuse-r12-1), asked as a client of each network
//! asks it, by the prober standing on this end's networks and, beside the
//! other end, on that end's: each network the link names here reaches each
//! it names there, and back (`links:crosses/<link>/<from>/<to>`), broken by
//! the forwarding rule of that way taken out; and a network of this end's
//! the link does not name reaches none of those, nor they it
//! (`links:apart/<link>/<from>/<to>`) -- which both ends hold, each by its
//! own rules, so that no breaker of one end's undoes it: shown able to
//! fail by the test that boots both ends with the network named.
//!
//! Each is said of the link's lines in the project file, which declares it
//! once for both ends: the port it answers on of its `port` where written,
//! the other end let in and routed to of where `between` names it, what
//! crosses of its `networks`, the rest -- and a port its name leads to --
//! of its name.

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin, Why};
use crate::project::LinkEnd;
use crate::schema::Config;
use crate::schema::networks::Role;

/// The claims of each link between sites this machine is an end of.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config
        .links
        .iter()
        .flat_map(|link| {
            let mut claims = claimed(config, link);
            claims.extend(crossed(config, link));
            claims
        })
        .collect()
}

/// What crosses `link`, each way, between the networks it names at its
/// ends -- and what does not, between each of them and a network of this
/// end's it does not name.
fn crossed(config: &Config, link: &LinkEnd) -> Vec<Expectation> {
    let device = link.name.as_str();
    let origin = Origin::in_the_project("links.networks", Some(link.named));
    let mut out = Vec::new();
    for own in &link.sends {
        for theirs in &link.peer.carries {
            let network = theirs.network.as_str();
            let [out_of, into] = link.forwarding(own, theirs);
            for (from, to, rule) in [
                (own.as_str(), network, out_of),
                (network, own.as_str(), into),
            ] {
                out.push(Expectation {
                    id: format!("links:crosses/{device}/{from}/{to}"),
                    level: Level::Four,
                    origin: origin.clone(),
                    check: Check::RoutesFrom {
                        from: from.to_owned(),
                        to: to.to_owned(),
                    },
                    breaker: super::firewall::without_rules("forward", &rule),
                });
            }
        }
    }
    let apart = config.networks.iter().filter_map(|network| {
        let kept = (network.role.value == Role::Provider
            && !link.sends.contains(&network.name.value))
        .then_some(network.name.value.as_str())?;
        Some((kept, network.address.value.fixed()?.subnet()))
    });
    for (kept, subnet) in apart {
        for theirs in &link.peer.carries {
            let network = theirs.network.as_str();
            // Into the tunnel, this end's own: let through and translated
            // onto its address there, which the other end admits. Out of
            // it, the other end's: nothing of this end's sends it here, as
            // the other end routes nothing of `kept`'s into the tunnel.
            let into = super::firewall::smuggled(device, (kept, &subnet), &theirs.range);
            let out_of = Breaker::Unbreakable(
                Why::Elsewhere,
                "the other end routes nothing of this network's into the tunnel, and lets none \
                 of its sources in, so that no breaker of this end's undoes it: shown able to \
                 fail by the test that boots both ends with the network named",
            );
            for (from, to, breaker) in [(network, kept, out_of), (kept, network, into)] {
                out.push(Expectation {
                    id: format!("links:apart/{device}/{from}/{to}"),
                    level: Level::Four,
                    origin: origin.clone(),
                    check: Check::DoesNotRouteFrom {
                        from: from.to_owned(),
                        to: to.to_owned(),
                        port: None,
                    },
                    breaker,
                });
            }
        }
    }
    out
}

/// Another port for a moment: one nothing else of this machine's answers
/// on, as the kernel lets the tunnel move to any.
fn another_port(config: &Config, link: &LinkEnd) -> u16 {
    (1..=u16::MAX)
        .map(|step| link.port.get().wrapping_add(step).max(1))
        .find(|candidate| {
            !config
                .wireguard
                .iter()
                .any(|access| access.port_or_default().get() == *candidate)
                && !config
                    .links
                    .iter()
                    .any(|link| link.port.get() == *candidate)
        })
        .unwrap_or(link.port.get())
}

/// The lookups of a link's `routed` claim: the other end's address, sent,
/// and every prefix the link carries ([`super::carried_by`]), sent and
/// forwarded from a client of the first network of this end's that crosses
/// it -- its last host, a client's as much as any.
fn routed(config: &Config, link: &LinkEnd) -> Vec<super::RouteAsked> {
    let device = link.name.as_str();
    let client = link.sends.first().and_then(|own| {
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == *own)?;
        let fixed = network.address.value.fixed()?;
        // A client's address: the network's last host, or the one before it
        // where that is the machine's own -- which, as a source arriving on
        // a link, the kernel would refuse as a martian. A network of four
        // addresses or fewer has no room for one beside the machine.
        if fixed.prefix() > 29 {
            return None;
        }
        let last = u32::from(fixed.last()) - 1;
        let client = if last == u32::from(fixed.host()) {
            last - 1
        } else {
            last
        };
        Some((
            own.as_str(),
            std::net::IpAddr::from(std::net::Ipv4Addr::from(client)),
        ))
    });
    let theirs = link
        .peer
        .address
        .parse()
        .map(|destination| super::RouteAsked {
            destination,
            arriving: None,
            mark: None,
            leaves: device.to_owned(),
            via: None,
            found: None,
        });
    theirs
        .into_iter()
        .chain(super::carried_by(
            device,
            &crate::schema::networks::Carried::of(&config.carried(), device),
            client,
        ))
        .collect()
}

/// Every claim of one end of one link.
fn claimed(config: &Config, link: &LinkEnd) -> Vec<Expectation> {
    let device = link.name.as_str();
    let origin = Origin::in_the_project("links.name", Some(link.entered));
    // The port of its `port` where written, else of its name, which leads
    // to it.
    let ported = link.port_at.map_or_else(
        || origin.clone(),
        |at| Origin::in_the_project("links.port", Some(at)),
    );
    let between = Origin::in_the_project("links.between", Some(link.peer.named));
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
                port: link.port.get(),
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
                allowed: link.peer.ranges(),
            },
            Breaker::OfItsKind,
        ),
        claim(
            "routed",
            &between,
            Level::Two,
            // What is sent to the other site leaves through the tunnel: to
            // the other end, and to each network it provides, from either
            // end of it -- sent by this machine, and forwarded from a client
            // of this end's first network -- asked of the kernel's rules and
            // tables, which no route of a DHCP lease's answers first
            // (attack-r7-1).
            Check::Routed {
                asked: routed(config, link),
            },
            // The tunnel taken down, as before its key is answered: the
            // other site is then no longer routed through it.
            Breaker::Commands {
                breaks: format!("nmcli connection down {device}"),
                mends: format!("nmcli connection up {device}"),
                outcome: atomos_test_answer::Outcome::Otherwise,
            },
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
                argv: Argv::from(["ping", "-c", "1", "-W", "3", "-I", own, theirs]),
            },
            super::dropped_on_the_way_out(&format!("oifname '\"{device}\"'")),
        ),
    ]
    .into_iter()
    .chain(sealed(config, link, &between))
    .chain(tabled(config, link, &between))
    .chain([allowed(link, &between)])
    .collect()
}

/// The metric NetworkManager gives a `WireGuard` profile's routes, its
/// default for the device's type: what develop's peer routes had in `main`
/// (measured on a booted end, 2026-12-30), and so what the breaker of
/// [`tabled`] gives them there.
const PEER_METRIC: u32 = 50;

/// Where a link's prefixes are answered: by the link's own table, asked by
/// its rule before `main` (attack-r7-1 item 3) -- the other end's address
/// and each network it provides, by the route of that table, whatever
/// metric its writer gave it. None for a link past the thousand a
/// machine's rules have room for, which the profiles refuse. Broken by
/// develop's form, laid on the running machine: the link's rule taken
/// away and its prefixes routed in `main` at NetworkManager's metric -- what
/// the `routes` disturbance lays under each hostile lease, to show that
/// `links:routed` fails there and holds under a lease of no routes.
fn tabled(config: &Config, link: &LinkEnd, between: &Origin) -> Option<Expectation> {
    let device = link.name.as_str();
    let (table, priority) = config.tunnel_routing(device)?;
    let carried = crate::schema::networks::Carried::of(&config.carried(), device);
    let asked = routed(config, link)
        .into_iter()
        .filter(|asked| asked.arriving.is_none())
        .map(|asked| super::RouteAsked {
            found: Some((table, None)),
            ..asked
        })
        .collect();
    let added: Vec<String> = carried
        .iter()
        .map(|prefix| format!("ip route add {prefix} dev {device} metric {PEER_METRIC}"))
        .collect();
    let removed: Vec<String> = carried
        .iter()
        .map(|prefix| format!("ip route del {prefix} dev {device} metric {PEER_METRIC}"))
        .collect();
    Some(Expectation {
        id: format!("links:tabled/{device}"),
        level: Level::Two,
        origin: between.clone(),
        check: Check::Routed { asked },
        breaker: Breaker::Commands {
            breaks: std::iter::once(format!("ip rule del priority {priority}"))
                .chain(added)
                .collect::<Vec<_>>()
                .join(" && "),
            mends: removed
                .into_iter()
                .chain([format!(
                    "ip rule add priority {priority} table {table} proto static"
                )])
                .collect::<Vec<_>>()
                .join(" && "),
            outcome: atomos_test_answer::Outcome::Otherwise,
        },
    })
}

/// A prefix of the private space (RFC 1918) none of the test world's
/// networks is in, nor its addresses on the internet, which the breaker of
/// `links:allowed` lets the other end send from besides: no route of it may
/// lead into the link.
pub const BEYOND: &str = "10.123.0.0/24";

/// The other end let in from exactly the networks it provides, and from no
/// other: what its routes are written from is the configuration's, never
/// what a peer's allowed addresses name (`peer-routes=false`). Broken by
/// the profile's peer allowed [`BEYOND`] too and the profile brought up
/// again, as a peer written outside atomos would be -- under which the
/// `routes` disturbance asks that the link still carries the other site and
/// that `BEYOND` has no route through it. Mended by the line as it was, the
/// profile brought up again.
fn allowed(link: &LinkEnd, between: &Origin) -> Expectation {
    let device = link.name.as_str();
    let file = super::networks::keyfile(device);
    let up = format!("nmcli connection load {file} && nmcli connection up {device}");
    Expectation {
        id: format!("links:allowed/{device}"),
        level: Level::Two,
        origin: between.clone(),
        check: Check::WireguardPeer {
            device: device.to_owned(),
            key: Some(link.peer.key.clone().unwrap_or_default()),
            exactly: true,
            allowed: link.peer.ranges(),
        },
        breaker: Breaker::Commands {
            breaks: format!(
                "sed -i 's#^allowed-ips=\\(.*\\);$#allowed-ips=\\1;{BEYOND};#' {file} && {up}"
            ),
            mends: format!("sed -i 's#;{BEYOND};$#;#' {file} && {up}"),
            outcome: atomos_test_answer::Outcome::Otherwise,
        },
    }
}

/// What the link carries refused on the machine's first way out, whether
/// the tunnel is up or not (attack-r7-1 item 5): a packet to the other end,
/// sent out of the way out by force, is dropped by the firewall's rule
/// that lets what a tunnel carries leave by it alone -- the one rule for
/// every way out, `oifname != <tunnel>` -- and the sender is told so. Sent
/// by the way out, or by the device a dial runs over, which is there while
/// the dial is not ([`super::networks::sent_by`]). None for a machine with
/// no way out. Broken by that rule taken out of the `output` chain.
fn sealed(config: &Config, link: &LinkEnd, between: &Origin) -> Option<Expectation> {
    let device = link.name.as_str();
    let way_out = super::networks::sent_by(config)?;
    let destination = link.peer.address.parse().ok()?;
    Some(Expectation {
        id: format!("links:sealed/{device}"),
        level: Level::Two,
        origin: between.clone(),
        check: Check::SentRefused {
            link: way_out,
            destination,
        },
        // The one rule of `output` that names the link: what it carries,
        // dropped on every other (the firewall module's `carried`).
        breaker: super::firewall::without_rules("output", &format!("\"{device}\"")),
    })
}
