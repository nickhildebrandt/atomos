// SPDX-License-Identifier: Apache-2.0

//! What a machine that runs a network answers there of the project's other
//! machines (round 15, the project's derivation): each one's name, as the
//! address it has there.
//!
//! Asked by the prober from the network, as a client there asks. A machine
//! that takes its address by DHCP is answered by its lease, which only a
//! test world with that machine in it has; its names are asked there.
//!
//! And on each of those machines, of itself (the project's test world, step
//! 4): its name, asked of the network's resolver as every client of the
//! network asks it, is its own address there -- the one it was written, or
//! the lease it was handed, which only the machine itself knows.

use super::{
    Breaker, Check, Expectation, Level, NameFrom, Origin, Outcome, dropped_on_the_way_out, quoted,
    reading,
};
use crate::schema::networks::Served;
use crate::schema::{Config, at};

/// What a network this machine runs answers of the project's other machines:
/// each one's name as its address, each one's own name asked of itself, and
/// two of a class answered apart.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = answered(config);
    out.extend(named(config));
    out.extend(apart(config));
    out
}

/// A class's device and another of its class, on each network a machine of
/// its project runs, answered there as two (round 15, a class as a sample of
/// two): asked from the network, as the test boots two of them -- where a
/// machine of the project runs every network the device is on, as the
/// prober hands its own one address to whoever asks.
fn apart(config: &Config) -> Vec<Expectation> {
    let Some(written) = config.device_of().and(config.hostname.as_ref()) else {
        return Vec::new();
    };
    if config.networks.iter().any(|network| {
        network
            .named_by
            .as_ref()
            .is_none_or(|runs| runs.resolver.is_none())
    }) {
        return Vec::new();
    }
    config
        .networks
        .iter()
        .map(|network| {
            let on = &network.name.value;
            // From the project's entry of the class, which makes it many.
            let origin = Origin::in_the_project("machines.instances", Some(at(written)));
            Expectation {
                id: format!("networks:apart/{on}"),
                level: Level::Four,
                origin,
                check: Check::Apart {
                    network: on.clone(),
                },
                // The device off the network, its lease given back.
                breaker: super::networks::released(on),
            }
        })
        .collect()
}

/// What this machine answers of the others, on each network it runs: by
/// their names, and their whole names under the instance's domain, which a
/// machine that runs a network has (Q-278) -- one without runs none.
fn answered(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    let Some(domain) = &config.domain else {
        return out;
    };
    for network in config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
    {
        let on = &network.name.value;
        for neighbour in &network.neighbours {
            let Some(address) = neighbour.address() else {
                continue;
            };
            let names = [
                neighbour.name.clone(),
                format!("{}.{}", neighbour.name, domain.value),
            ];
            for name in names {
                // Derived from the project's entry of the machine: a line of
                // the project file.
                let origin = Origin::in_the_project("machines.name", Some(neighbour.entered));
                out.push(Expectation {
                    id: format!("networks:answers/{on}/{name}"),
                    level: Level::Four,
                    origin,
                    check: Check::Resolves(NameFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name: name.clone(),
                        address: Some(address.to_owned()),
                        dnssec: false,
                        answered: true,
                        at: None,
                    }),
                    // Told nowhere in the network's view, which holds it.
                    breaker: told_the_view(on, &name, None),
                });
            }
        }
    }
    out
}

/// This machine's own name, asked of each machine of its project that runs
/// a network it is on: answered with its address on one of them -- on a
/// machine on several, that of the lease that asked for it first, as the
/// service that reads Kea's leases gives a name to one lease while it
/// lasts.
///
/// A single machine that takes its address by DHCP is answered by its lease
/// only where its socket there is named by its hardware address, which the
/// name is bound to (decision 0076): elsewhere the router gives its name to
/// no client, and there is nothing to ask.
fn named(config: &Config) -> Vec<Expectation> {
    config
        .networks
        .iter()
        .filter(|network| !network.dials())
        .filter(|network| {
            network.written_address()
                || config.device_of().is_some()
                || network.hardware_address().is_some()
        })
        // Where its provider serves the network's DNS (roadmap M3.172):
        // nobody else answers its name there.
        .filter_map(|network| {
            let runs = network.named_by.as_ref()?;
            Some((network, runs, runs.resolver.as_deref()?))
        })
        .filter_map(|(network, runs, resolver)| {
            // A class's device by the name it made itself at boot, which its
            // lease asks for and the router answers qualified with the
            // network's own domain alone (decision 0076, Q-273) -- none
            // where the network has none; a single machine by its whole
            // name, which the router is told.
            let name = match (config.device_of(), &config.domain) {
                (Some(_), _) => format!("\"$(hostname)\".'{}'", runs.domain.as_ref()?),
                (None, Some(domain)) => format!("'{}.{}'", config.host_name(), domain.value),
                (None, None) => format!("'{}'", config.host_name()),
            };
            Some((network, runs, resolver, name))
        })
        .map(|(network, runs, resolver, name)| {
            let on = &network.name.value;
            let devices: Vec<String> = std::iter::once(on)
                .chain(&runs.also)
                .map(|device| format!("'{device}'"))
                .collect();
            // From the project's entry of the machine that runs the
            // network, which answers it.
            let origin = Origin::in_the_project("machines.name", Some(runs.entered));
            Expectation {
                id: format!("networks:named/{on}"),
                level: Level::Four,
                origin,
                // Of the network's resolver alone: past the hosts file,
                // which names the machine too, and past the resolvers of
                // its other networks, which answer it with its address
                // there -- asked as the machine asks it, over TLS under its
                // name there, its certificate checked against the machine's
                // trust store (Q-634). Any address answered that is the
                // machine's on one of the networks that machine runs.
                check: Check::CommandSucceeds {
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!(
                            "for a in $(dig +short +time=3 +tries=1 +tls +tls-ca \
                             +tls-hostname={proven} @{resolver} {name} A | sort -u); do for d in \
                             {devices}; do ip -4 -o address show dev \"$d\" | grep -qF \" inet \
                             $a/\" && exit 0; done; done; exit 1",
                            proven = runs.name,
                            devices = devices.join(" "),
                        ),
                    ],
                },
                // Its questions to the network's resolver dropped.
                breaker: dropped_on_the_way(on),
            }
        })
        .collect()
}

/// Every name this machine asks on `on` dropped before it leaves: over TLS
/// on port 853, which is how it asks the project's resolver there (Q-634).
/// The claim's command meets another answer: it ends, under its own
/// patience, with no address.
fn dropped_on_the_way(on: &str) -> Breaker {
    dropped_on_the_way_out(&format!(
        "oifname '\"{on}\"' tcp dport {}",
        atomos_dns::TLS_PORT
    ))
}

/// A breaker of a name the resolver answers a client on `network` (Q-230):
/// the running Unbound told, through its control socket, what `network`'s
/// view answers of `name` -- that it is nowhere, or, given `address`, that
/// it is at that address alone -- by a zone of the name's own in that
/// view; and the zone taken away again, with whatever it was given, which
/// leaves the view as it was written.
///
/// The view is what a client on the network is answered from first
/// (`view-first`, `atomos_modules::unbound::serve`). It holds the records
/// of the names the network is told -- the machine's own, its pair's, its
/// neighbours' -- in the one zone its records make, `.`, transparent, so
/// that a zone of the server's alone is never asked for them from there;
/// a name it holds no record of falls through to the server's zones. A
/// zone of the name's own is the closest to the name in the view, whether
/// or not the view holds it, and so answers it either way, as it says.
/// Nothing is read again: the resolver answers throughout, so a client that
/// asks while the name is broken is told the name does not exist, or the
/// address, and is never left without an answer; and the service that
/// tells Unbound the leases' names, which tells the server alone, leaves the
/// view as the breaker made it. Told by the test daemon, over the
/// resolver's control socket by atomos's own client: no image carries
/// Debian's `unbound-control` (decision 0313). Its claim meets another
/// answer: the resolver answers as it is told.
pub(super) fn told_the_view(network: &str, name: &str, address: Option<&str>) -> Breaker {
    // A name written whole, with its root's dot, is the same name.
    let name = name.strip_suffix('.').unwrap_or(name);
    let (view, zone) = (quoted(network), quoted(&format!("{name}.")));
    let testd = reading::TESTD;
    Breaker::Commands {
        breaks: match address {
            None => format!("{testd} view-local-zone {view} {zone} always_nxdomain"),
            Some(address) => format!(
                "{testd} view-local-zone {view} {zone} static && {testd} view-local-data {view} \
                 {zone} {}",
                quoted(address)
            ),
        },
        mends: format!("{testd} view-local-zone-remove {view} {zone}"),
        outcome: Outcome::Otherwise,
    }
}
