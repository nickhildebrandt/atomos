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
    Breaker, Check, Expectation, Level, NameFrom, Origin, Outcome, dropped_on_the_way_out,
};
use crate::schema::Config;
use crate::schema::networks::Served;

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
            let origin = Origin::in_the_project("machines.instances", Some(written.defined.line()));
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
                let origin = Origin::in_the_project("machines.name", Some(neighbour.entered.line));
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
                    }),
                    breaker: answered_nowhere_in_the_view(on, &name),
                });
            }
        }
    }
    out
}

/// Where a claim's resolver is written for the moment it is bound over the
/// machine's, in the namespace the claim asks in: one file per asking, as
/// the claims of two networks may be asked at once.
const ASKED: &str = "/run/atomos-named-$$.conf";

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
            let origin = Origin::in_the_project("machines.name", Some(runs.entered.line));
            Expectation {
                id: format!("networks:named/{on}"),
                level: Level::Four,
                origin,
                // Of the network's resolver alone: past the hosts file,
                // which names the machine too, and past the resolvers of
                // its other networks, which answer it with its address
                // there -- told it in a mount namespace of the check's own.
                // Any address answered that is the machine's on one of the
                // networks that machine runs.
                check: Check::CommandSucceeds {
                    argv: vec![
                        "unshare".to_owned(),
                        "--mount".to_owned(),
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!(
                            "echo 'nameserver {resolver}' > {ASKED} && mount --bind {ASKED} \
                             /etc/resolv.conf && rm {ASKED} && for a in $(getent -s dns \
                             ahostsv4 {name} | cut -d' ' -f1 | sort -u); do for d in {devices}; \
                             do ip -4 -o address show dev \"$d\" | grep -qF \" inet $a/\" && exit \
                             0; done; done; exit 1",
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

/// How a name this machine answers on `on` is broken: the running resolver
/// told, through its control socket, that the name is nowhere in `on`'s
/// view -- which answers whoever asks from `on` before the server does
/// (`view-first`), and answers this name from a record of its own
/// (`atomos_modules::unbound::serve` writes each record there as well as in
/// the server), so a zone of the server's alone is never asked for it --
/// and the zone taken away again, which leaves the view as it was written.
/// Nothing is read again: the resolver answers throughout, and the service
/// that tells it the leases' names, which tells the server alone, leaves
/// the view as the breaker made it. The claim meets another answer: the
/// name is not there.
fn answered_nowhere_in_the_view(on: &str, name: &str) -> Breaker {
    let (view, zone) = (super::quoted(on), super::quoted(&format!("{name}.")));
    Breaker::Commands {
        breaks: format!("unbound-control view_local_zone {view} {zone} always_nxdomain"),
        mends: format!("unbound-control view_local_zone_remove {view} {zone}"),
        outcome: Outcome::Otherwise,
    }
}

/// Every name this machine asks on `on` dropped before it leaves: over
/// UDP, as the C library asks, and over TCP only for an answer too long for
/// it. The claim's command meets another answer: it ends, under its own
/// patience, with no address.
fn dropped_on_the_way(on: &str) -> Breaker {
    dropped_on_the_way_out(&format!("oifname '\"{on}\"' udp dport 53"))
}
