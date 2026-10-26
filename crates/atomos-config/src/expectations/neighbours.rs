// SPDX-License-Identifier: Apache-2.0

//! What a machine that runs a network answers there of the project's other
//! machines (round 15, the project's derivation): each one's name, and each
//! of its sites, as the address it has there.
//!
//! Asked by the prober from the network, as a client there asks. A machine
//! that takes its address by DHCP is answered by its lease, which only a
//! test world with that machine in it has; its names are asked there.
//!
//! And on each of those machines, of itself (the project's test world, step
//! 4): its name, asked of the network's resolver as every client of the
//! network asks it, is its own address there -- the one it was written, or
//! the lease it was handed, which only the machine itself knows.

use super::tests::answered_otherwise;
use super::{Breaker, Check, Expectation, Level, NameFrom, Origin, dropped_on_the_way_out};
use crate::schema::{Config, Role};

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
    let Some(written) = config
        .device_of()
        .and(config.system.as_ref())
        .and_then(|system| system.hostname.as_ref())
    else {
        return Vec::new();
    };
    if config
        .networks
        .iter()
        .any(|network| network.named_by.is_none())
    {
        return Vec::new();
    }
    config
        .networks
        .iter()
        .map(|network| {
            let on = &network.name.value;
            // From the project's entry of the class, which makes it many.
            let mut origin = Origin::declared("machines.instances", written.defined.line());
            origin.in_project = true;
            Expectation {
                id: format!("networks:apart/{on}"),
                level: Level::Four,
                origin,
                check: Check::Apart {
                    network: on.clone(),
                },
                // The device off the network: neither found there nor
                // answered.
                breaker: Breaker::Commands {
                    breaks: format!("nmcli device disconnect {}", super::quoted(on)),
                    mends: format!("nmcli connection up {}", super::quoted(on)),
                },
            }
        })
        .collect()
}

/// What this machine answers of the others, on each network it runs.
fn answered(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
        let on = &network.name.value;
        for neighbour in &network.neighbours {
            let Some(address) = neighbour.address() else {
                continue;
            };
            let mut names = vec![(neighbour.name.clone(), None)];
            if let Some(domain) = &config.domain {
                names.push((format!("{}.{}", neighbour.name, domain.value), None));
                names.extend(
                    neighbour
                        .sites
                        .iter()
                        .map(|site| (format!("{site}.{}", domain.value), Some(site.as_str()))),
                );
            }
            for (name, site) in names {
                // Derived from the project's entry of the machine: a line of
                // the project file.
                let mut origin = Origin::declared("machines.name", neighbour.entered.line);
                origin.in_project = true;
                out.push(Expectation {
                    id: match site {
                        Some(site) => format!("networks:answers/{on}/{}/{site}", neighbour.name),
                        None => format!("networks:answers/{on}/{name}"),
                    },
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
                    breaker: answered_otherwise(&name, Some(address), false),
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
/// machine on several, that of the lease it asked for last, as dnsmasq gives
/// a name to one lease.
fn named(config: &Config) -> Vec<Expectation> {
    // A class's device by the name it made itself at boot, which its lease
    // carries (Q-273); a single machine by its whole name, which the router
    // is told.
    let name = match (config.device_of(), &config.domain) {
        (Some(_), _) => "\"$(hostname)\"".to_owned(),
        (None, Some(domain)) => format!("'{}.{}'", config.hostname_or_default(), domain.value),
        (None, None) => format!("'{}'", config.hostname_or_default()),
    };
    config
        .networks
        .iter()
        .filter(|network| network.address.value != "pppoe")
        .filter_map(|network| Some((network, network.named_by.as_ref()?)))
        .map(|(network, runs)| {
            let on = &network.name.value;
            let devices: Vec<String> = std::iter::once(on)
                .chain(&runs.also)
                .map(|device| format!("'{device}'"))
                .collect();
            // From the project's entry of the machine that runs the
            // network, which answers it.
            let mut origin = Origin::declared("machines.name", runs.entered.line);
            origin.in_project = true;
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
                            resolver = runs.resolver,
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

/// Every name this machine asks on `on` dropped before it leaves: over
/// UDP, as the C library asks, and over TCP only for an answer too long for
/// it.
fn dropped_on_the_way(on: &str) -> Breaker {
    dropped_on_the_way_out(&format!("oifname '\"{on}\"' udp dport 53"))
}
