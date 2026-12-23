// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `services` block (M3.22).
//!
//! A service declared is a unit that starts at every boot and runs, the
//! program the file names, from the package it names, confined under its
//! ceiling, reading what it says it reads -- and, the half that gives
//! `reachable_from` its content, answering on its ports from the networks it
//! names and from no other. Its openings in the firewall, their per-client
//! ceilings and the narrowing to a subnet on a network the internet is behind
//! are the firewall's claims, made from the same openings.

use atomos_port::Protocol;
use atomos_test_world::claim::Argv;

use super::hardening::UNCONFINED;
use super::{
    Breaker, Check, Expectation, Level, Origin, Section, answers, dropped_in, installed,
    off_the_list, quoted,
};
use crate::schema::Config;
use crate::schema::services::Service;

/// The most `systemd-analyze security` may score a service's unit at, in
/// tenths: a unit of atomos's own, written through the unit module and so
/// under its baseline, scoring 1.6 -- a user systemd makes up for it, a `/dev`
/// of its own, the internet's address families beside local sockets, and the
/// one capability that binds a port below 1024; 1.5 without it (systemd 257,
/// 2026-12-09). 2.0 leaves the room a systemd update moving a weight needs, as
/// the other ceilings do.
pub const SERVICE_EXPOSURE: u32 = 20;

/// Every service's claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for service in &config.services {
        out.extend(unit(service));
        out.extend(package(service));
        out.extend(reads(service));
        out.extend(reachability(config, service));
    }
    out
}

/// The unit: enabled, running, running the program the file names, and
/// confined under its ceiling.
fn unit(service: &Service) -> Vec<Expectation> {
    let name = &service.name.value;
    let unit = service.unit();
    let origin = Origin::placed("services.name", &service.name);
    let program = service.command.value.words();
    vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl disable --quiet {}", quoted(&unit)),
                mends: format!("systemctl enable --quiet {}", quoted(&unit)),
            },
            id: format!("services:enabled/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: answers(
                &format!("systemctl is-enabled {}", quoted(&unit)),
                "enabled",
            ),
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {}", quoted(&unit)),
                mends: format!("systemctl start {}", quoted(&unit)),
            },
            id: format!("services:running/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: Argv::new(
                    "systemctl".to_owned(),
                    vec![
                        "show".to_owned(),
                        "--property=ActiveState".to_owned(),
                        unit.clone(),
                    ],
                ),
                needle: "ActiveState=active".to_owned(),
            },
        },
        Expectation {
            // Another program, in a drop-in systemd reads at once.
            breaker: dropped_in(&unit, Section::Service, "ExecStart=\nExecStart=/bin/true\n"),
            id: format!("services:command/{name}"),
            level: Level::Two,
            origin: Origin::placed("services.command", &service.command),
            // As systemd shows a command it has read: the program, then
            // every word of it, a space apart.
            check: Check::CommandOutputContains {
                argv: Argv::new(
                    "systemctl".to_owned(),
                    vec![
                        "show".to_owned(),
                        "--property=ExecStart".to_owned(),
                        unit.clone(),
                    ],
                ),
                needle: format!(
                    "path={} ; argv[]={} ;",
                    program.first().map_or("", String::as_str),
                    program.join(" ")
                ),
            },
        },
        Expectation {
            breaker: dropped_in(&unit, Section::Service, UNCONFINED),
            id: format!("services:confined/{name}"),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "systemd-analyze".to_owned(),
                    vec![
                        "security".to_owned(),
                        format!("--threshold={SERVICE_EXPOSURE}"),
                        unit,
                    ],
                ),
            },
        },
    ]
}

/// The package the program comes from, installed.
fn package(service: &Service) -> Option<Expectation> {
    let package = service.package.as_ref()?;
    Some(Expectation {
        breaker: off_the_list(&package.value),
        id: format!("services:package/{}", service.name.value),
        level: Level::Two,
        origin: Origin::placed("services.package", package),
        check: installed(&package.value),
    })
}

/// Each path it reads, among what its unit reads: the path systemd waits for,
/// and holds it from starting without.
fn reads(service: &Service) -> Vec<Expectation> {
    let unit = service.unit();
    service
        .reads
        .iter()
        .map(|read| Expectation {
            breaker: dropped_in(&unit, Section::Service, "ReadOnlyPaths=\n"),
            id: format!("services:reads/{}{}", service.name.value, read.value),
            level: Level::Two,
            origin: Origin::placed("services.reads", read),
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "sh".to_owned(),
                    vec![
                        "-c".to_owned(),
                        format!(
                            "systemctl show --property=ReadOnlyPaths --value {} | tr ' ' '\\n' | \
                         grep -qxF {}",
                            quoted(&unit),
                            quoted(&read.value)
                        ),
                    ],
                ),
            },
        })
        .collect()
}

/// Where it answers, and -- at greater length -- where it does not: each port
/// from every network `reachable_from` names, and from every other network
/// the file declares not at all. Over UDP the second half alone: a program
/// that answers in its own protocol answers a scanner nothing, which reads as
/// closed.
fn reachability(config: &Config, service: &Service) -> Vec<Expectation> {
    let name = &service.name.value;
    let mut out = Vec::new();
    for (port, written) in service.ports() {
        for network in &config.networks {
            let network = &network.name.value;
            let wanted = service
                .reachable_from
                .iter()
                .find(|wanted| wanted.value == *network);
            let narrowed = crate::threats::narrowed_on(config, network, port)
                .and_then(|service| service.countries.first());
            match (wanted, narrowed) {
                // Narrowed to countries (decision 0092): the prober stands at
                // an address no country holds, and is refused before the
                // service hears it -- answered once the set holds the whole
                // internet, as it does where no database is loaded.
                (Some(_), Some(first)) if port.protocol == Protocol::Tcp => {
                    let set = crate::threats::country_set(&crate::threats::countries_of(service));
                    out.push(Expectation {
                        breaker: Breaker::Commands {
                            breaks: format!(
                                "nft flush set inet atomos {set} && nft add element inet atomos \
                                 {set} '{{ 0.0.0.0/0 }}'"
                            ),
                            mends: format!("systemctl start {}.service", crate::threats::SETS),
                        },
                        id: format!("services:narrowed/{name}/{network}/{}", port.written()),
                        level: Level::Four,
                        origin: Origin::placed("services.countries", first),
                        check: Check::PortNotReachableFrom {
                            network: network.clone(),
                            on: network.clone(),
                            port,
                        },
                    });
                }
                (Some(wanted), _) if port.protocol == Protocol::Tcp => out.push(Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("services:reachable/{name}/{network}/{}", port.written()),
                    level: Level::Four,
                    origin: Origin::placed("services.reachable_from", wanted),
                    check: Check::PortReachableFrom {
                        network: network.clone(),
                        on: network.clone(),
                        port,
                    },
                }),
                (Some(_), _) => {}
                (None, _) => out.push(Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("services:unreachable/{name}/{network}/{}", port.written()),
                    level: Level::Four,
                    // What it speaks is what the list left this network out of.
                    origin: Origin::placed("services.speaks", written),
                    check: Check::PortNotReachableFrom {
                        network: network.clone(),
                        on: network.clone(),
                        port,
                    },
                }),
            }
        }
    }
    out
}
