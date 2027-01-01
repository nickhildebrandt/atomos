// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `services` block (M3.22).
//!
//! A service declared is a unit that starts at every boot and runs, and
//! keeps running with no start of its manager's after a failure, the
//! program the file names, from the package it names, confined under its
//! ceiling, reading what it says it reads, listening where `speaks` says
//! -- and, the half that gives
//! `reachable_from` its content, answering on its ports from the networks it
//! names and from no other. Its openings in the firewall, their per-client
//! ceilings and the narrowing to a subnet on a network the internet is behind
//! are the firewall's claims, made from the same openings.

use super::hardening::UNCONFINED;
use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Section, answers, dropped_in, installed,
    off_the_list, quoted,
};
use crate::schema::Config;
use crate::schema::firewall::Protocol;
use crate::schema::services::Service;

/// Every service's claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for service in &config.services {
        out.extend(unit(service));
        out.extend(listens(service));
        out.extend(package(service));
        out.extend(reads(service));
        out.extend(devices(service));
        out.extend(groups(service));
        out.extend(requires(service));
        out.extend(bounds(service));
        out.extend(reachability(config, service));
    }
    out.extend(device_rules(config));
    out
}

/// udev's rules that give the groups atomos makes for devices their files,
/// laid as they are written, where a service is granted a word that needs
/// one ([`crate::schema::devices::rules`]): the half of the capture
/// devices' separation from playback the device policy cannot hold.
fn device_rules(config: &Config) -> Option<Expectation> {
    let first = config
        .services
        .iter()
        .flat_map(|service| service.devices.iter())
        .next()?;
    let rules = crate::schema::devices::rules(
        config
            .services
            .iter()
            .flat_map(|service| service.devices.iter().map(|word| word.value)),
    )?;
    Some(Expectation {
        breaker: Breaker::OfItsKind,
        id: "services:device_rules".to_owned(),
        level: Level::Two,
        origin: Origin::placed("services.devices", first),
        check: Check::FileEquals {
            path: crate::schema::devices::RULES.to_owned(),
            content: rules.trim().to_owned(),
        },
    })
}

/// The groups its devices' files are of, which its unit joins: the half of
/// each grant the files' modes hold. Broken by a drop-in that empties the
/// list.
fn groups(service: &Service) -> Option<Expectation> {
    let mut groups: Vec<&str> = service
        .devices
        .iter()
        .flat_map(|word| word.value.grant().groups.iter().copied())
        .collect();
    groups.sort_unstable();
    groups.dedup();
    let first = service.devices.first()?;
    let unit = service.unit();
    (!groups.is_empty()).then(|| Expectation {
        breaker: dropped_in(&unit, Section::Service, "SupplementaryGroups=\n"),
        id: format!("services:groups/{}", service.name.value),
        level: Level::Two,
        origin: Origin::placed("services.devices", first),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=SupplementaryGroups".to_owned(),
                unit,
            ],
            needle: format!("SupplementaryGroups={}", groups.join(" ")),
        },
    })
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
                outcome: Outcome::Otherwise,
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
            breaker: super::stopped(unit.clone(), Outcome::Otherwise),
            id: format!("services:running/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::unit_active(&unit),
        },
        // Running at every ask is not running steadily: a program that ends
        // three seconds after each start is active at most of them
        // (realuse-r4-2). Its manager's count of the starts it made by
        // itself is the witness. Broken by the daemon's own drop-in, which
        // ends each run after a moment ([`Breaker::OfItsKind`]).
        Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("services:steady/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::UnitSteady { unit: unit.clone() },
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
                argv: vec![
                    "systemctl".to_owned(),
                    "show".to_owned(),
                    "--property=ExecStart".to_owned(),
                    unit.clone(),
                ],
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
            check: super::hardening::under_its_ceiling(&unit),
        },
    ]
}

/// Each port of each entry of `speaks`, listened at by a socket of the unit
/// -- on every machine, whether the network it is reached from is one the
/// machine serves or one it joins: the half of `reachable_from` the
/// machine itself answers, which names the port the program does listen
/// at where it is another (realuse-r4-2). Broken by the unit stopped and
/// held so, which leaves no socket of its own.
fn listens(service: &Service) -> Vec<Expectation> {
    let unit = service.unit();
    service
        .ports()
        .map(|(port, written)| Expectation {
            breaker: super::stopped(unit.clone(), Outcome::Otherwise),
            id: format!("services:listens/{}/{}", service.name.value, port.written()),
            level: Level::Three,
            origin: Origin::placed("services.speaks", written),
            check: Check::UnitListens {
                unit: unit.clone(),
                port,
                declared: written.value.to_string(),
            },
        })
        .collect()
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

/// Each device word it is granted, in its unit's device policy: the first
/// class or file the vocabulary admits for the word ([`crate::schema::devices`],
/// Q-193). Broken by a drop-in that empties the policy's list, which leaves
/// it the pseudo devices alone.
fn devices(service: &Service) -> Vec<Expectation> {
    let unit = service.unit();
    service
        .devices
        .iter()
        .filter_map(|word| {
            let admitted = word.value.grant().admits.directives().into_iter().next()?;
            Some(Expectation {
                breaker: dropped_in(&unit, Section::Service, "DeviceAllow=\n"),
                id: format!("services:device/{}/{}", service.name.value, word.value),
                level: Level::Two,
                origin: Origin::placed("services.devices", word),
                check: Check::CommandOutputContains {
                    argv: vec![
                        "systemctl".to_owned(),
                        "show".to_owned(),
                        "--property=DeviceAllow".to_owned(),
                        unit.clone(),
                    ],
                    needle: admitted,
                },
            })
        })
        .collect()
}

/// Each service it requires, required by its unit: started after it, and not
/// where it fails to start. A dependency no drop-in takes away, so broken
/// by a copy of the unit without its requirements in the place systemd
/// reads before the image's own directory, `/run/systemd/system.control`,
/// and mended by taking the copy away.
fn requires(service: &Service) -> Vec<Expectation> {
    let unit = service.unit();
    let written = format!("/etc/systemd/system/{unit}");
    let copy = format!("/run/systemd/system.control/{unit}");
    service
        .requires
        .iter()
        .map(|required| Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "mkdir -p /run/systemd/system.control && grep -v '^Requires=' {} > {} && \
                     systemctl daemon-reload",
                    quoted(&written),
                    quoted(&copy)
                ),
                mends: format!("rm {} && systemctl daemon-reload", quoted(&copy)),
                outcome: Outcome::Otherwise,
            },
            id: format!(
                "services:requires/{}/{}",
                service.name.value, required.value
            ),
            level: Level::Two,
            origin: Origin::placed("services.requires", required),
            // Each unit of the list a word, matched whole: `web.service`
            // is no part of `myweb.service`.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "systemctl show --property=Requires --value {} | tr ' ' '\\n' | \
                         grep -qxF {}",
                        quoted(&unit),
                        quoted(&format!("{}.service", required.value))
                    ),
                ],
            },
        })
        .collect()
}

/// Its bounds, as systemd holds its unit to them: throttled above the
/// memory it says it needs -- or the default where it says none -- and as
/// many tasks as an eighth of it holds processes of
/// `atomos_layer_memory::PROCESS_COST` each (`schema::services::bounds`,
/// decision 0411 item 8). A claim of each, the property as its unit's
/// manager says it (`systemctl show`, a command with no shell:
/// D-20261227-1526-3), asked alone -- systemd says several in an order of
/// its own, not the one asked in -- and held to its whole line, so that a
/// throttle of 2684354560 bytes is none of 268435456. Each broken by a
/// drop-in that lifts its bound.
fn bounds(service: &Service) -> [Expectation; 2] {
    let unit = service.unit();
    let (high, tasks) = service.bounds();
    let origin = service.memory_needed.as_ref().map_or_else(
        || Origin::defaulted("services.memory_needed"),
        |memory| Origin::placed("services.memory_needed", memory),
    );
    let bound = |kind: &str, property: &str, value: String| Expectation {
        breaker: dropped_in(&unit, Section::Service, &format!("{property}=infinity\n")),
        id: format!("services:{kind}/{}", service.name.value),
        level: Level::Two,
        origin: origin.clone(),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                format!("--property={property}"),
                unit.clone(),
            ],
            needle: format!("{property}={value}\n"),
        },
    };
    [
        bound("memory", "MemoryHigh", high.to_string()),
        bound("tasks", "TasksMax", tasks.to_string()),
    ]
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
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "systemctl show --property=ReadOnlyPaths --value {} | tr ' ' '\\n' | \
                         grep -qxF {}",
                        quoted(&unit),
                        quoted(&read.value)
                    ),
                ],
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
            let narrowed = crate::threats::narrowed_on(config, network, port.protocol, port.number)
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
                            outcome: Outcome::Otherwise,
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
