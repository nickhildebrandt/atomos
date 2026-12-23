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

use atomos_port::Protocol;
use atomos_test_world::claim::Argv;

use super::hardening::UNCONFINED;
use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Section, answers, dropped_in, installed,
    off_the_list, quoted,
};
use crate::schema::Config;
use crate::schema::services::{KeptAt, Service};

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
        out.extend(reachability(config, service));
        out.extend(credentials(service));
        out.extend(kept(service));
        out.extend(granted(service));
        out.push(executes(service));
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
            argv: Argv::new(
                "systemctl".to_owned(),
                vec![
                    "show".to_owned(),
                    "--property=SupplementaryGroups".to_owned(),
                    unit,
                ],
            ),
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
                    argv: Argv::new(
                        "systemctl".to_owned(),
                        vec![
                            "show".to_owned(),
                            "--property=DeviceAllow".to_owned(),
                            unit.clone(),
                        ],
                    ),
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
                argv: Argv::new(
                    "sh".to_owned(),
                    vec![
                        "-c".to_owned(),
                        format!(
                            "systemctl show --property=Requires --value {} | tr ' ' '\\n' | \
                         grep -qxF {}",
                            quoted(&unit),
                            quoted(&format!("{}.service", required.value))
                        ),
                    ],
                ),
            },
        })
        .collect()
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

/// Each credential it is handed, there as the running service reads it: in
/// its own credentials directory, not empty -- the keyring answered for the
/// unit with the vault's entry (Q-128). Broken by the unit stopped, which
/// takes the directory away with it.
///
/// And the keyring's table that says so: the services' part of it gives
/// the unit the entry under the name (Q-128), which nothing else gives it.
fn credentials(service: &Service) -> Vec<Expectation> {
    let unit = service.unit();
    service
        .credentials
        .iter()
        .flat_map(|credential| {
            let name = &credential.value.name.value;
            let entry = credential.value.secret.value.entry();
            [
                Expectation {
                    breaker: super::stopped(unit.clone(), Outcome::Otherwise),
                    id: format!("services:credential/{}/{name}", service.name.value),
                    level: Level::Three,
                    origin: Origin::placed("services.credentials.name", &credential.value.name),
                    check: Check::CommandSucceeds {
                        argv: Argv::new(
                            "test".to_owned(),
                            vec!["-s".to_owned(), format!("/run/credentials/{unit}/{name}")],
                        ),
                    },
                },
                Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("services:given/{}/{name}", service.name.value),
                    level: Level::Two,
                    origin: Origin::placed("services.credentials.secret", &credential.value.secret),
                    check: Check::FileContains {
                        path: crate::schema::services::credential_table(),
                        needle: format!("give\t{unit}\t{name}\t{entry}\n"),
                    },
                },
            ]
        })
        .chain(service.credentials.first().map(|first| {
            // Started after the keyring, which answers once it is up: a
            // dependency no drop-in takes away, so broken by a copy of the
            // unit without its order in the place systemd reads before the
            // image's own directory, and mended by taking the copy away.
            let written = format!("/etc/systemd/system/{unit}");
            let copy = format!("/run/systemd/system.control/{unit}");
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "mkdir -p /run/systemd/system.control && grep -v '^After=' {} > {} && \
                         systemctl daemon-reload",
                        quoted(&written),
                        quoted(&copy)
                    ),
                    mends: format!("rm {} && systemctl daemon-reload", quoted(&copy)),
                    outcome: Outcome::Otherwise,
                },
                id: format!("services:after_the_keyring/{}", service.name.value),
                level: Level::Two,
                origin: Origin::placed("services.credentials", first),
                // The units it is ordered after, one line of names; the
                // keyring's among them. No other unit's name contains
                // `atomos-keyring.service`, so the substring stands for the
                // whole word.
                check: Check::CommandOutputContains {
                    argv: Argv::new(
                        "timeout".to_owned(),
                        vec![
                            "5".to_owned(),
                            "systemctl".to_owned(),
                            "show".to_owned(),
                            "--property=After".to_owned(),
                            "--value".to_owned(),
                            unit.clone(),
                        ],
                    ),
                    needle: crate::schema::vault::KEYRING_UNIT.to_owned(),
                },
            }
        }))
        .collect()
}

/// Each path its program makes outside its state directory, a link in the
/// image to its place there (D-26), so that what it makes is kept; and the
/// directories those places lie in, which the running unit has systemd
/// make its own.
fn kept(service: &Service) -> Vec<Expectation> {
    let name = &service.name.value;
    let unit = service.unit();
    let mut out: Vec<Expectation> = service
        .state
        .iter()
        .filter_map(|kept| {
            let at = kept.value.at()?;
            let (field, written) = match at {
                KeptAt::File(_) => ("services.state.file", kept.value.file.as_ref()?),
                KeptAt::Directory(_) => {
                    ("services.state.directory", kept.value.directory.as_ref()?)
                }
            };
            Some(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("services:kept/{name}{}", at.path()),
                level: Level::Two,
                origin: Origin::placed(field, written),
                check: Check::SymlinkTargetEndsWith {
                    path: at.path(),
                    suffix: at.kept_in(name),
                },
            })
        })
        .collect();
    if let Some(first) = service.state.first() {
        let mut directories: Vec<String> =
            service.kept().map(|kept| kept.directory(name)).collect();
        directories.sort();
        directories.dedup();
        out.extend(directories.into_iter().map(|directory| Expectation {
            breaker: dropped_in(&unit, Section::Service, "StateDirectory=\n"),
            id: format!("services:kept_in/{directory}"),
            level: Level::Two,
            origin: Origin::placed("services.state", first),
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "sh".to_owned(),
                    vec![
                        "-c".to_owned(),
                        format!(
                            "systemctl show --property=StateDirectory --value {} | tr ' ' '\\n' | \
                         grep -qxF {}",
                            quoted(&unit),
                            quoted(&directory)
                        ),
                    ],
                ),
            },
        }));
    }
    out
}

/// What it is granted beyond the baseline, as the running unit holds it
/// (the owner's F2): its capabilities exactly -- the ones granted, the one
/// that binds a port below 1024 where it answers on one, and no other --
/// each family it is granted among those it may open, and root where it is
/// granted root. Broken by a drop-in that empties the list, or names
/// another user.
fn granted(service: &Service) -> Vec<Expectation> {
    let name = &service.name.value;
    let unit = service.unit();
    let mut out = Vec::new();
    if let Some(first) = service.capabilities.first() {
        let mut capabilities: Vec<String> = service
            .capabilities
            .iter()
            .map(|capability| capability.value.word().to_lowercase())
            .chain(
                service
                    .binds_privileged()
                    .then(|| "cap_net_bind_service".to_owned()),
            )
            .collect();
        capabilities.sort();
        out.push(Expectation {
            breaker: dropped_in(&unit, Section::Service, "CapabilityBoundingSet=\n"),
            id: format!("services:capabilities/{name}"),
            level: Level::Two,
            origin: Origin::placed("services.capabilities", first),
            // systemd says them in the kernel's order, which the sorted
            // words compare apart from.
            check: answers(
                &format!(
                    "systemctl show --property=CapabilityBoundingSet --value {} | tr ' ' '\\n' \
                     | LC_ALL=C sort | paste -sd ' '",
                    quoted(&unit)
                ),
                &capabilities.join(" "),
            ),
        });
    }
    out.extend(service.families.iter().map(|family| Expectation {
        breaker: dropped_in(&unit, Section::Service, "RestrictAddressFamilies=\n"),
        id: format!("services:family/{name}/{}", family.value.word()),
        level: Level::Two,
        origin: Origin::placed("services.families", family),
        check: Check::CommandSucceeds {
            argv: Argv::new("sh".to_owned(), vec![
                "-c".to_owned(),
                format!(
                    "systemctl show --property=RestrictAddressFamilies --value {} | tr ' ' '\\n' \
                     | grep -qxF {}",
                    quoted(&unit),
                    quoted(family.value.word())
                ),
            ]),
        },
    }));
    if let Some(root) = service.root.as_ref().filter(|root| root.value) {
        out.push(Expectation {
            breaker: dropped_in(&unit, Section::Service, "User=nobody\n"),
            id: format!("services:root/{name}"),
            level: Level::Two,
            origin: Origin::placed("services.root", root),
            check: Check::CommandOutputContains {
                argv: Argv::new(
                    "systemctl".to_owned(),
                    vec!["show".to_owned(), "--property=User".to_owned(), unit],
                ),
                needle: "User=root\n".to_owned(),
            },
        });
    }
    out
}

/// Its code from the image alone (D-30): the running unit runs nothing from
/// `/` but from the image's trees, `/usr` among them (`/opt` where the
/// image lays it, which systemd says with a `-`). Broken by a drop-in that
/// lets every path run code again.
fn executes(service: &Service) -> Expectation {
    let unit = service.unit();
    Expectation {
        breaker: dropped_in(&unit, Section::Service, "NoExecPaths=\n"),
        id: format!("services:executes/{}", service.name.value),
        level: Level::Two,
        origin: Origin::placed("services.command", &service.command),
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "sh".to_owned(),
                vec![
                    "-c".to_owned(),
                    format!(
                        "test \"$(systemctl show --property=NoExecPaths --value {unit})\" = / && \
                     systemctl show --property=ExecPaths --value {unit} | tr ' ' '\\n' | grep \
                     -qxF /usr",
                        unit = quoted(&unit)
                    ),
                ],
            ),
        },
    }
}
