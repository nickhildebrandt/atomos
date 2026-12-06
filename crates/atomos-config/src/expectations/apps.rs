// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `services` block.
//!
//! Four kinds of claim, and the last two are the ones that matter. That the
//! unit file exists proves the builder can write files; that the service is
//! *running* proves the machine does what the configuration said, and that it
//! is reachable from exactly the networks named — and from no others — is the
//! claim nothing else makes.

use super::{Breaker, Check, Expectation, Level, Origin, PathKind, Section, dropped_in, quoted};
use crate::schema::{App, Config, Port};

/// Everything the declared services claim.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for service in &config.apps {
        out.extend(one(config, service));
        out.extend(built(service));
    }
    out
}

/// Where an app's command was written: `command`, or the preset that sets it.
fn commanded(service: &App) -> Origin {
    match (&service.command, &service.preset) {
        (Some(command), _) => Origin::declared("apps.command", command.defined.line()),
        (None, Some(preset)) => Origin::declared("apps.preset", preset.defined.line()),
        (None, None) => Origin::declared("apps.name", service.name.defined.line()),
    }
}

/// What an app atomos builds left in the image (Q-253): its artifact in a
/// folder of its own, root's -- what the build left there, the file its
/// runtime starts among it -- and the runtime it runs on, where atomos puts
/// it. Each broken as its kind is: moved aside, given to another.
fn built(service: &App) -> Vec<Expectation> {
    let (Some(build), Some(artifact)) = (&service.build, &service.artifact) else {
        return Vec::new();
    };
    let name = &service.name.value;
    let at = service.artifact_path();
    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("apps:built/{name}"),
            level: Level::One,
            origin: Origin::declared("apps.build", build.defined.line()),
            check: Check::PathIs {
                path: at.clone(),
                kind: PathKind::Directory,
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("apps:artifact/{name}"),
            level: Level::One,
            origin: Origin::declared("apps.artifact", artifact.defined.line()),
            check: Check::FileOwner {
                path: at.clone(),
                owner: "root".to_owned(),
            },
        },
    ];
    let starts = |origin: Origin, path: String| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("apps:starts/{name}"),
        level: Level::One,
        origin,
        check: Check::PathIs {
            path,
            kind: PathKind::File,
        },
    };
    if let Some(start) = &service.start {
        out.push(starts(
            Origin::declared("apps.start", start.defined.line()),
            format!("{at}/{}", start.value),
        ));
    } else if service
        .preset
        .as_ref()
        .is_some_and(|preset| preset.value == crate::schema::Preset::Rust)
        && let Some(program) = service.argv().into_iter().next()
    {
        // A Rust app's program is its artifact itself, by its own name.
        out.push(starts(
            Origin::declared("apps.artifact", artifact.defined.line()),
            program,
        ));
    }
    if let Some(runtime) = &service.runtime {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("apps:runtime_given/{name}"),
            level: Level::One,
            origin: Origin::declared("apps.runtime", runtime.defined.line()),
            check: Check::PathIs {
                path: runtime.value.program(),
                kind: PathKind::File,
            },
        });
    }
    out
}

/// Where an app that listens was told to (Q-208): its port, and for a site
/// the loopback -- asked of what the running process holds, not of the
/// unit's file. Broken by a drop-in that tells it another port, and the app
/// started anew.
fn told(service: &App) -> Option<Expectation> {
    let port = service.port.as_ref()?;
    let name = &service.name.value;
    let unit = quoted(&format!("{name}.service"));
    let mut wanted = vec![format!("PORT={}", port.value)];
    if service.site() {
        wanted.push("HOST=127.0.0.1".to_owned());
    }
    let held = wanted
        .iter()
        .map(|word| format!("grep -qx {}", quoted(word)))
        .map(|grep| format!("tr '\\0' '\\n' < /proc/$pid/environ | {grep}"))
        .collect::<Vec<_>>()
        .join(" && ");
    let dropped = format!("/run/systemd/system/{name}.service.d/99-atomos-broken.conf");
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p /run/systemd/system/{name}.service.d && printf \
                 '[Service]\\nEnvironment=PORT=1\\n' > {dropped} && systemctl daemon-reload && \
                 systemctl restart {unit}"
            ),
            mends: format!("rm {dropped} && systemctl daemon-reload && systemctl restart {unit}"),
        },
        id: format!("apps:told/{name}"),
        level: Level::Three,
        origin: Origin::declared("apps.port", port.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "pid=$(systemctl show --property=MainPID --value {unit}) && test \"$pid\" -gt 0 \
                     && {held}"
                ),
            ],
        },
    })
}

/// What systemd shows of the service's `property`, holding `needle`.
fn shown(name: &str, property: &str, needle: String) -> Check {
    Check::CommandOutputContains {
        argv: vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            format!("--property={property}"),
            format!("{name}.service"),
        ],
        needle,
    }
}

fn one(config: &Config, service: &App) -> Vec<Expectation> {
    let name = &service.name.value;
    let origin = Origin::declared("apps.name", service.name.defined.line());
    let unit = format!("/etc/systemd/system/{name}.service");

    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("apps:unit/{name}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::PathIs {
                path: unit.clone(),
                kind: PathKind::File,
            },
        },
        // What systemd made of the command, word for word, rather than the
        // line in the file: a word it read as something else -- a specifier,
        // a quote -- shows here and nowhere else. Its words are joined by one
        // space, which is why the needle is built from the words and not
        // from the command as written.
        Expectation {
            breaker: dropped_in(
                &format!("{name}.service"),
                Section::Service,
                "ExecStart=\nExecStart=/bin/true broken\n",
            ),
            id: format!("apps:command/{name}"),
            level: Level::Two,
            origin: commanded(service),
            check: shown(
                name,
                "ExecStart",
                format!("argv[]={} ;", service.argv().join(" ")),
            ),
        },
        Expectation {
            breaker: dropped_in(
                &format!("{name}.service"),
                Section::Unit,
                "Description=broken by a test\n",
            ),
            id: format!("apps:description/{name}"),
            level: Level::Two,
            origin: Origin::declared("apps.description", service.description.defined.line()),
            // The whole line, so that a description cut short at a `%` does
            // not pass as its own beginning.
            check: shown(
                name,
                "Description",
                format!("Description={}\n", service.description.value.trim()),
            ),
        },
        // The one that says the machine did it rather than that we wrote a
        // file about it (§7).
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {}", quoted(&format!("{name}.service"))),
                mends: super::started(&quoted(&format!("{name}.service"))),
            },
            id: format!("apps:running/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // `ActiveState=active` rather than `is-active` and "active": the
            // word is inside "inactive", so a stopped unit would pass.
            check: shown(name, "ActiveState", "ActiveState=active".to_owned()),
        },
    ];

    out.push(hardened(service));
    out.push(temporary(service));
    out.extend(told(service));
    out.extend(runs_as(service));
    out.extend(isolated(service));

    // With no user named, systemd runs the service as one it makes up and
    // keeps the state under /var/lib/private, with /var/lib/<name> a link to
    // it -- which is a link, not a directory.
    let kept = service
        .subvolume
        .as_ref()
        .map(|named| Origin::declared("apps.subvolume", named.defined.line()))
        .or_else(|| {
            service
                .keeps_state()
                .map(|state| Origin::declared("apps.state", state.defined.line()))
        });
    if let Some(origin) = kept {
        out.push(Expectation {
            breaker: state_taken(service),
            id: format!("apps:state/{name}"),
            level: Level::Two,
            origin,
            check: Check::PathIs {
                path: service.state_path(),
                kind: PathKind::Directory,
            },
        });
    }

    out.extend(reachability(config, service, name));
    out
}

/// How a service's state is taken away: moved aside, as its kind is -- or,
/// kept on a subvolume, which is mounted there and so moves nowhere while
/// it is, the service stopped and the subvolume unmounted first, and the
/// service started again after, which mounts it again as it waits for it.
fn state_taken(service: &App) -> Breaker {
    if service.subvolume.is_none() {
        return Breaker::OfItsKind;
    }
    let unit = quoted(&format!("{}.service", service.name.value));
    let path = service.state_path();
    let (at, aside) = (quoted(&path), quoted(&format!("{path}.atomos-broken")));
    Breaker::Commands {
        breaks: format!(
            "systemctl stop {unit} && systemctl stop \"$(systemd-escape --path --suffix=mount \
             {at})\" && mv {at} {aside}"
        ),
        mends: format!("mv {aside} {at} && {}", super::started(&unit)),
    }
}

/// What the running service writes to its temporary directories and shares
/// between its processes, as the kernel holds it in the service's own mount
/// namespace: a file system in memory of its own for each, a tenth of the
/// memory -- the machine's `/tmp` and `/dev/shm` are half of it (Q-229).
fn temporary(service: &App) -> Expectation {
    let name = &service.name.value;
    let unit = quoted(&format!("{name}.service"));
    let script = format!(
        "pid=$(systemctl show --property=MainPID --value {unit}) && [ \"$pid\" -gt 0 ] && \
         total=$(awk '/^MemTotal:/ {{ print $2 * 1024 }}' /proc/meminfo) && for directory in \
         /tmp /var/tmp /dev/shm; do set -- $(nsenter --target \"$pid\" --mount stat -f -c '%T \
         %b %S' \"$directory\") && [ \"$1\" = tmpfs ] && share=$(( $2 * $3 * 100 / total )) && \
         [ \"$share\" -ge 9 ] && [ \"$share\" -le 10 ] || exit 1; done"
    );
    // Back to the machine's own, and the service started again in it.
    let directory = quoted(&format!("/run/systemd/system/{name}.service.d"));
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {directory} && printf '[Service]\\nPrivateTmp=yes\\nTemporaryFileSystem=\\n' \
                 > {directory}/atomos-broken.conf && systemctl daemon-reload && systemctl \
                 reset-failed {unit} && systemctl restart {unit}"
            ),
            mends: format!(
                "rm {directory}/atomos-broken.conf && systemctl daemon-reload && systemctl \
                 reset-failed {unit} && systemctl restart {unit}"
            ),
        },
        id: format!("apps:temporary/{name}"),
        level: Level::Three,
        origin: Origin::declared("apps.name", service.name.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}

/// The §12 baseline as systemd reads it for every service unit: the values
/// `systemctl show` reports, one property a line. `SystemCallFilter` is not
/// among them, because systemd prints the whole set it expands to, and that
/// set changes with systemd rather than with anything this project decides.
/// Held to the unit module's own list by that module's tests.
pub const BASELINE_AS_SYSTEMD_SHOWS: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("PrivateTmpEx", "disconnected"),
    ("TemporaryFileSystem", "/dev/shm:mode=1777"),
    ("ProtectProc", "invisible"),
    ("ProcSubset", "pid"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("RemoveIPC", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("SystemCallArchitectures", "native"),
    ("MemoryDenyWriteExecute", "yes"),
    ("UMask", "0077"),
    ("DevicePolicy", "closed"),
];

/// The baseline holds, as systemd reads the unit -- with, for a service that
/// names a runtime that compiles while it runs, `MemoryDenyWriteExecute` off
/// and every other property where it was: the exception lifts one directive
/// and nothing else moved (Q-092).
fn hardened(service: &App) -> Expectation {
    let name = &service.name.value;
    let expected: Vec<String> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, value)| match (property, &service.runtime) {
            ("MemoryDenyWriteExecute", Some(_)) => format!("{property}=no"),
            _ => format!("{property}={value}"),
        })
        .collect();
    let properties: Vec<&str> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, _)| property)
        .collect();
    // Sorted on both sides: systemd prints them in an order of its own.
    let script = format!(
        "[ \"$(systemctl show --property={} {name}.service | sort)\" = \"$(printf '%s\\n' {} | \
         sort)\" ]",
        properties.join(","),
        expected
            .iter()
            .map(|line| format!("'{line}'"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    Expectation {
        // Not `ProtectSystem=no`: `DynamicUser=` implies `strict`, and systemd
        // overrules a drop-in that turns it off -- the claim would hold.
        breaker: dropped_in(
            &format!("{name}.service"),
            Section::Service,
            "ProtectKernelTunables=no\n",
        ),
        id: format!("apps:hardened/{name}"),
        level: Level::Two,
        origin: service.runtime.as_ref().map_or_else(
            || Origin::declared("apps.name", service.name.defined.line()),
            |runtime| Origin::declared("apps.runtime", runtime.defined.line()),
        ),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}

/// An isolated service has no network, which is checkable from inside: a
/// service with a network namespace of its own cannot see the machine's
/// interfaces.
fn isolated(service: &App) -> Option<Expectation> {
    let name = &service.name.value;
    service.isolated.value.then(|| Expectation {
        breaker: dropped_in(
            &format!("{name}.service"),
            Section::Service,
            "PrivateNetwork=no\n",
        ),
        id: format!("apps:isolated/{name}"),
        level: Level::Three,
        origin: Origin::declared("apps.isolated", service.isolated.defined.line()),
        check: Check::CommandOutputExcludes {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=PrivateNetwork".to_owned(),
                format!("{name}.service"),
            ],
            needle: "PrivateNetwork=no".to_owned(),
        },
    })
}

/// Who the service runs as, asked of systemd rather than of the unit file.
///
/// A service whose `User=` was written and not applied is a service running as
/// root (§12b). Where no user was named, systemd invents one, and the name it
/// invents is not something to claim -- unless the app uses a database, where
/// it is the app's own ([`made_up_and_named`]).
fn runs_as(service: &crate::schema::App) -> Vec<Expectation> {
    let Some(user) = &service.user else {
        return made_up_and_named(service);
    };
    let name = &service.name.value;
    vec![Expectation {
        // Root, by its number: no account's name begins with a digit, so no
        // name the claim asks for is a part of it.
        breaker: dropped_in(&format!("{name}.service"), Section::Service, "User=0\n"),
        id: format!("apps:runs_as/{name}"),
        level: Level::Three,
        origin: Origin::declared("apps.user", user.defined.line()),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=User".to_owned(),
                format!("{name}.service"),
            ],
            needle: format!("User={}", user.value),
        },
    }]
}

/// An app that uses a database and names no account runs as one systemd
/// makes up under its name (Q-232): the unit says so, and the machine finds
/// the account by that name while the app runs -- what PostgreSQL's peer
/// check names it by. Stopped, the account is gone, and so is its name.
fn made_up_and_named(service: &crate::schema::App) -> Vec<Expectation> {
    if service.databases.is_empty() {
        return Vec::new();
    }
    let name = &service.name.value;
    let unit = format!("{name}.service");
    let origin = Origin::declared("apps.databases", service.name.defined.line());
    vec![
        Expectation {
            breaker: dropped_in(&unit, Section::Service, "DynamicUser=no\nUser=0\n"),
            id: format!("apps:runs_as/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // Each a whole line, whatever order systemd says them in.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "said=$(systemctl show --property=DynamicUser --property=User \"$0\") && \
                     printf '%s\\n' \"$said\" | grep -qx DynamicUser=yes && \
                     printf '%s\\n' \"$said\" | grep -qx \"User=$1\""
                        .to_owned(),
                    unit.clone(),
                    name.clone(),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {}", quoted(&unit)),
                mends: super::started(&quoted(&unit)),
            },
            id: format!("apps:named/{name}"),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: vec!["getent".to_owned(), "passwd".to_owned(), name.clone()],
                needle: format!("{name}:"),
            },
        },
    ]
}

/// The line that lets `network` reach `service`, if one does: its
/// `reachable_from`, or -- for the public network -- the exposure block
/// (Q-132).
fn named(config: &Config, service: &App, network: &crate::schema::Network) -> Option<Origin> {
    if let Some(naming) = service
        .reachable_from
        .iter()
        .find(|naming| naming.value == network.name.value)
    {
        return Some(Origin::declared(
            "apps.reachable_from",
            naming.defined.line(),
        ));
    }
    network.marked_public()?;
    config
        .exposed(&service.served())
        .map(|exposed| Origin::declared("exposure.apps", exposed.defined.line()))
}

/// Reachability, from both sides. The negative half is derived as
/// systematically as the positive one, which is where most of these come from:
/// a service is reachable from the networks it named and from no others, and
/// only the second half catches an opening nobody asked for.
fn reachability(config: &Config, service: &App, name: &str) -> Vec<Expectation> {
    let Some(port) = &service.port else {
        return Vec::new();
    };
    if service.site() {
        return site_reachability(config, service, name, port);
    }
    config
        .hosts_networks()
        .map(|network| {
            let from = &network.name.value;
            // A permitted network points at the line that named it; a closed
            // one at the port, since nothing was written about that network
            // and the port is what is being kept from it.
            let naming = named(config, service, network);
            let permitted = naming.is_some();
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!(
                    "apps:{}/{name}/from/{from}",
                    if permitted { "reachable" } else { "closed" }
                ),
                level: Level::Four,
                origin: naming
                    .unwrap_or_else(|| Origin::declared("apps.port", port.defined.line())),
                // Approached on the address the service is asked on from that
                // network: its own.
                check: if permitted {
                    Check::PortReachableFrom {
                        network: from.clone(),
                        on: from.clone(),
                        port: Port::tcp(port.value),
                    }
                } else {
                    Check::PortNotReachableFrom {
                        network: from.clone(),
                        on: from.clone(),
                        port: Port::tcp(port.value),
                    }
                },
            }
        })
        .collect()
}

/// A site's reachability (Q-161): 443 from the networks it may be reached
/// from, where Caddy answers for it, and from a network no site may be
/// reached from, nothing; and its own port from no network at all -- it is
/// the loopback's. Where 443 is open for another site, the network is kept
/// from this one by Caddy, by its clients' addresses, which a port does not
/// show.
fn site_reachability(
    config: &Config,
    service: &App,
    name: &str,
    port: &crate::schema::Spanned<u16>,
) -> Vec<Expectation> {
    let sited = config.sited();
    let mut out = Vec::new();
    for network in config.hosts_networks() {
        let from = &network.name.value;
        if let Some(naming) = named(config, service, network) {
            let reachable = Check::PortReachableFrom {
                network: from.clone(),
                on: from.clone(),
                port: Port::tcp(443),
            };
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("apps:reachable/{name}/from/{from}"),
                level: Level::Four,
                origin: naming,
                // Caddy answers for it, where Caddy is built.
                check: match super::sites::unbuilt(config) {
                    Some(why) => Check::Unbuilt {
                        why: why.to_owned(),
                        claim: Box::new(reachable),
                    },
                    None => reachable,
                },
            });
        } else if !sited.contains(&from.as_str()) {
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("apps:closed/{name}/from/{from}"),
                level: Level::Four,
                origin: Origin::declared("apps.port", port.defined.line()),
                check: Check::PortNotReachableFrom {
                    network: from.clone(),
                    on: from.clone(),
                    port: Port::tcp(443),
                },
            });
        }
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("apps:port_closed/{name}/from/{from}"),
            level: Level::Four,
            origin: Origin::declared("apps.port", port.defined.line()),
            check: Check::PortNotReachableFrom {
                network: from.clone(),
                on: from.clone(),
                port: Port::tcp(port.value),
            },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_built_app_that_names_no_program_claims_none() {
        // Read without the check step, which refuses a build no preset makes:
        // with no `start` and no Rust program, there is nothing under the
        // artifact to claim, and nothing is guessed.
        let config: crate::Config = serde_saphyr::from_str(
            "name: gw\napps:\n  - name: wiki\n    description: d\n    command: [/usr/bin/wiki]\n    \
             source: { path: wiki }\n    build: make\n    artifact: out\n    isolated: true\n",
        )
        .expect("read");
        let ids: Vec<String> = super::built(&config.apps[0])
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert!(ids.iter().any(|id| id == "apps:built/wiki"), "{ids:?}");
        assert!(!ids.iter().any(|id| id == "apps:starts/wiki"), "{ids:?}");
    }
}
