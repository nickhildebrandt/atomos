// SPDX-License-Identifier: Apache-2.0

//! What a configuration decides without saying so.
//!
//! Much of what a machine is follows from its configuration without being
//! written in it: a machine that serves a network asks its own resolver and
//! forwards packets; a machine with a pool remembers its first boot and one
//! without is stateless. Deriving these is right — a field for each would be
//! a field for contradicting the rest of the file — and a derivation nobody sees
//! is the silent behaviour §6a forbids. So **every derived, implicit decision is
//! printed when a machine is built**, and this is the one function both
//! commands print from: a decision that is not here is not derived here.
//!
//! Each one says what was decided and what it was decided from, in the words a
//! person reading a build log would want.

use crate::schema::{Config, Role, Target};

/// One decision the configuration implies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What was decided about: `resolver`, `forwarding`, `first boot`.
    pub about: &'static str,
    /// The answer.
    pub decided: String,
    /// What it follows from, as a reader would want to check it.
    pub because: String,
}

/// Every decision this configuration implies, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Decision> {
    let mut out = Vec::new();
    out.extend(resolver_and_forwarding(config));
    out.push(persistence(config));
    out.push(journal(config));
    out.push(clock(config));
    out.extend(sites(config));
    out.extend(neighbours(config));
    out.extend(trust(config));
    out.extend(exposure(config));
    out.extend(output(config));
    out.extend(wireless_country(config));
    out.extend(replaced_by_a_copy(config));
    out
}

/// The files atomos writes that a copy replaces, as the configuration says
/// (Q-099). Written down rather than derived -- but one of atomos's own files
/// is not what atomos made it, and that is said every time, where every other
/// thing a build decides is said.
fn replaced_by_a_copy(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config
        .files
        .iter()
        .filter(|file| file.replaces_atomos())
        .map(|file| Decision {
            about: "replaced",
            decided: format!("{} by {}", file.to.value, file.from.value),
            because: format!(
                "`replaces_atomos` says so at line {}, and atomos would write it otherwise",
                file.replaces_atomos
                    .as_ref()
                    .map_or(file.to.defined.line(), |replaces| replaces.defined.line())
            ),
        })
}

/// Which country a wireless card is told it is in, when there is one (Q-067).
fn wireless_country(config: &Config) -> Option<Decision> {
    let wifi = config
        .drivers
        .iter()
        .any(|driver| driver.value == crate::schema::Driver::Wifi);
    if !wifi {
        return None;
    }
    let country = crate::country::of(config);
    Some(Decision {
        about: "wireless country",
        decided: country.code,
        because: country.because,
    })
}

/// The two that follow from whether this machine runs a network of its own.
///
/// A machine that serves a network runs the resolver for it, so it asks itself;
/// one that only joins networks takes what they hand out. The same fact decides
/// forwarding: a machine that serves a network is a router, and one that only
/// joins is not (§12).
fn resolver_and_forwarding(config: &Config) -> Vec<Decision> {
    let served: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect();

    if served.is_empty() {
        let because = if config.networks.is_empty() {
            "it is on no network of its own making".to_owned()
        } else {
            "it only joins networks: every one of them is `role: consumer`".to_owned()
        };
        return vec![
            Decision {
                about: "resolver",
                decided: "whatever the network hands out".to_owned(),
                because: because.clone(),
            },
            Decision {
                about: "forwarding",
                decided: "off".to_owned(),
                because,
            },
        ];
    }

    let because = format!("it serves {}", served.join(", "));
    // What the resolver checks: every answer's signatures, unless the
    // configuration says otherwise in so many words (Q-151).
    let dnssec = match config
        .dns
        .as_ref()
        .and_then(|dns| dns.value.dnssec.as_ref())
        .filter(|dnssec| !dnssec.value)
    {
        Some(off) => Decision {
            about: "dnssec",
            decided: "answers passed on unchecked".to_owned(),
            because: format!("`dns.dnssec` at line {} says so", off.defined.line()),
        },
        None => Decision {
            about: "dnssec",
            decided: "every answer checked against the root's keys".to_owned(),
            because: format!("{because}, and its clients ask it"),
        },
    };
    vec![
        Decision {
            about: "resolver",
            decided: "this machine, on the loopback".to_owned(),
            because: because.clone(),
        },
        Decision {
            about: "forwarding",
            decided: "on".to_owned(),
            because,
        },
        dnssec,
    ]
}

/// Whether anything the machine writes outlives a boot, and where: a property
/// of the configuration, not of the delivery (Q-063, Q-114) -- its pools.
fn persistence(config: &Config) -> Decision {
    let target = config.target_or_default();
    let named = if config.target.is_some() {
        format!("`target: {}`", target.as_str())
    } else {
        "an installation, which is the default target,".to_owned()
    };
    let first = config
        .storage
        .as_ref()
        .and_then(|storage| storage.pools.first());
    if let Some(pool) = first.filter(|_| config.is_persistent()) {
        let on = if target == Target::Vm {
            "a data partition the build makes for it"
        } else {
            "a pool"
        };
        let certificates = if config.sites_pool().is_some() {
            ", the certificates Let's Encrypt gives its sites"
        } else {
            ""
        };
        return Decision {
            about: "persistence",
            decided: format!("on the pool {}", pool.name.value),
            because: format!(
                "{named} has {on}, so what it keeps there -- its journal, its runtime vault, the \
                 subvolumes it mounts{certificates} -- outlives a boot"
            ),
        };
    }
    // What is mounted is somebody else's filesystem, and outlives a boot: the
    // machine keeps nothing of its own, which is not the same as nothing.
    let kept = if config.mounts.is_empty() {
        "nothing written while it runs outlives a boot"
    } else {
        "nothing written while it runs outlives a boot but what goes onto its mounts"
    };
    Decision {
        about: "persistence",
        decided: "none: a stateless image".to_owned(),
        because: format!(
            "{named} declares no pool, so {kept}, no installer is needed, and the checks an \
             installer makes of the hardware do not run"
        ),
    }
}

/// Where the journal is kept, for how long and how much of it (Q-136).
fn journal(config: &Config) -> Decision {
    let written = config.journal.as_ref().map(|journal| &journal.value);
    let days = config.journal_keeps();
    let how_long = if written.is_some_and(|journal| journal.keep.is_some()) {
        format!("the {days} days are what `journal.keep` says")
    } else {
        format!("the {days} days are atomos's own, as `journal.keep` is not written")
    };
    match config.journal_pool() {
        Some(pool) => Decision {
            about: "journal",
            decided: format!(
                "kept on the pool {}, {days} days, {}",
                pool.name.value,
                written
                    .and_then(|journal| journal.size.as_ref())
                    .map_or_else(
                        || "a tenth of the pool at most".to_owned(),
                        |size| format!("at most {}", size.value)
                    )
            ),
            because: format!(
                "it is the first pool, and the journal has a subvolume of its own there; \
                 {how_long}"
            ),
        },
        None => Decision {
            about: "journal",
            decided: format!("in memory, at most 64 MiB, {days} days"),
            because: format!("no pool is declared, so it is lost at every boot; {how_long}"),
        },
    }
}

/// Where the clock comes from, and how its servers prove who they are
/// (Q-150).
fn clock(config: &Config) -> Decision {
    let Some(time) = config.time.as_ref().map(|time| &time.value) else {
        return Decision {
            about: "clock",
            decided: format!(
                "kept from {}, over NTS",
                crate::schema::time::SERVERS.join(", ")
            ),
            because: "`time.servers` is not written: two servers each of PTB's and Netnod's, \
                      which keep Germany's and Sweden's legal time, so that one that lies is \
                      outvoted"
                .to_owned(),
        };
    };
    let servers: Vec<&str> = time
        .servers
        .iter()
        .map(|server| server.value.as_str())
        .collect();
    let line = time
        .servers
        .first()
        .map_or(0, |server| server.defined.line());
    match time.nts.as_ref().filter(|nts| !nts.value) {
        Some(nts) => Decision {
            about: "clock",
            decided: format!("kept from {}, over plain NTP", servers.join(", ")),
            because: format!(
                "`time.servers` names them at line {line}, and `time.nts` at line {} says they \
                 speak no NTS",
                nts.defined.line()
            ),
        },
        None => Decision {
            about: "clock",
            decided: format!("kept from {}, over NTS", servers.join(", ")),
            because: format!("`time.servers` names them at line {line}"),
        },
    }
}

/// The sites, where there are any (Q-161): which names Caddy serves, with
/// what, and from where -- each service on a port that does not say it is
/// not one.
fn sites(config: &Config) -> Option<Decision> {
    let domain = &config.domain.as_ref()?.value;
    let served = config.served();
    let names: Vec<String> = served
        .iter()
        .filter(|service| service.site())
        .map(|service| service.site_name(domain))
        .collect();
    let public: Vec<&str> = served
        .iter()
        .filter(|service| {
            service.site() && service.certificate() == crate::schema::Certificate::Public
        })
        .map(|service| service.name.value.as_str())
        .collect();
    (!names.is_empty()).then(|| Decision {
        about: "sites",
        decided: format!(
            "{} on 443 through Caddy, 80 redirecting, with certificates of {}",
            names.join(", "),
            if public.is_empty() {
                "the internal CA".to_owned()
            } else if public.len() == names.len() {
                "Let's Encrypt's".to_owned()
            } else {
                format!(
                    "Let's Encrypt's for {} and of the internal CA for the rest",
                    public.join(", ")
                )
            }
        ),
        because: "each is a service on a port, which no network reaches itself, and none says \
                  `proxied: false`"
            .to_owned(),
    })
}

/// What a machine that runs a network answers there of its project's other
/// machines (round 15): one decision a network, each machine with its names
/// and the address it is answered as.
fn neighbours(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config
        .networks
        .iter()
        .filter(|network| !network.neighbours.is_empty())
        .map(|network| {
            let told: Vec<String> = network
                .neighbours
                .iter()
                .map(|neighbour| {
                    let names = std::iter::once(neighbour.name.clone())
                        .chain(config.domain.iter().flat_map(|domain| {
                            neighbour
                                .sites
                                .iter()
                                .map(move |site| format!("{site}.{}", domain.value))
                        }))
                        .collect::<Vec<_>>()
                        .join(", ");
                    match neighbour.address() {
                        Some(address) => format!("{names} as {address}"),
                        None => format!("{names} as its lease"),
                    }
                })
                .collect();
            Decision {
                about: "names",
                decided: format!("on {}: {}", network.name.value, told.join("; ")),
                because: format!(
                    "this machine runs {}, and the project's other machines on it are asked for \
                     there, by their names and their sites'",
                    network.name.value
                ),
            }
        })
}

/// What a machine of a project trusts of its own (round 15): the internal
/// CA's root, where a machine of the project serves a site of it.
fn trust(config: &Config) -> Option<Decision> {
    let trust = config.trust.as_ref()?;
    Some(Decision {
        about: "trust",
        decided: if trust.root.is_some() {
            "the instance's root, among the authorities every client here reads".to_owned()
        } else {
            "nothing of the instance's yet: its root is not made".to_owned()
        },
        because: format!(
            "{} {} served with a certificate of the internal CA, and every machine of the \
             project may reach {}",
            trust
                .for_sites
                .iter()
                .map(|(machine, site)| format!("{machine}'s {site}"))
                .collect::<Vec<_>>()
                .join(", "),
            if trust.for_sites.len() == 1 {
                "is"
            } else {
                "are"
            },
            if trust.for_sites.len() == 1 {
                "it"
            } else {
                "them"
            },
        ),
    })
}

/// What the internet reaches, on a machine with a public network (Q-132):
/// `WireGuard`'s ports, which are what an access is for, and what the exposure
/// block names -- and, said in so many words, nothing else.
fn exposure(config: &Config) -> Option<Decision> {
    let public = config.public_network()?;
    let mut reached: Vec<String> = config
        .wireguard
        .iter()
        .map(|access| format!("WireGuard on udp/{}", access.port_or_default()))
        .collect();
    reached.extend(
        config
            .served()
            .iter()
            .filter(|service| config.exposed(service).is_some())
            .filter_map(|service| {
                let port = service.port?;
                Some(match &config.domain {
                    Some(domain) if service.site() => {
                        format!("{} on 443 and 80", service.site_name(&domain.value))
                    }
                    _ => format!("{} on tcp/{}", service.name.value, port.value),
                })
            }),
    );
    let decided = if reached.is_empty() {
        "nothing".to_owned()
    } else {
        format!("{}, and nothing else", reached.join(", "))
    };
    Some(Decision {
        about: "exposure",
        decided,
        because: match &config.exposure {
            Some(exposure) => {
                let lists: Vec<String> = exposure
                    .value
                    .written()
                    .iter()
                    .map(|(runs, names)| {
                        format!(
                            "`exposure.{}` at line {}",
                            runs.block(),
                            names.defined.line()
                        )
                    })
                    .collect();
                format!(
                    "{} is the public network, and {} names the rest",
                    public.name.value,
                    lists.join(" and ")
                )
            }
            None => format!(
                "{} is the public network, and no `exposure` block is written",
                public.name.value
            ),
        },
    })
}

/// What a build produces, when the configuration does not say.
fn output(config: &Config) -> Option<Decision> {
    if !config.outputs.is_empty() {
        return None;
    }
    let made: Vec<&str> = config.artefacts().iter().map(|a| a.as_str()).collect();
    Some(Decision {
        about: "outputs",
        decided: made.join(", "),
        because: format!(
            "`outputs` is not written, and a {} is booted from that",
            match config.target_or_default() {
                Target::Vm => "virtual machine",
                Target::Installation | Target::NetworkBoot => "machine",
            }
        ),
    })
}
