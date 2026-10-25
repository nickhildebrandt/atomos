// SPDX-License-Identifier: Apache-2.0

//! Level two: does the file make sense **as a whole**?
//!
//! Level one asks whether each declaration is valid on its own terms. A file
//! can pass that completely and still describe a system that cannot exist —
//! access granted to an account nobody creates, a service answering on a
//! network nobody declared, a pool that is asked to mirror across one disk.
//!
//! Those are the errors worth real effort, because a syntax error announces
//! itself and a contradiction does not. Both halves are valid; only together
//! are they wrong. So the report names **both lines**: pointing at one of them
//! and calling it the error sends the reader to a line that is very likely
//! correct.
//!
//! The checks here are derived by working through the schema field by field and
//! asking what else in the file that field can disagree with. When a field is
//! added, that question is asked again — the list below is not meant to be
//! stable, it is meant to be complete for the schema as it stands.

use std::collections::BTreeMap;

use crate::error::{Anchor, ConfigError, Contradiction, Location};
mod accounts;
mod acknowledge;
mod containers;
mod dyndns;
mod exposure;
mod firewall;
mod kiosk;
mod mounts;
mod network;
mod ports;
mod postgres;
mod sites;
mod state;
mod tests;
mod vault;
mod wireguard;

use crate::schema::{
    Artefact, Config, KeySource, Mounted, RESILIENT, Role, Target, at as location, networks,
    storage::hides_the_system,
};

/// Check the configuration as a whole.
///
/// # Errors
///
/// Returns the first [`ConfigError::Contradiction`] found.
pub(crate) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    acknowledge::validate(path, config)?;
    network::validate(path, config)?;
    firewall::validate(path, config)?;
    wireguard::validate(path, config)?;
    ssh_reaches_declared_networks(path, config)?;
    ssh_is_not_reachable_from_outside(path, config)?;
    the_hostname_does_not_argue_with_the_domain(path, config)?;

    // Resolving once and reusing the pairs is not only tidier: it is what
    // keeps the later checks from having to handle an account that cannot be
    // missing, which would be a branch nothing could ever reach.
    let granted = resolve_granted_accounts(path, config)?;
    declared_key_sources_have_keys(path, &granted)?;
    generated_key_sources_have_no_keys(path, &granted)?;
    keys_are_served_by_something(path, config)?;

    pools_are_named_once(path, config)?;
    integrity_has_something_to_heal_from(path, config)?;
    subvolumes_are_named_once_per_pool(path, config)?;
    mount_points_are_not_shared(path, config)?;
    mount_points_do_not_cross_pools(path, config)?;
    mount_points_do_not_hide_the_system(path, config)?;
    pools_are_mounted_somewhere(path, config)?;
    the_journal_is_sized_where_it_is_kept(path, config)?;
    mounts::validate(path, config)?;

    files_do_not_overwrite_each_other(path, config)?;
    files_are_not_hidden_by_a_mount(path, config)?;
    files_do_not_fight_a_generated_file(path, config)?;
    a_copy_replaces_only_what_no_block_describes(path, config)?;
    files_land_somewhere_that_persists(path, config)?;
    accounts::validate(path, config)?;

    services_are_named_once(path, config)?;
    a_service_user_is_not_a_person(path, config)?;
    a_service_user_has_no_way_in(path, config)?;
    a_service_runs_as_a_service_user(path, config)?;
    an_isolated_service_is_not_also_reachable(path, config)?;
    a_reachable_service_says_on_which_port(path, config)?;
    services_reach_declared_networks(path, config)?;
    containers::validate(path, config)?;
    tests::validate(path, config)?;
    postgres::validate(path, config)?;
    exposure::validate(path, config)?;
    // After the networks a service names are known to be this machine's and
    // not the public one, which sites are told apart by.
    sites::validate(path, config)?;
    ports::validate(path, config)?;
    kiosk::validate(path, config)?;
    // After what a service is, because a state that an isolated service
    // could not have anyway is that service's contradiction first.
    state::validate(path, config)?;

    artefacts_are_asked_for_once(path, config)?;
    a_network_booted_system_has_no_installer(path, config)?;
    a_vm_is_sized_by_its_image(path, config)?;
    vault::validate(path, config)?;
    // After the vault, so that what the block refers to is held to the
    // vault's rules before the block is refused as not built.
    dyndns::validate(path, config)?;

    // Last, because it is the one a file gets to only after everything else
    // about it holds: a configuration whose networks contradict each other has
    // a more useful thing to be told first.
    a_machine_that_serves_dns_says_where_it_asks(path, config)?;
    nothing_asks_upstream_when_nothing_serves_dns(path, config)?;
    resolvers_are_two_different_machines(path, config)?;
    a_resolver_is_not_this_machine(path, config)?;
    Ok(())
}

// --- networks ----------------------------------------------------------

/// A machine that serves a network answers for the names on it and has to ask
/// somebody about everything else.
///
/// That somebody is the operator's decision — their network, their contract —
/// so it is a field rather than something this project picks. A served network
/// with nothing behind it is a network whose clients are told to use a
/// resolver that answers only for the names it already knows.
fn a_machine_that_serves_dns_says_where_it_asks(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let Some(serves) = config
        .networks
        .iter()
        .find(|network| network.role.value == Role::Provider)
    else {
        return Ok(());
    };
    if config.dns.is_some() {
        return Ok(());
    }

    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is a network this machine serves, and nothing says where it asks about \
             names it does not serve",
            serves.name.value
        ),
        primary: Anchor {
            location: location(&serves.role),
            field: "networks.role".to_owned(),
            note: "this machine answers DNS on this network".to_owned(),
        },
        related: vec![Anchor {
            location: location(&serves.name),
            field: "networks.name".to_owned(),
            note: "and its clients are told to ask it".to_owned(),
        }],
        remedy: format!(
            "add a `dns` block with {RESILIENT} `upstream` resolvers. Which ones is your \
             decision rather than this tool's: it is your network and your contract"
        ),
    }
    .at())
}

/// And a machine that serves nothing has nothing to forward.
///
/// §11b: a field that does nothing is a field somebody will believe in.
fn nothing_asks_upstream_when_nothing_serves_dns(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let Some(block) = &config.dns else {
        return Ok(());
    };
    if config
        .networks
        .iter()
        .any(|network| network.role.value == Role::Provider)
    {
        return Ok(());
    }

    // The first resolver -- level one refuses a block with fewer than two --
    // and the block itself should that ever change, rather than a panic.
    let at = block
        .value
        .upstream
        .first()
        .map_or_else(|| location(block), location);
    Err(Contradiction {
        path: path.to_owned(),
        problem: "resolvers are declared and nothing on this machine serves DNS".to_owned(),
        primary: Anchor {
            location: at,
            field: "dns.upstream".to_owned(),
            note: "these are asked by a resolver this machine does not run".to_owned(),
        },
        related: Vec::new(),
        remedy: "a machine that only joins networks is told where to ask by whoever runs them. \
                 Give a network `role: provider`, or take the block out"
            .to_owned(),
    }
    .at())
}

/// Two resolvers, and two *different* ones.
///
/// The same address twice is a list of length two and a single point of
/// failure, which is the one thing asking for two was about.
fn resolvers_are_two_different_machines(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(dns) = config.dns.as_ref().map(|dns| &dns.value) else {
        return Ok(());
    };

    for (index, resolver) in dns.upstream.iter().enumerate() {
        let Some(again) = dns.upstream[index + 1..]
            .iter()
            .find(|other| other.value == resolver.value)
        else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("{:?} is named twice", resolver.value),
            primary: Anchor {
                location: location(again),
                field: "dns.upstream".to_owned(),
                note: "the same resolver again".to_owned(),
            },
            related: vec![Anchor {
                location: location(resolver),
                field: "dns.upstream".to_owned(),
                note: "already named here".to_owned(),
            }],
            remedy: "two entries pointing at one machine is a list of length two and a single \
                     point of failure, which is the thing two resolvers are for"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// An upstream resolver is another machine.
///
/// The loopback address is refused where the address is read; this machine's
/// own address on one of its networks, and that network's broadcast address,
/// can only be seen beside the networks. Forwarding to either is the loop the
/// loopback refusal is about: every query waits for itself and times out.
///
/// A /31 has no broadcast address: its other address is the one machine at
/// the far end of the link (RFC 3021), often the very resolver to ask.
fn a_resolver_is_not_this_machine(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(dns) = config.dns.as_ref().map(|dns| &dns.value) else {
        return Ok(());
    };
    let own = config.networks.iter().filter_map(|network| {
        let (octets, prefix) = networks::parse_cidr(&network.address.value)?;
        let address = u32::from_be_bytes(octets);
        let broadcast = (prefix <= 30).then(|| address | !networks::mask(prefix));
        Some((network, address, broadcast))
    });
    for (network, address, broadcast) in own {
        let found = dns.upstream.iter().find_map(|resolver| {
            let asked = u32::from_be_bytes(networks::parse_octets(&resolver.value)?);
            let what = if asked == address {
                "this machine's own address there"
            } else if Some(asked) == broadcast {
                "that network's broadcast address"
            } else {
                return None;
            };
            Some((resolver, what))
        });
        let Some((resolver, what)) = found else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} is {what}, on network {:?}",
                resolver.value, network.name.value
            ),
            primary: Anchor {
                location: location(resolver),
                field: "dns.upstream".to_owned(),
                note: "asked about every name this machine does not know".to_owned(),
            },
            related: vec![Anchor {
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: "this machine, and the network it is on".to_owned(),
            }],
            remedy: "a machine that forwards to itself answers nothing; name the resolvers the \
                     queries should actually reach"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

// --- ssh ---------------------------------------------------------------

/// A service cannot answer on a network the file never describes.
fn ssh_reaches_declared_networks(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(ssh) = &config.ssh else {
        return Ok(());
    };
    for wanted in &ssh.reachable_from.value {
        if config.networks.iter().any(|n| n.name.value == wanted.value) {
            continue;
        }
        let known: Vec<&str> = config
            .networks
            .iter()
            .map(|n| n.name.value.as_str())
            .collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh answers on a network called {:?}, which is not declared",
                wanted.value
            ),
            primary: Anchor {
                location: location(wanted),
                field: "ssh.reachable_from".to_owned(),
                note: format!("names {:?}", wanted.value),
            },
            related: Vec::new(),
            remedy: if known.is_empty() {
                "no networks are declared at all; add one under `networks`".to_owned()
            } else {
                format!("the declared networks are: {}", known.join(", "))
            },
        }
        .at());
    }
    Ok(())
}

/// A service does not reach outward because a network happened to be named.
///
/// `reachable_from` answers one question: which of *our* networks reach this
/// service. Whether anything outside reaches it at all is a different question,
/// and one the file answers in one place for the whole machine rather than
/// service by service — that is what keeps "reachable from the internet" from
/// being assembled by hand out of parts that each look harmless.
///
/// That setting is `exposure` (Q-018, Q-132), which names apps, containers and
/// pods and not SSH: naming the public network here is refused rather than
/// quietly honoured. Silently opening a port outward because a list contains a
/// name is exactly the side effect the file is meant to make impossible.
fn ssh_is_not_reachable_from_outside(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(ssh) = &config.ssh else {
        return Ok(());
    };
    for wanted in &ssh.reachable_from.value {
        let Some(public) = config
            .networks
            .iter()
            .filter(|n| n.name.value == wanted.value)
            .find_map(|n| n.marked_public())
        else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh answers on {:?}, which is the network the public address comes from",
                wanted.value
            ),
            primary: Anchor {
                location: location(wanted),
                field: "ssh.reachable_from".to_owned(),
                note: format!("makes ssh reachable from {:?}", wanted.value),
            },
            related: vec![Anchor {
                location: location(public),
                field: "networks.public".to_owned(),
                note: "this network faces outward".to_owned(),
            }],
            remedy: "name the inward networks the service answers on. Reaching it from \
                     outside is a decision about the whole machine, not one a service list \
                     makes on the side"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

// --- identity ----------------------------------------------------------

/// Two ways to spell the fully qualified name, disagreeing.
///
/// `hostname: gw` plus `domain: example.com` gives `gw.example.com` and there
/// is one answer. `hostname: gw.other.test` plus a domain gives two, and
/// whichever one wins, the file says the other. Level one accepts dots in a
/// hostname because a machine with no `domain` may legitimately carry its full
/// name there; it is the pair that is wrong.
fn the_hostname_does_not_argue_with_the_domain(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let (Some(system), Some(domain)) = (&config.system, &config.domain) else {
        return Ok(());
    };
    let Some(hostname) = &system.hostname else {
        return Ok(());
    };
    let Some((label, rest)) = hostname.value.split_once('.') else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "the hostname carries a domain of its own, and so does `domain`".to_owned(),
        primary: Anchor {
            location: location(hostname),
            field: "system.hostname".to_owned(),
            note: format!("says the machine is under {rest:?}"),
        },
        related: vec![Anchor {
            location: location(domain),
            field: "domain".to_owned(),
            note: format!("says it is under {:?}", domain.value),
        }],
        remedy: format!(
            "the fully qualified name is the hostname below the domain. Write `hostname: \
             {label}` and let `domain` say the rest"
        ),
    }
    .at())
}

// --- services ----------------------------------------------------------

/// Two services under one name are two units with one file name.
fn services_are_named_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: Vec<&crate::schema::App> = Vec::with_capacity(config.apps.len());
    for service in &config.apps {
        if let Some(first) = seen
            .iter()
            .find(|candidate| candidate.name.value == service.name.value)
        {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two services are called {:?}", service.name.value),
                primary: Anchor {
                    location: location(&service.name),
                    field: "apps.name".to_owned(),
                    note: "the second".to_owned(),
                },
                related: vec![Anchor {
                    location: location(&first.name),
                    field: "apps.name".to_owned(),
                    note: "the first".to_owned(),
                }],
                remedy: "a name becomes a unit file, so the second would overwrite the first \
                         and the machine would run one of them"
                    .to_owned(),
            }
            .at());
        }
        seen.push(service);
    }
    Ok(())
}

/// A service user is not a person, and neither half of that is a default.
///
/// The marker decides six things at once (§12b), and two of the fields a person
/// has contradict it outright: a shell and a set of keys are both ways in, and a
/// service user has none. Refused rather than ignored, because a key nobody ever
/// uses is a key nobody notices either.
fn a_service_user_is_not_a_person(path: &str, config: &Config) -> Result<(), ConfigError> {
    for user in config.users.iter().filter(|user| user.is_a_service()) {
        if let Some(shell) = &user.shell {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} is a service user and declares a login shell",
                    user.name.value
                ),
                primary: Anchor {
                    location: location(&user.service),
                    field: "users.service".to_owned(),
                    note: "a service user has no shell at all".to_owned(),
                },
                related: vec![Anchor {
                    location: location(shell),
                    field: "users.shell".to_owned(),
                    note: "and this asks for one".to_owned(),
                }],
                remedy: "take the shell out, or take the marker out -- a service that needs a \
                         shell is a service somebody logs in as, which is a different thing"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// A service user with a key on it is a way in nobody declared.
fn a_service_user_has_no_way_in(path: &str, config: &Config) -> Result<(), ConfigError> {
    for user in config.users.iter().filter(|user| user.is_a_service()) {
        if let Some(key) = user.ssh_keys.first() {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} is a service user and has a key that would let somebody log in as it",
                    user.name.value
                ),
                primary: Anchor {
                    location: location(&user.service),
                    field: "users.service".to_owned(),
                    note: "a service user is not an account anybody logs into".to_owned(),
                },
                related: vec![Anchor {
                    location: location(key),
                    field: "users.ssh_keys".to_owned(),
                    note: "and this is a way in".to_owned(),
                }],
                remedy: "a person who needs to reach what this service owns gets their own \
                         account and joins its group"
                    .to_owned(),
            }
            .at());
        }

        // And the other way round: access granted to it in the `ssh` block.
        let granted = config
            .ssh
            .as_ref()
            .and_then(|ssh| {
                ssh.users
                    .value
                    .iter()
                    .find(|granted| granted.name.value == user.name.value)
            })
            .map(|granted| &granted.name);
        if let Some(granted) = granted {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} is a service user and is granted SSH access",
                    user.name.value
                ),
                primary: Anchor {
                    location: location(&user.service),
                    field: "users.service".to_owned(),
                    note: "a service user has no shell and no keys".to_owned(),
                },
                related: vec![Anchor {
                    location: location(granted),
                    field: "ssh.users.name".to_owned(),
                    note: "and this lets it in".to_owned(),
                }],
                remedy: "grant the person who administers the service, not the account the \
                         service runs as"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// A service names the account it runs as, and that account is a service user.
///
/// §12b: a service never runs as a person's account. And a name nothing
/// declares is a service that would not start at all, which is worth saying now
/// rather than at the first boot.
fn a_service_runs_as_a_service_user(path: &str, config: &Config) -> Result<(), ConfigError> {
    for service in &config.apps {
        let Some(named) = &service.user else {
            continue;
        };
        let Some(account) = config
            .users
            .iter()
            .find(|user| user.name.value == named.value)
        else {
            let declared: Vec<&str> = config
                .users
                .iter()
                .filter(|user| user.is_a_service())
                .map(|user| user.name.value.as_str())
                .collect();
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "the service {:?} runs as {:?}, which no account declares",
                    service.name.value, named.value
                ),
                primary: Anchor {
                    location: location(named),
                    field: "apps.user".to_owned(),
                    note: "this is a reference, never a declaration (§11c)".to_owned(),
                },
                related: Vec::new(),
                remedy: if declared.is_empty() {
                    "declare it under `users` with `service: true`, which is where accounts \
                     come into being"
                        .to_owned()
                } else {
                    format!(
                        "the service users declared are: {}. Or declare this one under \
                         `users` with `service: true`",
                        declared.join(", ")
                    )
                },
            }
            .at());
        };

        if !account.is_a_service() {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "the service {:?} runs as {:?}, which is a person's account",
                    service.name.value, named.value
                ),
                primary: Anchor {
                    location: location(named),
                    field: "apps.user".to_owned(),
                    note: "a service never runs as a person's account (§12b)".to_owned(),
                },
                related: vec![Anchor {
                    location: location(&account.name),
                    field: "users.name".to_owned(),
                    note: "this account is somebody's".to_owned(),
                }],
                remedy: "mark it `service: true` if it exists for the service, or declare a \
                         service user of its own -- an account that is both is an account \
                         whose files somebody can read by logging in"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// `isolated` is one switch over several things, so it contradicts each of
/// them rather than quietly winning.
fn an_isolated_service_is_not_also_reachable(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    for service in &config.apps {
        if !service.isolated.value {
            continue;
        }
        let conflict = if let Some(port) = &service.port {
            Some((location(port), "apps.port", "a port to listen on"))
        } else if let Some(network) = service.reachable_from.first() {
            Some((
                location(network),
                "apps.reachable_from",
                "a network that may reach it",
            ))
        } else if let Some(subvolume) = &service.subvolume {
            Some((
                location(subvolume),
                "apps.subvolume",
                "somewhere to keep its state",
            ))
        } else {
            service
                .keeps_state()
                .map(|state| (location(state), "apps.state", "somewhere to write"))
        };

        let Some((at, field, what)) = conflict else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} is isolated and also asks for {what}",
                service.name.value
            ),
            primary: Anchor {
                location: at,
                field: field.to_owned(),
                note: what.to_owned(),
            },
            related: vec![Anchor {
                location: location(&service.isolated),
                field: "apps.isolated".to_owned(),
                note: "which says it has none of those".to_owned(),
            }],
            remedy: "isolated means cut off from the network and keeping nothing between \
                     boots. A service that needs one of those is not isolated, and saying \
                     both leaves the machine to pick"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Something reachable has to say where.
fn a_reachable_service_says_on_which_port(path: &str, config: &Config) -> Result<(), ConfigError> {
    for service in config.served() {
        let Some(network) = service.reachable_from.first() else {
            continue;
        };
        if service.port.is_some() {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} may be reached and does not say on which port",
                service.name.value
            ),
            primary: Anchor {
                location: location(network),
                field: service.field("reachable_from"),
                note: format!("names {:?}, and no `port` is written", network.value),
            },
            // The other half is the absent `port`, which has no line.
            related: Vec::new(),
            remedy: "the firewall opens a port, not a service. Without one there is nothing \
                     to open and nothing to check afterwards"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A service answers on networks the file describes, and never outward.
fn services_reach_declared_networks(path: &str, config: &Config) -> Result<(), ConfigError> {
    for service in config.served() {
        for wanted in service.reachable_from {
            let found = config
                .networks
                .iter()
                .find(|network| network.name.value == wanted.value);

            let Some(network) = found else {
                let known: Vec<&str> = config
                    .networks
                    .iter()
                    .map(|n| n.name.value.as_str())
                    .collect();
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{:?} answers on a network called {:?}, which is not declared",
                        service.name.value, wanted.value
                    ),
                    primary: Anchor {
                        location: location(wanted),
                        field: service.field("reachable_from"),
                        note: format!("names {:?}", wanted.value),
                    },
                    related: Vec::new(),
                    remedy: if known.is_empty() {
                        "no networks are declared at all; add one under `networks`".to_owned()
                    } else {
                        format!("the declared networks are: {}", known.join(", "))
                    },
                }
                .at());
            };

            if let Some(public) = network.marked_public() {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{:?} answers on {:?}, which is the network the public address comes from",
                        service.name.value, wanted.value
                    ),
                    primary: Anchor {
                        location: location(wanted),
                        field: service.field("reachable_from"),
                        note: "makes it reachable from outside".to_owned(),
                    },
                    related: vec![Anchor {
                        location: location(public),
                        field: "networks.public".to_owned(),
                        note: "this network faces outward".to_owned(),
                    }],
                    remedy: "name the inward networks the service answers on. Reaching it \
                             from outside is a decision about the whole machine, not one a \
                             service list makes on the side"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}

/// One granted SSH user, paired with the account it refers to.
type Granted<'a> = (&'a crate::schema::SshUser, &'a crate::schema::User);

/// Pair every granted SSH user with its account, rejecting access granted to an
/// account nobody creates.
fn resolve_granted_accounts<'a>(
    path: &str,
    config: &'a Config,
) -> Result<Vec<Granted<'a>>, ConfigError> {
    let Some(ssh) = &config.ssh else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::with_capacity(ssh.users.value.len());
    for granted in &ssh.users.value {
        // Root is every image's, with no entry under `users` to declare a key
        // on: it logs in by the key the build makes it alone (Q-178).
        if granted.name.value == "root" {
            if granted.keys.value != KeySource::Generate {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: "root may log in with declared keys, and root has no entry under \
                              `users` to declare one on"
                        .to_owned(),
                    primary: Anchor {
                        location: location(&granted.keys),
                        field: "ssh.users.keys".to_owned(),
                        note: "declared: use the keys written on the account".to_owned(),
                    },
                    related: Vec::new(),
                    remedy: "`keys: generate`: the build makes root a pair, and its private half \
                             is kept in the keys directory beside the configuration, never in the \
                             image"
                        .to_owned(),
                }
                .at());
            }
            continue;
        }
        if let Some(account) = config
            .users
            .iter()
            .find(|u| u.name.value == granted.name.value)
        {
            pairs.push((granted, account));
            continue;
        }
        let known: Vec<&str> = config.users.iter().map(|u| u.name.value.as_str()).collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh grants access to {:?}, which no account creates",
                granted.name.value
            ),
            primary: Anchor {
                location: location(&granted.name),
                field: "ssh.users.name".to_owned(),
                note: format!("grants access to {:?}", granted.name.value),
            },
            related: Vec::new(),
            remedy: if known.is_empty() {
                "no accounts are declared at all; add one under `users`".to_owned()
            } else {
                format!("the declared accounts are: {}", known.join(", "))
            },
        }
        .at());
    }
    Ok(pairs)
}

/// `keys: declared` with nothing declared: the account is allowed in and has
/// nothing to get in with.
fn declared_key_sources_have_keys(path: &str, granted: &[Granted]) -> Result<(), ConfigError> {
    for (granted, account) in granted {
        if granted.keys.value != KeySource::Declared {
            continue;
        }
        if account.ssh_keys.is_empty() {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} may log in with declared keys, and declares none",
                    granted.name.value
                ),
                primary: Anchor {
                    location: location(&granted.keys),
                    field: "ssh.users.keys".to_owned(),
                    note: "declared: use the keys written on the account".to_owned(),
                },
                related: vec![Anchor {
                    location: location(&account.name),
                    field: "users.name".to_owned(),
                    note: "this account has no ssh_keys".to_owned(),
                }],
                remedy: "add the public key under the account's ssh_keys, or set \
                         `keys: generate` to have a pair made at build time"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// `keys: generate` alongside declared keys: the file says the key material
/// comes from two places, and nothing decides between them.
fn generated_key_sources_have_no_keys(path: &str, granted: &[Granted]) -> Result<(), ConfigError> {
    for (granted, account) in granted {
        if granted.keys.value != KeySource::Generate {
            continue;
        }
        let Some(first_key) = account.ssh_keys.first() else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} has a key generated and a key declared",
                granted.name.value
            ),
            primary: Anchor {
                location: location(&granted.keys),
                field: "ssh.users.keys".to_owned(),
                note: "generate: a pair is made at build time".to_owned(),
            },
            related: vec![Anchor {
                location: location(first_key),
                field: "users.ssh_keys".to_owned(),
                note: "and a public key is declared here".to_owned(),
            }],
            remedy: "pick one: `declared` uses the key above, `generate` replaces it. Both \
                     together would leave two ways in, only one of which the file describes"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Keys on an account that nothing serves. Harmless in effect and misleading in
/// intent: the file looks like it grants access and does not.
///
/// Not about a service user: serving its keys is refused too, so the remedy
/// here would lead into the next refusal. [`a_service_user_has_no_way_in`]
/// says what is wrong with them.
fn keys_are_served_by_something(path: &str, config: &Config) -> Result<(), ConfigError> {
    for account in config.users.iter().filter(|user| !user.is_a_service()) {
        let Some(first_key) = account.ssh_keys.first() else {
            continue;
        };
        let granted = config.ssh.as_ref().is_some_and(|ssh| {
            ssh.users
                .value
                .iter()
                .any(|u| u.name.value == account.name.value)
        });
        if granted {
            continue;
        }
        let (note, remedy) = if config.ssh.is_none() {
            (
                "and no ssh block exists, so nothing serves them".to_owned(),
                "add an `ssh` block naming this account, or remove the keys: as written, the \
                 file looks like it grants access and does not"
                    .to_owned(),
            )
        } else {
            (
                "and the ssh block does not name this account".to_owned(),
                "add the account to `ssh.users`, or remove the keys".to_owned(),
            )
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} declares SSH keys that nothing serves",
                account.name.value
            ),
            primary: Anchor {
                location: location(first_key),
                field: "users.ssh_keys".to_owned(),
                note: "a key is declared here".to_owned(),
            },
            related: vec![Anchor {
                location: location(&account.name),
                field: "users.name".to_owned(),
                note,
            }],
            remedy,
        }
        .at());
    }
    Ok(())
}

// --- storage -----------------------------------------------------------

/// Every subvolume that is mounted, with where -- its own `mount`, or the
/// state directory of the service that names it -- flattened, because most of
/// the storage contradictions are between pools rather than inside one.
fn mounted(config: &Config) -> Vec<Mounted<'_>> {
    config
        .storage
        .as_ref()
        .map(|storage| storage.mounted(&config.apps))
        .unwrap_or_default()
}

/// Two pools under one name: the label is how the installer and the settings
/// file refer to a pool, and two filesystems cannot share one.
fn pools_are_named_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for pool in config.storage.iter().flat_map(|s| &s.pools) {
        let name = pool.name.value.as_str();
        let here = location(&pool.name);
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two pools are both called {name:?}"),
                primary: Anchor {
                    location: here,
                    field: "storage.pools.name".to_owned(),
                    note: format!("declares {name:?}"),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "storage.pools.name".to_owned(),
                    note: format!("already declared {name:?}"),
                }],
                remedy: "the name becomes the filesystem label, and two filesystems cannot \
                         carry the same one"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(name, here);
    }
    Ok(())
}

/// The canonical level-two case. btrfs can detect a checksum error on one disk
/// and it cannot repair it: repair needs a second good copy. Integrity
/// enforcement against a single disk is therefore a request the hardware
/// cannot satisfy, and it is worth refusing rather than silently downgrading.
fn integrity_has_something_to_heal_from(path: &str, config: &Config) -> Result<(), ConfigError> {
    for pool in config.storage.iter().flat_map(|s| &s.pools) {
        if !pool.enforce_integrity.value || pool.disks.value >= 2 {
            continue;
        }
        let declared = pool.enforce_integrity.defined.line() > 0;
        // A second disk is no remedy on a virtual machine, which refuses it:
        // two copies on one virtual disk fail together.
        let remedy = if config.target_or_default() == Target::Vm {
            "a pool on a virtual machine is one partition on one virtual disk, where a second \
             copy would fail together with the first. Set enforce_integrity: false, to say in \
             the file that errors will be found and not fixed"
        } else if declared {
            "give the pool two disks, or accept detection without repair by setting \
             enforce_integrity: false"
        } else {
            "integrity enforcement is on by default, because detection without repair is not \
             integrity. Give the pool two disks, or set enforce_integrity: false to say in the \
             file that errors will be found and not fixed"
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "pool {:?} must repair checksum errors and has one disk to do it from",
                pool.name.value
            ),
            primary: Anchor {
                location: location(&pool.disks),
                field: "storage.pools.disks".to_owned(),
                note: "one disk: an error can be detected and not repaired".to_owned(),
            },
            related: if declared {
                vec![Anchor {
                    location: location(&pool.enforce_integrity),
                    field: "storage.pools.enforce_integrity".to_owned(),
                    note: "integrity enforcement is on".to_owned(),
                }]
            } else {
                Vec::new()
            },
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Two subvolumes of one pool under one name are one subvolume.
fn subvolumes_are_named_once_per_pool(path: &str, config: &Config) -> Result<(), ConfigError> {
    for pool in config.storage.iter().flat_map(|s| &s.pools) {
        let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
        for subvolume in &pool.subvolumes {
            let name = subvolume.name.value.as_str();
            if let Some(there) = seen.get(name) {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "pool {:?} declares two subvolumes called {name:?}",
                        pool.name.value
                    ),
                    primary: Anchor {
                        location: location(&subvolume.name),
                        field: "storage.pools.subvolumes.name".to_owned(),
                        note: format!("declares {name:?}"),
                    },
                    related: vec![Anchor {
                        location: *there,
                        field: "storage.pools.subvolumes.name".to_owned(),
                        note: "already declared here".to_owned(),
                    }],
                    remedy: "within a pool the name identifies the subvolume, so these are one \
                             subvolume asked to be in two places"
                        .to_owned(),
                }
                .at());
            }
            seen.insert(name, location(&subvolume.name));
        }
    }
    Ok(())
}

/// One path, two subvolumes: whichever mounts second hides the first, and
/// which that is depends on ordering the file does not express.
fn mount_points_are_not_shared(path: &str, config: &Config) -> Result<(), ConfigError> {
    let all = mounted(config);
    let mut seen: BTreeMap<&str, &Mounted<'_>> = BTreeMap::new();
    for one in &all {
        let mount = one.path.as_str();
        if let Some(other) = seen.get(mount) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two subvolumes are both mounted at {mount}"),
                primary: Anchor {
                    location: one.said,
                    field: one.field.to_owned(),
                    note: format!("from pool {:?}", one.pool.name.value),
                },
                related: vec![Anchor {
                    location: other.said,
                    field: other.field.to_owned(),
                    note: format!("from pool {:?}", other.pool.name.value),
                }],
                remedy: "whichever mounts second hides the first, and the file does not say \
                         which that is"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(mount, one);
    }
    Ok(())
}

/// A mount point inside another pool's mount point. Legitimate within one pool,
/// because the pool mounts or does not as a unit. Across pools it means the
/// inner data disappears whenever the outer pool is missing or degraded, and
/// nothing reports that -- the directory is simply empty.
fn mount_points_do_not_cross_pools(path: &str, config: &Config) -> Result<(), ConfigError> {
    let all = mounted(config);
    for one in &all {
        for other in &all {
            if std::ptr::eq(one.pool, other.pool) {
                continue;
            }
            let inner = one.path.as_str();
            let outer = other.path.as_str();
            let nested = outer != "/" && inner.starts_with(&format!("{outer}/"));
            if !nested {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{inner} is inside {outer}, and they are on different pools"),
                primary: Anchor {
                    location: one.said,
                    field: one.field.to_owned(),
                    note: format!("{inner}, from pool {:?}", one.pool.name.value),
                },
                related: vec![Anchor {
                    location: other.said,
                    field: other.field.to_owned(),
                    note: format!("{outer}, from pool {:?}", other.pool.name.value),
                }],
                remedy: "if the outer pool is missing, the inner mount point is an empty \
                         directory and nothing says so. Put both on one pool, or move the \
                         inner one out from under the outer"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// Data mounted over a path the image owns. The root filesystem is a read-only
/// squashfs in RAM; mounting a subvolume at /usr hides the system that is
/// running from it.
fn mount_points_do_not_hide_the_system(path: &str, config: &Config) -> Result<(), ConfigError> {
    for one in mounted(config) {
        let mount = one.path.as_str();
        let Some((system, itself)) = hides_the_system(mount) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("pool {:?} mounts data over {mount}", one.pool.name.value),
            primary: Anchor {
                location: one.said,
                field: one.field.to_owned(),
                note: if itself {
                    format!("{mount} belongs to the image")
                } else {
                    format!("{mount} is inside {system}, which belongs to the image")
                },
            },
            related: Vec::new(),
            remedy: "the root filesystem is a read-only squashfs in RAM and the image owns \
                     these paths; mounting over one hides the running system. Persistent data \
                     belongs in a directory of its own under /srv, /var/lib or /home"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A pool with no subvolumes is formatted, assigned a disk, and never mounted.
fn pools_are_mounted_somewhere(path: &str, config: &Config) -> Result<(), ConfigError> {
    for pool in config.storage.iter().flat_map(|s| &s.pools) {
        if !pool.subvolumes.is_empty() {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("pool {:?} is never mounted", pool.name.value),
            primary: Anchor {
                location: location(&pool.name),
                field: "storage.pools.name".to_owned(),
                note: "declares a pool with no subvolumes".to_owned(),
            },
            related: Vec::new(),
            remedy: "the installer would claim disks for this pool and nothing would ever use \
                     it. Add a subvolume with a mount point, or remove the pool"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A size for the journal on a machine that keeps it in memory: there it is
/// 64 MiB at most, and that is not a field (Q-136).
fn the_journal_is_sized_where_it_is_kept(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(size) = config
        .journal
        .as_ref()
        .and_then(|journal| journal.value.size.as_ref())
    else {
        return Ok(());
    };
    if config.journal_pool().is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "the journal is given a size on a machine with no pool".to_owned(),
        primary: Anchor {
            location: location(size),
            field: "journal.size".to_owned(),
            note: "says how much of a pool the journal may take".to_owned(),
        },
        related: Vec::new(),
        remedy: "without a pool the journal is kept in memory for the boot, at most 64 MiB, \
                 which is not a field: memory is the machine's. Take `size` out, or give the \
                 machine a pool in `storage`"
            .to_owned(),
    }
    .at())
}

// --- files -------------------------------------------------------------

/// Two copies to one destination: the second wins, and the file does not say
/// which is second.
fn files_do_not_overwrite_each_other(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for file in &config.files {
        let to = file.to.value.as_str();
        if let Some(there) = seen.get(to) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two files are copied to {to}"),
                primary: Anchor {
                    location: location(&file.to),
                    field: "files.to".to_owned(),
                    note: format!("from {}", file.from.value),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "files.to".to_owned(),
                    note: "already written here".to_owned(),
                }],
                remedy: "whichever is copied second wins, and the file does not express an \
                         order"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(to, location(&file.to));
    }
    Ok(())
}

/// A file written into the image under a path that a subvolume is mounted at.
/// The copy succeeds, the mount covers it, and the file is there in the image
/// and absent on the running system.
fn files_are_not_hidden_by_a_mount(path: &str, config: &Config) -> Result<(), ConfigError> {
    for file in &config.files {
        let to = file.to.value.as_str();
        for one in mounted(config) {
            let mount = one.path.as_str();
            let covered = to == mount || to.starts_with(&format!("{mount}/"));
            if !covered {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{to} is written into the image and then covered by a mount"),
                primary: Anchor {
                    location: location(&file.to),
                    field: "files.to".to_owned(),
                    note: format!("copied from {}", file.from.value),
                },
                related: vec![Anchor {
                    location: one.said,
                    field: one.field.to_owned(),
                    note: format!("{mount} is mounted from pool {:?}", one.pool.name.value),
                }],
                remedy: "the copy would succeed and the running system would never see it. \
                         Put the file outside the mount point, or create it at first boot on \
                         the mounted filesystem"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// A copy to a path the build generates from another block. Both are valid,
/// and which one ends up on disk depends on the order the builder happens to
/// run them in.
fn files_do_not_fight_a_generated_file(path: &str, config: &Config) -> Result<(), ConfigError> {
    for file in &config.files {
        let to = file.to.value.as_str();
        let Some((owner_field, owner_line)) = generated_by(config, to) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("{to} is both copied in and generated from {owner_field}"),
            primary: Anchor {
                location: location(&file.to),
                field: "files.to".to_owned(),
                note: format!("copied from {}", file.from.value),
            },
            related: match owner_line {
                Some(line) => vec![Anchor {
                    location: Location { line, column: 1 },
                    field: owner_field.to_owned(),
                    note: "generates the same path".to_owned(),
                }],
                None => Vec::new(),
            },
            remedy: if file.replaces_atomos() {
                // The field says the copy means it, and it still may not: it is
                // for a file atomos writes of its own accord, not one this file
                // describes somewhere else (Q-099).
                format!(
                    "`replaces_atomos` is for a file atomos writes of its own accord, and this \
                     one is what {owner_field} says: two answers in one file. Remove the copy \
                     and let {owner_field} describe it, or remove {owner_field}"
                )
            } else {
                format!(
                    "which one survives depends on the order the builder runs them in. Remove \
                     the copy and let {owner_field} describe it, or remove {owner_field}"
                )
            },
        }
        .at());
    }
    Ok(())
}

/// A copy that says it replaces a file atomos writes may replace one atomos
/// writes of its own accord -- not one another block of the configuration
/// describes (Q-099).
///
/// Which files a block describes is what its claims say: every field is a
/// claim about the machine (§7), and a claim about a file's contents or shape
/// names the file. A copy over one would be a second answer in that file, and
/// replacing it would leave the first block's claim checking a file the
/// configuration chose to replace.
fn a_copy_replaces_only_what_no_block_describes(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let replacing: Vec<&crate::schema::FileCopy> = config
        .files
        .iter()
        .filter(|file| file.replaces_atomos())
        .collect();
    if replacing.is_empty() {
        return Ok(());
    }
    let claims = crate::expectations::derive(config);
    for file in replacing {
        let to = file.to.value.as_str();
        let Some(claim) = claims.iter().find(|claim| {
            !claim.origin.field.starts_with("files") && claim.check.file() == Some(to)
        }) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{to} is replaced by a copy and described by {}",
                claim.origin.field
            ),
            primary: Anchor {
                location: location(&file.to),
                field: "files.to".to_owned(),
                note: format!("replaced by {}, as `replaces_atomos` says", file.from.value),
            },
            related: claim
                .origin
                .line
                .map(|line| Anchor {
                    location: Location { line, column: 1 },
                    field: claim.origin.field.clone(),
                    note: format!("says what is in it, which {} checks", claim.id),
                })
                .into_iter()
                .collect(),
            remedy: format!(
                "`replaces_atomos` is for a file atomos writes of its own accord, and this one \
                 is what {} says: two answers in one file. Remove the copy, or say it there",
                claim.origin.field
            ),
        }
        .at());
    }
    Ok(())
}

/// Which block, if any, already writes this path.
fn generated_by(config: &Config, path: &str) -> Option<(&'static str, Option<u64>)> {
    let system = config.system.as_ref();
    let line = |s: Option<&serde_saphyr::Spanned<String>>| s.map(|v| v.defined.line());

    match path {
        "/etc/hostname" => Some((
            "system.hostname",
            line(system.and_then(|s| s.hostname.as_ref())),
        )),
        "/etc/localtime" => Some((
            "system.timezone",
            line(system.and_then(|s| s.timezone.as_ref())),
        )),
        "/etc/default/keyboard" => Some((
            "system.keyboard",
            line(system.and_then(|s| s.keyboard.as_ref())),
        )),
        "/etc/locale.conf" => Some((
            "system.locale",
            line(system.and_then(|s| s.locale.as_ref())),
        )),
        "/etc/hosts" => Some((
            "system.hostname",
            line(system.and_then(|s| s.hostname.as_ref())),
        )),
        "/etc/vconsole.conf" => Some((
            "system.keyboard",
            line(system.and_then(|s| s.keyboard.as_ref())),
        )),
        "/usr/lib/os-release" | "/etc/os-release" | "/etc/machine-id" => {
            Some(("name", Some(config.name.defined.line())))
        }
        // What every image has whatever the configuration says. The build
        // refuses any other path two steps both write; these are the ones worth
        // refusing before anything is built. What lives where the hardening
        // does -- sshd's, sysctl's and modprobe's directories -- is refused
        // before this, with the rest of those places (Q-099).
        "/etc/nftables.conf" => Some(("firewall", None)),
        _ => None,
    }
}

/// A copy into a filesystem that is replaced at boot. The build writes it, the
/// kernel mounts over it, and nothing reports the difference.
fn files_land_somewhere_that_persists(path: &str, config: &Config) -> Result<(), ConfigError> {
    const EPHEMERAL: &[&str] = &["/proc", "/sys", "/dev", "/run", "/tmp"];
    for file in &config.files {
        let to = file.to.value.as_str();
        let Some(root) = EPHEMERAL
            .iter()
            .find(|e| to == **e || to.starts_with(&format!("{e}/")))
        else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("{to} is written at build time and replaced at boot"),
            primary: Anchor {
                location: location(&file.to),
                field: "files.to".to_owned(),
                note: format!("{root} is mounted fresh by the kernel on every boot"),
            },
            related: Vec::new(),
            remedy: "the copy would succeed and the running system would never see it. Use a \
                     tmpfiles rule if the file has to exist at runtime"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

// --- firewall ----------------------------------------------------------

// --- delivery ----------------------------------------------------------

/// The same artefact twice. Harmless to build and a sign the reader and the
/// writer disagree about what the list means.
fn artefacts_are_asked_for_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for artefact in &config.outputs {
        let name = artefact.value.as_str();
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{name} is asked for twice"),
                primary: Anchor {
                    location: location(artefact),
                    field: "outputs".to_owned(),
                    note: name.to_owned(),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "outputs".to_owned(),
                    note: "already listed here".to_owned(),
                }],
                remedy: "the list says what to build, not how many times".to_owned(),
            }
            .at());
        }
        seen.insert(name, location(artefact));
    }
    Ok(())
}

/// A system that boots over the network has no installer, and the installer is
/// what assigns disks to pools and what a live medium exists to run. Asking
/// for either alongside `network_boot` describes two different machines.
fn a_network_booted_system_has_no_installer(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let Some(target) = &config.target else {
        return Ok(());
    };
    if target.value != Target::NetworkBoot {
        return Ok(());
    }

    if let Some(live) = config
        .outputs
        .iter()
        .find(|a| a.value == Artefact::LiveInstaller)
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "a network-booted system is asked to ship an installer".to_owned(),
            primary: Anchor {
                location: location(live),
                field: "outputs".to_owned(),
                note: "live_installer: a medium whose purpose is to install to a disk".to_owned(),
            },
            related: vec![Anchor {
                location: location(target),
                field: "target".to_owned(),
                note: "network_boot: this system is never installed".to_owned(),
            }],
            remedy: "pick one. A network-booted system has no installation step for the live \
                     medium to perform"
                .to_owned(),
        }
        .at());
    }

    if let Some(pool) = config.storage.iter().flat_map(|s| &s.pools).next() {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "a network-booted system declares storage pools".to_owned(),
            primary: Anchor {
                location: location(&pool.name),
                field: "storage.pools.name".to_owned(),
                note: format!("pool {:?} needs disks assigned to it", pool.name.value),
            },
            related: vec![Anchor {
                location: location(target),
                field: "target".to_owned(),
                note: "network_boot: there is no installer to assign them".to_owned(),
            }],
            remedy: "disks are bound to pools by the installer and recorded in the settings \
                     file on disk. A machine that boots over the network never runs that \
                     step, so the pools would stay unassigned"
                .to_owned(),
        }
        .at());
    }

    Ok(())
}

/// A virtual machine's disk is made by the build, so its pools are sized at the
/// level of the image; every other target's pools are sized by real disks
/// (Q-070). Everything that would contradict that is refused here.
fn a_vm_is_sized_by_its_image(path: &str, config: &Config) -> Result<(), ConfigError> {
    the_vm_block_belongs_to_a_vm(path, config)?;
    the_outputs_fit_the_target(path, config)?;
    if config.target_or_default() == Target::Vm {
        every_vm_pool_is_one_sized_partition(path, config)?;
        every_vm_pool_is_one_the_build_can_make(path, config)?;
    }
    Ok(())
}

/// The most subvolumes a virtual machine's pool has: what one leaf of each of
/// its trees holds with names as long as a name gets, which is the filesystem
/// the build writes (Q-118).
const VM_SUBVOLUMES: usize = 16;

/// A virtual machine's pool is made by the build (Q-114, Q-118): an empty
/// btrfs filesystem with its subvolumes, and nothing the build cannot make --
/// no encryption, which needs a key the machine is given rather than one the
/// build would have to keep, and no more subvolumes than the filesystem it
/// writes holds.
fn every_vm_pool_is_one_the_build_can_make(path: &str, config: &Config) -> Result<(), ConfigError> {
    for pool in config.storage.iter().flat_map(|storage| &storage.pools) {
        if let Some(encrypted) = pool.encrypted.as_ref().filter(|encrypted| encrypted.value) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: "an encrypted pool on a virtual machine".to_owned(),
                primary: Anchor {
                    location: location(encrypted),
                    field: "storage.pools.encrypted".to_owned(),
                    note: format!("pool {:?}", pool.name.value),
                },
                related: target_anchor(config, "vm: the build makes the pool"),
                remedy: "the build makes a virtual machine's pool, and a key it encrypted one \
                         with would be a key the build keeps: leave `encrypted` out, and let \
                         the hypervisor encrypt the disk"
                    .to_owned(),
            }
            .at());
        }
        // The first pool holds atomos's own beside them: the journal's
        // (Q-136), the runtime vault's where the vault opens at boot
        // (Q-128), and Caddy's where a site is of Let's Encrypt's (Q-202).
        let first = |kept: Option<&crate::schema::Pool>| {
            kept.is_some_and(|first| std::ptr::eq(first, pool))
        };
        let ours: Vec<&str> = [
            first(config.journal_pool()).then_some("the journal's"),
            first(config.runtime_vault_pool()).then_some("the runtime vault's"),
            first(config.sites_pool()).then_some("Caddy's"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let most = VM_SUBVOLUMES - ours.len();
        if pool.subvolumes.len() > most {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: location(&pool.subvolumes[most].name),
                field: "storage.pools.subvolumes".to_owned(),
                problem: "more subvolumes than a virtual machine's pool is made with".to_owned(),
                expected: if ours.is_empty() {
                    format!("at most {VM_SUBVOLUMES}")
                } else {
                    format!(
                        "at most {most}: of the {VM_SUBVOLUMES} the pool is made with, {} {} \
                         atomos's",
                        match ours.split_last() {
                            Some((last, before)) if !before.is_empty() => {
                                format!("{} and {last}", before.join(", "))
                            }
                            _ => ours.join(""),
                        },
                        if ours.len() == 1 { "is" } else { "are" }
                    )
                },
                found: pool.subvolumes.len().to_string(),
                remedy: "the build makes the pool's filesystem with each of its trees in one \
                         block; put the rest in a second pool"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// Where the target was written, for a message about it -- or nothing, when
/// it was not: a default has no line to point at, and the problem says it.
fn target_anchor(config: &Config, note: &str) -> Vec<Anchor> {
    config
        .target
        .as_ref()
        .map(|target| Anchor {
            location: location(target),
            field: "target".to_owned(),
            note: note.to_owned(),
        })
        .into_iter()
        .collect()
}

/// What a problem about the target adds when the file does not name one.
fn unless_written(config: &Config) -> String {
    if config.target.is_some() {
        String::new()
    } else {
        format!(
            " (`target` is not written, so it is {})",
            config.target_or_default().as_str()
        )
    }
}

/// The `vm` block only means something for a virtual machine.
fn the_vm_block_belongs_to_a_vm(path: &str, config: &Config) -> Result<(), ConfigError> {
    let is_vm = config.target_or_default() == Target::Vm;

    // The block only means something for a virtual machine.
    if let Some(vm) = &config.vm
        && !is_vm
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "sizes for a virtual machine's disk, on a machine that is not one{}",
                unless_written(config)
            ),
            primary: Anchor {
                location: location(vm),
                field: "vm".to_owned(),
                note: "how large each pool's partition is on a disk the build makes".to_owned(),
            },
            related: target_anchor(
                config,
                &format!(
                    "{}: a machine whose disks are real, and sized by what is in it",
                    config.target_or_default().as_str()
                ),
            ),
            remedy: "delete the block, or say `target: vm`. A real machine's pools are sized by \
                     the disks the installer finds"
                .to_owned(),
        }
        .at());
    }

    Ok(())
}

/// What each target is built as (Q-085). A virtual machine is built as its
/// disk -- in any of the formats a hypervisor takes, as many as are listed --
/// and has no installer; a machine that is not virtual has no use for a
/// hypervisor's disk. `uki` and `raw` fit every target: the system itself, and
/// a disk any machine boots.
fn the_outputs_fit_the_target(path: &str, config: &Config) -> Result<(), ConfigError> {
    let is_vm = config.target_or_default() == Target::Vm;
    for artefact in &config.outputs {
        let wrong = if is_vm {
            artefact.value == Artefact::LiveInstaller
        } else {
            artefact.value.is_virtual_disk()
        };
        if !wrong {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: if is_vm {
                "a virtual machine asked for an installer".to_owned()
            } else {
                format!(
                    "a virtual machine's disk asked for a machine that is not virtual{}",
                    unless_written(config)
                )
            },
            primary: Anchor {
                location: location(artefact),
                field: "outputs".to_owned(),
                note: artefact.value.as_str().to_owned(),
            },
            related: target_anchor(config, config.target_or_default().as_str()),
            remedy: if is_vm {
                "a virtual machine is built as its disk, which needs no installer: list qcow2, \
                 vmdk, vhd or raw, and uki beside them if the bare file is wanted"
                    .to_owned()
            } else {
                "qcow2, vmdk and vhd are a virtual machine's disks; a real machine is built as a \
                 uki, an installer medium, or raw -- a boot stick. Leave `outputs` out and the \
                 target decides"
                    .to_owned()
            },
        }
        .at());
    }

    // And a virtual machine whose list has no disk in it is one that has
    // nothing to start from: its pools are partitions of that disk.
    if is_vm
        && !config.outputs.is_empty()
        && !config
            .outputs
            .iter()
            .any(|artefact| artefact.value.is_disk())
    {
        let first = &config.outputs[0];
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "a virtual machine asked for no disk".to_owned(),
            primary: Anchor {
                location: location(first),
                field: "outputs".to_owned(),
                note: first.value.as_str().to_owned(),
            },
            related: target_anchor(config, "vm"),
            remedy: "a virtual machine is built as its disk: add qcow2, vmdk, vhd or raw"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// One partition per pool, each with a size, and no size without a pool.
fn every_vm_pool_is_one_sized_partition(path: &str, config: &Config) -> Result<(), ConfigError> {
    let sizes = config.vm.as_ref().map(|vm| &vm.value.pools);
    let pools: Vec<&crate::schema::Pool> = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .collect();

    for pool in &pools {
        // One partition per pool: two "disks" on one virtual disk would be two
        // copies of the data on the same failing hardware.
        if pool.disks.value != 1 {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: "a pool on a virtual machine asks for more than one disk".to_owned(),
                primary: Anchor {
                    location: location(&pool.disks),
                    field: "storage.pools.disks".to_owned(),
                    note: format!("{} disks", pool.disks.value),
                },
                related: target_anchor(config, "vm: one disk, one partition per pool"),
                remedy: "write `disks: 1`, and `enforce_integrity: false` with it: a second \
                         copy on the same virtual disk would fail together with the first"
                    .to_owned(),
            }
            .at());
        }
        if sizes.is_some_and(|sizes| {
            sizes
                .iter()
                .any(|partition| partition.pool.value == pool.name.value)
        }) {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "a pool on a virtual machine has no size".to_owned(),
            primary: Anchor {
                location: location(&pool.name),
                field: "storage.pools.name".to_owned(),
                note: format!("pool {:?} becomes a partition on the disk", pool.name.value),
            },
            related: target_anchor(config, "vm: the build makes the disk, so it needs the size"),
            remedy: format!(
                "add it under `vm.pools`: `- pool: {}` with `size: 8GiB`. The size belongs to \
                 the image, not the pool (Q-070)",
                pool.name.value
            ),
        }
        .at());
    }

    // And a size for a pool nobody declared is a partition for nothing.
    if let Some(sizes) = sizes
        && let Some(partition) = sizes.iter().find(|partition| {
            !pools
                .iter()
                .any(|pool| pool.name.value == partition.pool.value)
        })
    {
        let name = &partition.pool.value;
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: location(&partition.pool),
            field: "vm.pools.pool".to_owned(),
            problem: "a size for a pool that does not exist".to_owned(),
            expected: format!(
                "one of the pools under `storage`: {}",
                if pools.is_empty() {
                    "there are none".to_owned()
                } else {
                    pools
                        .iter()
                        .map(|pool| pool.name.value.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
            found: format!("{name:?}"),
            remedy: "a partition is made for a pool; declare the pool, or delete the size"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}
