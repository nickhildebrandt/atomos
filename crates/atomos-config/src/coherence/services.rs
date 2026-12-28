// SPDX-License-Identifier: Apache-2.0

//! The services of the operator's own (M3.22) against the rest of the file:
//! each reached from networks the file declares, each port the machine's for one thing alone, its package said
//! in one place, its name no account's, and what it requires a service the
//! file declares, by requirements that never go round; what it keeps a
//! dataset of its own, which no other service reads.

use super::Anchor;
use crate::accounts;
use crate::error::{Contradiction, Error};
use crate::openings::{Of, Opening};
use crate::protocols::Spoken;
use crate::schema::firewall::Port;
use crate::schema::services::Service;
use crate::schema::{Config, at as location};

/// Every check of the services against the file.
pub(super) fn validate(
    path: &str,
    config: &Config,
    judged: &super::claims::Judged<'_>,
) -> Result<(), Error> {
    let openings = &judged.openings;
    for (index, service) in config.services.iter().enumerate() {
        for wanted in &service.reachable_from {
            reached_from_a_declared_network(path, config, service, wanted)?;
        }
        its_countries_narrow_the_internet(path, config, service)?;
        for (port, written) in service.ports() {
            its_countries_narrow_no_port_the_machine_sends_from(
                path,
                config,
                service,
                (port, written),
                openings,
            )?;
            a_port_is_one_thing_s(path, config, (index, service), (port, written), judged)?;
        }
        its_package_is_said_once(path, config, service)?;
        its_name_is_no_account_s(path, config, service)?;
        for required in &service.requires {
            what_it_requires_is_declared(path, config, service, required)?;
        }
        its_data_is_a_dataset_of_its_own(path, config, service)?;
        for read in &service.reads {
            it_reads_no_other_service_s_data(path, config, service, read)?;
        }
    }
    the_requirements_go_round_nowhere(path, config)
}

/// A network a service is reached from is one the file declares. The one
/// the internet reaches into is a network like any other (Q-336): a service
/// reached from it is public, which the build says where the service has no
/// business there. On a network the internet is behind and does not reach
/// into, the service is accepted from the network's own subnet alone
/// (Q-330), which the firewall's openings carry.
fn reached_from_a_declared_network(
    path: &str,
    config: &Config,
    service: &Service,
    wanted: &atomos_yaml::Spanned<String>,
) -> Result<(), Error> {
    let name = &service.name.value;
    let primary = Anchor {
        file: None,
        location: location(wanted),
        field: "services.reachable_from".to_owned(),
        note: format!("makes {name} reachable from {:?}", wanted.value),
    };
    if !config
        .networks
        .iter()
        .any(|network| network.name.value == wanted.value)
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the service {name} is reached from a network called {:?}, which is not declared",
                wanted.value
            ),
            primary,
            related: Vec::new(),
            remedy: super::declared_networks(config, &wanted.value),
        }
        .at());
    }
    Ok(())
}

/// A service's countries narrow what the internet reaches it from: one of
/// the networks it is reached from is one the internet reaches into, or
/// the narrowing does nothing where it is written, and is refused (§11b).
fn its_countries_narrow_the_internet(
    path: &str,
    config: &Config,
    service: &Service,
) -> Result<(), Error> {
    let Some(first) = service.countries.first() else {
        return Ok(());
    };
    if !crate::threats::exposed(config, service).is_empty() {
        return Ok(());
    }
    let name = &service.name.value;
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {name} is narrowed to countries, and no network it is reached from is \
             one the internet reaches into: there is nothing a country could narrow"
        ),
        primary: Anchor {
            file: None,
            location: location(first),
            field: "services.countries".to_owned(),
            note: format!("narrows {name} to {}", first.value),
        },
        related: service
            .reachable_from
            .iter()
            .map(|network| Anchor {
                file: None,
                location: location(network),
                field: "services.reachable_from".to_owned(),
                note: format!("{} is no network the internet reaches into", network.value),
            })
            .collect(),
        remedy: "take the countries away, or name the network the internet reaches into -- the \
                 one marked `internet: exposed` -- under reachable_from"
            .to_owned(),
    }
    .at())
}

/// A service's countries narrow no port the machine sends from itself:
/// the narrowing is asked of every packet to the port before the
/// connection tracker sees it (decision 0092), so where the machine's own
/// `WireGuard` -- an access, or a site link, either end of which begins a
/// handshake as its keys age -- sends from that port to a peer outside the
/// countries, the peer's answer is dropped as if it were a stranger's.
/// Refused before the port is found the other thing's, with the reason the
/// direction gives.
fn its_countries_narrow_no_port_the_machine_sends_from(
    path: &str,
    config: &Config,
    service: &Service,
    (port, written): (Port, &atomos_yaml::Spanned<Spoken>),
    openings: &[Opening],
) -> Result<(), Error> {
    let Some(first) = service.countries.first() else {
        return Ok(());
    };
    let Some(sender) = openings.iter().find(|opening| {
        matches!(opening.of(), Of::WireGuard(_) | Of::Link(_))
            && opening.protocol() == port.protocol
            && opening.port() == port.number
    }) else {
        return Ok(());
    };
    let name = &service.name.value;
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {name} is narrowed to countries on {}, which this machine's {} sends \
             from itself: the narrowing is asked before the connection tracker, and would drop \
             the answers of a peer outside the countries",
            port.written(),
            sender.because()
        ),
        primary: Anchor {
            file: None,
            location: location(first),
            field: "services.countries".to_owned(),
            note: format!("narrows {name} to {}", first.value),
        },
        related: [Anchor {
            file: None,
            location: location(written),
            field: "services.speaks".to_owned(),
            note: format!("{name} answers on {} in it", port.written()),
        }]
        .into_iter()
        .chain(whose(config, sender))
        .collect(),
        remedy: "give the service a port of its own, written after its protocol, which nothing \
                 of the machine's sends from"
            .to_owned(),
    }
    .at())
}

/// A port is the machine's for one thing: one program binds it on every
/// address the machine has, whichever network it is opened on, so a second
/// -- another service, SSH, the resolver, the clock, a `WireGuard` access --
/// would find it taken and not start. Whether it would is the kernel's
/// rule ([`Port::overlaps`]): a service declares its port alone, so that it
/// binds the port on every address of both families, as atomos's own
/// programs do. A query over the judgement ([`super::claims`]): the
/// service's claim on the port contradicts an earlier service's, an
/// access's or one of atomos's programs' behind their openings, in the
/// openings' order, said by its [`crate::conflicts::Conflict`] as every
/// command says it.
fn a_port_is_one_thing_s(
    path: &str,
    config: &Config,
    (index, service): (usize, &Service),
    (port, written): (Port, &atomos_yaml::Spanned<Spoken>),
    judged: &super::claims::Judged<'_>,
) -> Result<(), Error> {
    use super::claims::Holder;
    let name = &service.name.value;
    let this = Holder::Service(index, service);
    // The port's socket: none for port 0 alone, which the schema refuses.
    let ours = port.socket().map(atomos_objects::Object::Listen);
    // What contradicts the service on this port: the pairs of a finding are
    // its subject's object, then its other's.
    let met: Vec<(&Holder<'_>, _)> = judged
        .contradicting(&this)
        .filter(|(_, finding)| {
            finding.objects.iter().any(|(subject, other)| {
                let held = if finding.subject == this {
                    subject
                } else {
                    other
                };
                ours.as_ref() == Some(held)
            })
        })
        .collect();
    let earlier = met.iter().find_map(|(other, finding)| match other {
        Holder::Service(at, earlier) if *at < index => Some((*earlier, *finding)),
        _ => None,
    });
    let (finding, related) = if let Some((other, finding)) = earlier {
        (
            finding,
            other
                .ports()
                .find(|(theirs, _)| theirs.overlaps(port))
                .map(|(_, at)| Anchor {
                    file: None,
                    location: location(at),
                    field: "services.speaks".to_owned(),
                    note: format!("{} answers on {} in it", other.name.value, port.written()),
                }),
        )
    } else if let Some((opening, finding)) = judged.openings.iter().find_map(|opening| {
        met.iter()
            .find(|(holder, _)| match (holder, opening.of()) {
                (Holder::Access(_, access), Of::WireGuard(network)) => {
                    access.network.value == *network
                }
                (Holder::Opening(program), of) => *program == super::claims::program(of),
                _ => false,
            })
            .filter(|_| {
                Port {
                    protocol: opening.protocol(),
                    number: opening.port(),
                }
                .overlaps(port)
            })
            .map(|(_, finding)| (opening, *finding))
    }) {
        (finding, whose(config, opening))
    } else {
        return Ok(());
    };
    Err(super::claims::refused(
        path,
        &judged.conflict(config, finding),
        Anchor {
            file: None,
            location: location(written),
            field: "services.speaks".to_owned(),
            note: format!("{name} answers on {} in it", port.written()),
        },
        related.into_iter().collect(),
        "give the service a port of its own, written after its protocol: one program binds a \
         port on every address the machine has, whichever network it is opened on, and the \
         second would not start",
    ))
}

/// Where the configuration asks for what an opening of atomos's own is for,
/// where that is a line of this file.
pub(super) fn whose(config: &Config, opening: &Opening) -> Option<Anchor> {
    let network = || {
        config
            .networks
            .iter()
            .find(|network| network.name.value == opening.network())
    };
    match opening.of() {
        Of::Resolver
        | Of::ResolverOverTcp
        | Of::ResolverOverTls
        | Of::Dhcp
        | Of::Clock
        | Of::ClockKeys => network().map(|network| Anchor {
            file: None,
            location: location(&network.role),
            field: "networks.role".to_owned(),
            note: format!(
                "provider: this machine serves {} its resolver, its addresses and its clock",
                network.name.value
            ),
        }),
        Of::Ssh => config.ssh.as_ref().and_then(|ssh| {
            ssh.reachable_from
                .value
                .iter()
                .find(|wanted| wanted.value == opening.network())
                .map(|wanted| Anchor {
                    file: None,
                    location: location(wanted),
                    field: "ssh.reachable_from".to_owned(),
                    note: "ssh answers on 22".to_owned(),
                })
        }),
        Of::Receiver => {
            let note = format!(
                "the receiver of pushed versions answers on {}",
                crate::schema::update::RECEIVE_PORT
            );
            // Pushed to where the file names the networks alone: a choice
            // (decision 0100).
            config
                .reachable_from()?
                .value
                .iter()
                .find(|wanted| wanted.value == opening.network())
                .map(|wanted| Anchor {
                    file: None,
                    location: location(wanted),
                    field: "updates.reachable_from".to_owned(),
                    note,
                })
        }
        Of::WireGuard(network) => config
            .wireguard
            .iter()
            .find(|access| access.network.value == *network)
            .map(|access| Anchor {
                file: None,
                location: location(&access.network),
                field: "wireguard.network".to_owned(),
                note: format!("the WireGuard access into {network} answers on it"),
            }),
        // A hub's endpoint answers where its pool holds the backups.
        Of::Backup(_) => config
            .backup
            .as_ref()
            .and_then(|backup| backup.holding.as_ref())
            .map(|holding| Anchor {
                file: None,
                location: holding.at,
                field: "pools.holds".to_owned(),
                note: format!(
                    "the backup's endpoint answers on {}",
                    crate::schema::backup::PORT
                ),
            }),
        // The reflector answers where a route between two of the networks
        // it reflects on starts or ends; within one network whose clients
        // are kept apart, the openings of the project's machines on it make
        // it, which are other files' lines.
        Of::Reflector => crate::reflection::pairs(config)
            .iter()
            .filter(|pair| pair.announcer != pair.listener)
            .filter(|pair| {
                pair.announcer == opening.network() || pair.listener == opening.network()
            })
            .find_map(|pair| {
                config.firewall.routes.iter().find(|route| {
                    route.from.value == pair.listener && route.to.value == pair.announcer
                })
            })
            .map(|route| Anchor {
                file: None,
                location: location(&route.from),
                field: "firewall.routes.from".to_owned(),
                note: format!(
                    "the reflector passes multicast DNS and SSDP from {} into {}, and answers on \
                     {}/{}",
                    route.to.value,
                    route.from.value,
                    opening.protocol().word(),
                    opening.port()
                ),
            }),
        Of::Link(name) => link_s(config, name),
        // A pair's failover is its entry's in the project file, a cluster's
        // openings its site's block there, and a service is another
        // service's, which the caller anchors itself.
        Of::Failover(_) | Of::Cluster(_) | Of::Service(_) => None,
    }
}

/// Where the project file asks for the link `name`'s port: its `port:`
/// where it writes one, else the link's name, which leads to it.
fn link_s(config: &Config, name: &str) -> Option<Anchor> {
    let link = config.links.iter().find(|link| link.name == name)?;
    Some(match link.port_at {
        Some(location) => Anchor {
            file: None,
            location,
            field: "links.port".to_owned(),
            note: format!("the link {name} answers on udp/{}", link.port),
        },
        None => Anchor {
            file: None,
            location: link.entered,
            field: "links.name".to_owned(),
            note: format!(
                "the link {name} answers on udp/{}, the one its name leads to, as it writes \
                 no `port:`",
                link.port
            ),
        },
    })
}

/// The package a service's program comes from is said there, and not in
/// `packages` too: one thing in one place (§11c), and the service's is the
/// place that says what the package is for.
fn its_package_is_said_once(path: &str, config: &Config, service: &Service) -> Result<(), Error> {
    let Some(package) = &service.package else {
        return Ok(());
    };
    let Some(listed) = config
        .packages
        .iter()
        .find(|listed| listed.value == package.value)
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is the package of the service {} and in `packages` as well",
            package.value, service.name.value
        ),
        primary: Anchor {
            file: None,
            location: location(package),
            field: "services.package".to_owned(),
            note: format!("brings the program {} runs", service.name.value),
        },
        related: vec![Anchor {
            file: None,
            location: location(listed),
            field: "packages".to_owned(),
            note: "installs it again".to_owned(),
        }],
        remedy: "take it out of `packages`: the service says what the package is for, and is \
                 the one place it is installed from"
            .to_owned(),
    }
    .at())
}

/// A service runs as an account of its own, named as the service, which
/// the services module makes with a group of the same name: an account or
/// a group of that name the machine has already -- one the file declares,
/// or one Debian or a package makes -- would make the service another's,
/// with its files and rights, not confined to its own.
fn its_name_is_no_account_s(path: &str, config: &Config, service: &Service) -> Result<(), Error> {
    let name = &service.name.value;
    let declared = config.users.iter().find(|user| user.name.value == *name);
    if declared.is_none()
        && accounts::maker(accounts::Kind::User, name).is_none()
        && accounts::maker(accounts::Kind::Group, name).is_none()
    {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {name} is named as an account or a group the machine has, which it \
             would run as instead of an account of its own"
        ),
        primary: Anchor {
            file: None,
            location: location(&service.name),
            field: "services.name".to_owned(),
            note: "the account of its own it runs as, and its group".to_owned(),
        },
        related: declared
            .map(|user| Anchor {
                file: None,
                location: location(&user.name),
                field: "users.name".to_owned(),
                note: "an account of that name".to_owned(),
            })
            .into_iter()
            .collect(),
        remedy: "name the service for what it serves, a name no account or group of the \
                 machine has -- Debian's own and its packages' among them"
            .to_owned(),
    }
    .at())
}

/// A service it uses is one the file declares: its unit requires the used
/// one's, which would otherwise be a unit nothing writes, and the service
/// would never start.
fn what_it_requires_is_declared(
    path: &str,
    config: &Config,
    service: &Service,
    required: &atomos_yaml::Spanned<String>,
) -> Result<(), Error> {
    if config
        .services
        .iter()
        .any(|other| other.name.value == required.value)
    {
        return Ok(());
    }
    let known: Vec<&str> = config
        .services
        .iter()
        .filter(|other| other.name.value != service.name.value)
        .map(|other| other.name.value.as_str())
        .collect();
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {} requires a service called {:?}, which is not declared",
            service.name.value, required.value
        ),
        primary: Anchor {
            file: None,
            location: location(required),
            field: "services.requires".to_owned(),
            note: format!(
                "starts {} after it, and only while it runs",
                service.name.value
            ),
        },
        related: Vec::new(),
        remedy: if known.is_empty() {
            "it is the one service declared; declare the service it requires under \
             `services`, or take the requirement away"
                .to_owned()
        } else {
            format!(
                "the other services declared are: {}; name one of them, or declare the one it \
                 requires",
                known.join(", ")
            )
        },
    }
    .at())
}

/// The services' requirements go round nowhere: a service is started after
/// what it requires, and of services that require each other round, none
/// could be started first. Found by the one dependency model's engine
/// (decision 0159), whose cycle names a shortest way round, each
/// requirement by where it is written; the refusal is at the first of them.
fn the_requirements_go_round_nowhere(path: &str, config: &Config) -> Result<(), Error> {
    let mut builder: atomos_graph::Builder<&str, crate::error::Location> =
        atomos_graph::Builder::new();
    for service in &config.services {
        builder.node(service.name.value.as_str());
        for required in &service.requires {
            builder.edge(
                service.name.value.as_str(),
                atomos_graph::Relation::Requires(atomos_graph::Strength::Hard),
                required.value.as_str(),
                location(required),
            );
        }
    }
    // A requirement of a service the file does not declare is refused
    // before this ([`what_it_requires_is_declared`]): every graph here is
    // made.
    let graph = builder.build().ok();
    // The first cycle's way round, requirement by requirement; none where
    // the requirements go round nowhere.
    let way = graph
        .as_ref()
        .and_then(|graph| graph.order(atomos_graph::Relation::orders).err())
        .and_then(|cyclic| cyclic.cycles.into_iter().next())
        .map_or_else(Vec::new, |cycle| cycle.path);
    let Some((first, rest)) = way.split_first() else {
        return Ok(());
    };
    let anchor = |step: &atomos_graph::Step<'_, &str, crate::error::Location>| Anchor {
        file: None,
        location: *step.reason,
        field: "services.requires".to_owned(),
        note: format!("{} requires {}", step.from, step.to),
    };
    let said: Vec<String> = way
        .iter()
        .map(|step| format!("{} requires {}", step.from, step.to))
        .collect();
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the services' requirements go round: {}, so that none of them could be started \
             first",
            said.join(", ")
        ),
        primary: anchor(first),
        related: rest.iter().map(anchor).collect(),
        remedy: "a service is started after each service it requires; take away the \
                 requirement that goes back, so that one of them is started first"
            .to_owned(),
    }
    .at())
}

/// What another service keeps is its alone to enter (`StateDirectoryMode=0700`,
/// its dataset's root `0700`): a path a service reads inside it would be
/// refused at every open, so it is refused here, naming whose it is. A place
/// two programs share is a dataset of a pool, the filler's, at its `path`.
fn it_reads_no_other_service_s_data(
    path: &str,
    config: &Config,
    service: &Service,
    read: &atomos_yaml::Spanned<String>,
) -> Result<(), Error> {
    let Some((other, state)) = config
        .services
        .iter()
        .filter(|other| other.name.value != service.name.value)
        .map(|other| (other, crate::schema::services::state_of(&other.name.value)))
        .find(|(_, state)| read.value == *state || read.value.starts_with(&format!("{state}/")))
    else {
        return Ok(());
    };
    let (name, owner) = (&service.name.value, &other.name.value);
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {name} reads {}, inside the service {owner}'s state directory, {state}, \
             which is {owner}'s alone to enter",
            read.value
        ),
        primary: Anchor {
            file: None,
            location: location(read),
            field: "services.reads".to_owned(),
            note: format!("would be refused at every open: {state} is mode 0700, {owner}'s"),
        },
        related: vec![Anchor {
            file: None,
            location: location(&other.name),
            field: "services.name".to_owned(),
            note: format!("keeps what it writes in {state}, its own alone"),
        }],
        remedy: format!(
            "a place one service fills and another reads is a dataset of a pool, the filler's, \
             at its `path` (pools.datasets.path), which {owner} writes and {name} names among \
             what it reads"
        ),
    }
    .at())
}

/// What a service keeps is a dataset of its own on the pool that holds the
/// machine's state, named by it and mounted at its state directory
/// (decision 0094): no dataset the file declares there has its name, and
/// nothing the file mounts lies at that directory or below it, which would
/// be a second filesystem over the service's own.
fn its_data_is_a_dataset_of_its_own(
    path: &str,
    config: &Config,
    service: &Service,
) -> Result<(), Error> {
    let name = &service.name.value;
    let state = crate::schema::services::state_of(name);
    let primary = Anchor {
        file: None,
        location: location(&service.name),
        field: "services.name".to_owned(),
        note: format!("keeps its data in the dataset {name}, mounted at {state}"),
    };
    let named = config.state_holder().and_then(|pool| {
        pool.datasets
            .iter()
            .find(|dataset| dataset.name.value == *name)
            .map(|dataset| (pool, dataset))
    });
    if let Some((pool, dataset)) = named {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the service {name} keeps its data in a dataset named by it on the pool {}, \
                 which declares a dataset {name} of its own",
                pool.name.value
            ),
            primary,
            related: vec![Anchor {
                file: None,
                location: location(&dataset.name),
                field: "pools.datasets.name".to_owned(),
                note: "a dataset of the same name".to_owned(),
            }],
            remedy: "name the dataset by what it holds, or the service by what it serves: \
                     the service's data is its own"
                .to_owned(),
        }
        .at());
    }
    let over = config
        .pools
        .iter()
        .flat_map(|pool| {
            pool.datasets
                .iter()
                .map(|dataset| (&dataset.path, "pools.datasets.path"))
        })
        .chain(
            config
                .mounts
                .iter()
                .map(|mount| (&mount.path, "mounts.path")),
        )
        .find(|(mounted, _)| {
            mounted.value == state || mounted.value.starts_with(&format!("{state}/"))
        });
    let Some((mounted, field)) = over else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{} is mounted at the service {name}'s state directory, {state}, or below it",
            mounted.value
        ),
        primary,
        related: vec![Anchor {
            file: None,
            location: location(mounted),
            field: field.to_owned(),
            note: "mounts another filesystem there".to_owned(),
        }],
        remedy: "what a service keeps is its own state directory's, a dataset named by it; \
                 mount the other elsewhere, and name it among what the service reads"
            .to_owned(),
    }
    .at())
}
