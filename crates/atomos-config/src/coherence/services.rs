// SPDX-License-Identifier: Apache-2.0

//! The services of the operator's own (M3.22) against the rest of the file:
//! each reached from networks the file declares, each port the machine's for one thing alone, its package said
//! in one place, and its name no account's.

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
    }
    Ok(())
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
        location: location(wanted),
        field: "services.reachable_from".to_owned(),
        note: format!("makes {name} reachable from {:?}", wanted.value),
    };
    if !config
        .networks
        .iter()
        .any(|network| network.name.value == wanted.value)
    {
        let known: Vec<&str> = config
            .networks
            .iter()
            .map(|network| network.name.value.as_str())
            .collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the service {name} is reached from a network called {:?}, which is not declared",
                wanted.value
            ),
            primary,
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
            location: location(first),
            field: "services.countries".to_owned(),
            note: format!("narrows {name} to {}", first.value),
        },
        related: service
            .reachable_from
            .iter()
            .map(|network| Anchor {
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
            location: location(first),
            field: "services.countries".to_owned(),
            note: format!("narrows {name} to {}", first.value),
        },
        related: [Anchor {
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
/// openings' order.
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
    let ours = port.socket().map(atomos_composition::Object::Listen);
    // What contradicts the service on this port: the pairs of a finding are
    // its subject's object, then its other's.
    let met: Vec<&Holder<'_>> = judged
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
        .map(|(other, _)| other)
        .collect();
    let earlier = met.iter().find_map(|other| match other {
        Holder::Service(at, earlier) if *at < index => Some(*earlier),
        _ => None,
    });
    let (taken_by, related) = if let Some(other) = earlier {
        (
            format!("the service {}", other.name.value),
            other
                .ports()
                .find(|(theirs, _)| theirs.overlaps(port))
                .map(|(_, at)| Anchor {
                    location: location(at),
                    field: "services.speaks".to_owned(),
                    note: format!("{} answers on {} in it", other.name.value, port.written()),
                }),
        )
    } else if let Some(opening) = judged.openings.iter().find(|opening| {
        met.iter().any(|holder| match (holder, opening.of()) {
            (Holder::Access(_, access), Of::WireGuard(network)) => access.network.value == *network,
            (Holder::Opening(program), of) => *program == super::claims::program(of),
            _ => false,
        }) && Port {
            protocol: opening.protocol(),
            number: opening.port(),
        }
        .overlaps(port)
    }) {
        (opening.because().to_owned(), whose(config, opening))
    } else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {name} answers on {}, which {taken_by} answers on already",
            port.written()
        ),
        primary: Anchor {
            location: location(written),
            field: "services.speaks".to_owned(),
            note: format!("{name} answers on {} in it", port.written()),
        },
        related: related.into_iter().collect(),
        remedy: "give the service a port of its own, written after its protocol: one program \
                 binds a port on every address the machine has, whichever network it is opened \
                 on, and the second would not start"
            .to_owned(),
    }
    .at())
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
        Of::Resolver | Of::ResolverOverTcp | Of::Dhcp | Of::Clock | Of::ClockKeys => {
            network().map(|network| Anchor {
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: format!(
                    "provider: this machine serves {} its resolver, its addresses and its clock",
                    network.name.value
                ),
            })
        }
        Of::Ssh => config.ssh.as_ref().and_then(|ssh| {
            ssh.reachable_from
                .value
                .iter()
                .find(|wanted| wanted.value == opening.network())
                .map(|wanted| Anchor {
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
/// where it writes one, else the link's name, which takes `WireGuard`'s
/// own.
fn link_s(config: &Config, name: &str) -> Option<Anchor> {
    let link = config.links.iter().find(|link| link.name == name)?;
    Some(match link.port_at {
        Some(location) => Anchor {
            location,
            field: "links.port".to_owned(),
            note: format!("the link {name} answers on udp/{}", link.port),
        },
        None => Anchor {
            location: link.entered,
            field: "links.name".to_owned(),
            note: format!(
                "the link {name} answers on udp/{}, WireGuard's own, as it writes no `port:`",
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
            location: location(package),
            field: "services.package".to_owned(),
            note: format!("brings the program {} runs", service.name.value),
        },
        related: vec![Anchor {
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

/// systemd runs a service under a user it makes up for it, named as the
/// service -- unless an account of that name exists, which it then runs as
/// instead: a service named as an account would run with that account's
/// files and rights, not confined to its own.
fn its_name_is_no_account_s(path: &str, config: &Config, service: &Service) -> Result<(), Error> {
    let name = &service.name.value;
    let declared = config.users.iter().find(|user| user.name.value == *name);
    if declared.is_none() && accounts::maker(accounts::Kind::User, name).is_none() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the service {name} is named as an account the machine has, which systemd would run \
             it as instead of a user of its own"
        ),
        primary: Anchor {
            location: location(&service.name),
            field: "services.name".to_owned(),
            note: "the user systemd makes up for it, unless an account has the name".to_owned(),
        },
        related: declared
            .map(|user| Anchor {
                location: location(&user.name),
                field: "users.name".to_owned(),
                note: "an account of that name".to_owned(),
            })
            .into_iter()
            .collect(),
        remedy: "name the service for what it serves, a name no account of the machine has -- \
                 Debian's own and its packages' among them"
            .to_owned(),
    }
    .at())
}
