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
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let openings = crate::openings::openings(config);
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
                &openings,
            )?;
            a_port_is_one_thing_s(path, config, (index, service), (port, written), &openings)?;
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
/// programs do.
fn a_port_is_one_thing_s(
    path: &str,
    config: &Config,
    (index, service): (usize, &Service),
    (port, written): (Port, &atomos_yaml::Spanned<Spoken>),
    openings: &[Opening],
) -> Result<(), Error> {
    let name = &service.name.value;
    let earlier = config.services[..index].iter().find_map(|other| {
        other
            .ports()
            .find(|(theirs, _)| theirs.overlaps(port))
            .map(|(_, at)| (other, at))
    });
    let (taken_by, related) = if let Some((other, at)) = earlier {
        (
            format!("the service {}", other.name.value),
            Some(Anchor {
                file: None,
                location: location(at),
                field: "services.speaks".to_owned(),
                note: format!("{} answers on {} in it", other.name.value, port.written()),
            }),
        )
    } else if let Some(opening) = openings.iter().find(|opening| {
        !matches!(opening.of(), Of::Service(_))
            && Port {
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
            file: None,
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
fn whose(config: &Config, opening: &Opening) -> Option<Anchor> {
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
        // A link is the project's, a machine's backup the project derives,
        // a pair's failover its entry's in the project file, a cluster's
        // openings its site's block there, and a service
        // is another service's, which the caller anchors itself.
        Of::Link(_) | Of::Failover(_) | Of::Cluster(_) | Of::Service(_) => None,
    }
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
            file: None,
            location: location(&service.name),
            field: "services.name".to_owned(),
            note: "the user systemd makes up for it, unless an account has the name".to_owned(),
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
        remedy: "name the service for what it serves, a name no account of the machine has -- \
                 Debian's own and its packages' among them"
            .to_owned(),
    }
    .at())
}
