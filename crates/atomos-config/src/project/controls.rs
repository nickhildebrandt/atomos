// SPDX-License-Identifier: Apache-2.0

//! What each machine of a project takes of each network it is on, judged
//! across the project's machines (decision 0276 point 1, as the owner's
//! CD-F6 (a) of 2026-12-22 has it: "network-wide controls -- DHCP, router
//! advertisements, DNS, time, mDNS reflection per network -- checked over
//! every machine of the project"; roadmap M3.172).
//!
//! A network's control is held by one machine: two DHCP servers on one
//! network both answer its clients' broadcasts, and which answers first
//! decides what a client is told. A machine's file judges what one machine
//! claims ([`crate::coherence`]); a server on another machine of the same
//! network only the project sees, so the project's claims are judged here,
//! by the one judgement ([`atomos_composition::judge`]) and in its
//! vocabulary ([`NetworkControl`]):
//!
//! | Who | Claims, on each network | Liveness |
//! |---|---|---|
//! | atomos, on a network a machine provides | each control of what it serves there ([`Network::served`]): DHCP where the network's run is written, DNS and NTP unless its `without` names them | running |
//! | atomos, on a network a router reflects multicast DNS on | `mdns-reflection` ([`crate::reflection::networks`]) | running |
//! | a person's service | the control of each protocol it speaks whose clients find a server by a broadcast every server answers ([`crate::protocols::ApplicationProtocol::network_control`]: DHCP's, `DHCPv6`'s), on each network it is reachable from | running |
//!
//! Every claim is running and derived, and none is of the locked core, so
//! that the judgement finds two holders of one control a contradiction
//! (CD-F1 (a)): an error, resolved by changing the project -- leaving
//! atomos's part out, which is how its part stands down, or keeping the
//! person's from the network. A DNS or NTP server of a person's claims no
//! control: its clients ask it only where they are told to, and a network
//! is told of atomos's resolver and clock alone. Atomos's part of a router
//! pair is one holder, by the pair's name, as it is one provider; a service
//! of the person's runs on one member, and is that member's.

use std::collections::BTreeMap;

use atomos_composition::{Claim, Claimed, Finding, Liveness, Party, judge};
use atomos_objects::{Core, NetworkControl, Object};

use super::Entry;
use crate::error::{Anchor, Contradiction, Error};
use crate::schema::networks::{Network, Served};
use crate::schema::{Config, at};

/// Who holds a control: a machine of the project, by its name -- for
/// atomos's part a pair's, which serves as one; for the person's, the
/// member's own, whose service runs on it alone -- and which of its claims
/// it is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Holder {
    /// The machine, or for atomos's part the router pair it is a member of.
    machine: String,
    /// Which of its claims.
    what: What,
}

/// Which of a machine's claims a holder is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum What {
    /// Atomos's service of a control on a network it provides.
    Atomos(NetworkControl, String),
    /// The person's service `services[n]`, of a control on a network: one
    /// service claims each apart, each said where it is.
    Service(usize, NetworkControl, String),
}

/// A holder's place in the files, and how its part is left out.
struct Said {
    /// The holder as a refusal names it: a machine, or a service on one.
    who: String,
    /// Where its claim is written, in which file.
    anchor: Anchor,
    /// How it is kept from the network, for the remedy.
    way_out: String,
}

/// One claim of a machine's, before it is told whose: which it is, the
/// control it takes, by whom, where it is written and how it is left out.
struct Taken {
    /// The machine that holds it: a pair's name for atomos's part.
    machine: String,
    /// Which of the machine's claims.
    what: What,
    /// The control it takes.
    object: Object,
    /// Atomos's part or the person's.
    party: Party,
    /// Where it is written, and how it is kept from the network.
    said: Said,
}

/// Every claim the project's machines make of its networks' controls, with
/// where each is said.
fn claims(
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> (Vec<Claimed<Holder>>, BTreeMap<Holder, Said>) {
    let mut claimed = Vec::new();
    let mut said = BTreeMap::new();
    for (entry, path, config) in machines {
        // Atomos's part of a pair is the pair's, which serves as one; a
        // service of the person's runs on its member alone.
        let host = entry.name.value.host_name();
        let machine = entry
            .pair
            .as_ref()
            .map_or(host, |membership| membership.pair.value.as_str());
        let taken = serving(project_path, path, machine, config)
            .chain(reflecting(path, machine, config))
            .chain(answering(path, host, config));
        for taken in taken {
            let holder = Holder {
                machine: taken.machine,
                what: taken.what,
            };
            claimed.push(Claimed::new(
                holder.clone(),
                taken.party,
                Claim::Exclusive(taken.object),
                Liveness::Running,
            ));
            said.insert(holder, taken.said);
        }
    }
    (claimed, said)
}

/// Atomos's claims of each network `config` provides: each control of what
/// it serves there.
///
/// A network's name is a name of the vocabulary, read so before any
/// machine is assembled: none is dropped here.
fn serving<'a>(
    project_path: &'a str,
    path: &'a str,
    machine: &'a str,
    config: &'a Config,
) -> impl Iterator<Item = Taken> + 'a {
    config.networks.iter().flat_map(move |network| {
        network.served().into_iter().filter_map(move |service| {
            let object = service.control().on(&network.name.value).ok()?;
            let (anchor, way_out) = served_at(project_path, path, machine, network, service);
            Some(Taken {
                machine: machine.to_owned(),
                what: What::Atomos(service.control(), network.name.value.clone()),
                object,
                party: Party::Atomos,
                said: Said {
                    who: machine.to_owned(),
                    anchor,
                    way_out,
                },
            })
        })
    })
}

/// Atomos's claims of each network `config` reflects multicast DNS on.
fn reflecting<'a>(
    path: &'a str,
    machine: &'a str,
    config: &'a Config,
) -> impl Iterator<Item = Taken> + 'a {
    let control = NetworkControl::MdnsReflection;
    crate::reflection::networks(config)
        .into_iter()
        .filter_map(move |reflected| {
            let object = control.on(&reflected.name).ok()?;
            let anchor = Anchor {
                file: Some(path.to_owned()),
                location: crate::error::Location {
                    line: reflected.entered.line(),
                    column: reflected.entered.column(),
                },
                field: "networks".to_owned(),
                note: format!(
                    "{machine} passes multicast DNS on to and from {:?}",
                    reflected.name
                ),
            };
            let way_out = format!(
                "keep the other's from {:?}: {machine} reflects there as its routes and \
                 openings say",
                reflected.name
            );
            Some(Taken {
                machine: machine.to_owned(),
                what: What::Atomos(control, reflected.name),
                object,
                party: Party::Atomos,
                said: Said {
                    who: machine.to_owned(),
                    anchor,
                    way_out,
                },
            })
        })
}

/// The person's claims: each service of `config`'s, of the control of each
/// protocol it speaks that has one, on each network it is reachable from.
///
/// A service's networks are names of the vocabulary, read so before any
/// machine is assembled: none is dropped here.
fn answering<'a>(
    path: &'a str,
    machine: &'a str,
    config: &'a Config,
) -> impl Iterator<Item = Taken> + 'a {
    config
        .services
        .iter()
        .enumerate()
        .flat_map(move |(index, service)| {
            service
                .speaks
                .iter()
                .filter_map(|spoken| Some((spoken, spoken.value.protocol()?.network_control?)))
                .flat_map(move |(spoken, control)| {
                    service.reachable_from.iter().filter_map(move |network| {
                        let object = control.on(&network.value).ok()?;
                        let anchor = Anchor {
                            file: Some(path.to_owned()),
                            location: at(spoken),
                            field: "services.speaks".to_owned(),
                            note: format!(
                                "the service {:?} on {machine} answers {} on {:?}",
                                service.name.value, spoken.value, network.value
                            ),
                        };
                        let way_out = format!(
                            "keep the service {:?} from it, out of its `reachable_from`",
                            service.name.value
                        );
                        Some(Taken {
                            machine: machine.to_owned(),
                            what: What::Service(index, control, network.value.clone()),
                            object,
                            party: Party::Person,
                            said: Said {
                                who: format!("the service {:?} on {machine}", service.name.value),
                                anchor,
                                way_out,
                            },
                        })
                    })
                })
        })
}

/// Where atomos's `service` on `network` is said, and how it is left out:
/// DHCP by the network's run in the project's file, DNS and NTP by the
/// provider's role, which serves them unless the network's `without`
/// names them.
fn served_at(
    project_path: &str,
    path: &str,
    machine: &str,
    network: &Network,
    service: Served,
) -> (Anchor, String) {
    let name = &network.name.value;
    match &network.dhcp {
        Some(dhcp) if service == Served::Dhcp => (
            Anchor {
                file: Some(project_path.to_owned()),
                location: at(&dhcp.range),
                field: "networks.dhcp".to_owned(),
                note: format!("{machine} hands out {name:?}'s addresses"),
            },
            format!("leave out {name:?}'s `dhcp`, and {machine} hands out none"),
        ),
        _ => (
            Anchor {
                file: Some(path.to_owned()),
                location: at(&network.role),
                field: "networks.role".to_owned(),
                note: format!(
                    "{machine} provides {name:?}, and serves its {}",
                    service.word()
                ),
            },
            format!(
                "write `without: [{}]` on {name:?}, and {machine} serves none",
                service.word()
            ),
        ),
    }
}

/// One finding said as a refusal: both claims named, each where it is
/// written, and how each is kept from the network.
fn refusal(finding: &Finding<Holder>, said: &BTreeMap<Holder, Said>) -> Option<Error> {
    let (subject, other) = (said.get(&finding.subject)?, said.get(&finding.other)?);
    let objects: Vec<String> = finding
        .objects
        .iter()
        .map(|(object, _)| object.to_string())
        .collect();
    let mut primary = subject.anchor.clone();
    let path = primary.file.take().unwrap_or_default();
    // The other's file is always named, even where it is the same: a
    // router's own DHCP is said in the project's file, a service in the
    // machine's.
    let related = other.anchor.clone();
    Some(
        Contradiction {
            path,
            problem: format!(
                "{} and {} both serve {}",
                subject.who,
                other.who,
                objects.join(", ")
            ),
            primary,
            related: vec![related],
            remedy: format!(
                "a network's clients take whichever server answers first: let one serve it -- \
                 {}, or {}",
                subject.way_out, other.way_out
            ),
        }
        .at(),
    )
}

/// Each control of each network held by one machine of the project
/// (CD-F6 (a)): every machine's claims judged together, and every two
/// holders of one control refused, naming both.
///
/// # Errors
///
/// [`Error::Contradiction`] for each two holders of one control, all of
/// them at once.
pub fn one_holder_each(
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<(), Error> {
    let (claimed, said) = claims(project_path, machines);
    let refusals: Vec<Error> = judge(&claimed, &Core::atomos())
        .iter()
        .filter_map(|finding| refusal(finding, &said))
        .collect();
    Error::every(refusals).map_or(Ok(()), Err)
}
