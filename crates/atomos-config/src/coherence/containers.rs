// SPDX-License-Identifier: Apache-2.0

//! Containers and pods against the rest of the file (Q-215, Q-219, Q-259):
//! each container joins one network, alone or through its pod; a network a
//! container or a pod joins is a container network of the machine's; every
//! address on it is one, and its own; every name is one unit's; and no two
//! ranges of ids meet.

use super::Anchor;
use super::ports::{DNS, SITES, SSH};
use crate::error::{ConfigError, Contradiction};
use crate::schema::containers::{Container, IDS};
use crate::schema::networks::{mask, parse_cidr};
use crate::schema::{Config, Network, Role, Runs, Served, at as location};

/// Where Podman's own default network is put, which nothing joins: the
/// documentation range, where no network of a machine's is -- Podman holds a
/// network that overlaps it to be taken (the containers module's engine
/// configuration).
const PODMANS_OWN: ([u8; 4], u8) = ([192, 0, 2, 0], 24);

/// Every check about containers and pods.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    names_are_one_unit_each(path, config)?;
    each_joins_one_network(path, config)?;
    in_a_pod_it_is_reached_as_the_pod(path, config)?;
    every_pod_has_a_container(path, config)?;
    the_network_is_a_container_network(path, config)?;
    each_address_is_one_and_its_own(path, config)?;
    no_two_ranges_meet(path, config)?;
    a_forwarded_port_is_its_own(path, config)
}

/// A container's or a pod's port opened as it is -- `proxied: false` -- is
/// forwarded to it from each network it is reached from, and there the port
/// is no longer the machine's: a connection to it never reaches what the
/// machine answers on it. So it is none the machine answers on there itself
/// -- SSH, the resolver of a network it runs, Caddy where a site is reached
/// or Let's Encrypt asks -- nor an app's opened there, nor another
/// container's or pod's forwarded there.
fn a_forwarded_port_is_its_own(path: &str, config: &Config) -> Result<(), ConfigError> {
    let served = config.served();
    let forwarded: Vec<&Served<'_>> = served
        .iter()
        .filter(|served| served.runs != Runs::App && served.port.is_some() && !served.site())
        .collect();
    for (index, this) in forwarded.iter().enumerate() {
        let Some(port) = this.port else {
            continue;
        };
        for network in config.reaching(this) {
            let Some((holder, by)) = held_on(config, &forwarded[..index], network, port.value)
            else {
                continue;
            };
            return Err(refused(
                path,
                format!(
                    "{:?} has {} forwarded to it from {network:?}, where {by}",
                    this.name.value, port.value
                ),
                Anchor {
                    location: location(port),
                    field: this.field("port"),
                    note: format!("forwarded from {network:?}"),
                },
                holder.into_iter().collect(),
                "another port for it, or another network: where a port is forwarded, it is the \
                 container's and no longer the machine's",
            ));
        }
    }
    Ok(())
}

/// What answers on `port` on `network` already, where something does: the
/// line that says so, and who it is.
fn held_on(
    config: &Config,
    before: &[&Served<'_>],
    network: &str,
    port: u16,
) -> Option<(Option<Anchor>, String)> {
    if let Some(ssh) = config.ssh.as_ref().filter(|ssh| {
        port == SSH
            && ssh
                .reachable_from
                .value
                .iter()
                .any(|from| from.value == network)
    }) {
        return Some((
            Some(Anchor {
                location: location(&ssh.reachable_from),
                field: "ssh.reachable_from".to_owned(),
                note: format!("SSH answers on {SSH} there"),
            }),
            format!("SSH answers on {SSH}"),
        ));
    }
    if let Some(served) = config.networks.iter().find(|served| {
        port == DNS && served.name.value == network && served.role.value == Role::Provider
    }) {
        return Some((
            Some(Anchor {
                location: location(&served.role),
                field: "networks.role".to_owned(),
                note: format!("this machine answers for names there, on {DNS}"),
            }),
            format!("the machine's resolver answers on {DNS}"),
        ));
    }
    if SITES.contains(&port) && config.sited().contains(&network) {
        return Some((None, "Caddy answers on it for the sites".to_owned()));
    }
    let challenged = config
        .served()
        .iter()
        .any(|served| served.site() && served.certificate() == crate::schema::Certificate::Public);
    if port == SITES[1]
        && challenged
        && config
            .public_network()
            .is_some_and(|public| public.name.value == network)
    {
        return Some((
            None,
            "Let's Encrypt asks Caddy on it for a site's certificate".to_owned(),
        ));
    }
    let served = config.served();
    let opened = served
        .iter()
        .filter(|other| other.runs == Runs::App && !other.site())
        .chain(before.iter().copied())
        .find(|other| {
            other.port.is_some_and(|theirs| theirs.value == port)
                && config.reaching(other).contains(&network)
        });
    opened.map(|other| {
        (
            other.port.map(|theirs| Anchor {
                location: location(theirs),
                field: other.field("port"),
                note: format!("{:?} is reached on it there", other.name.value),
            }),
            format!("{:?} is reached on it", other.name.value),
        )
    })
}

/// A refusal of two lines that do not fit together.
fn refused(
    path: &str,
    problem: String,
    primary: Anchor,
    related: Vec<Anchor>,
    remedy: &str,
) -> ConfigError {
    Contradiction {
        path: path.to_owned(),
        problem,
        primary,
        related,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// An app, a container and a pod each run as a unit of their name -- a pod
/// as `<name>-pod` -- and Podman names its containers and pods in one place:
/// a name is one of them.
fn names_are_one_unit_each(path: &str, config: &Config) -> Result<(), ConfigError> {
    let names = config
        .apps
        .iter()
        .map(|app| (&app.name, "apps.name"))
        .chain(
            config
                .containers
                .iter()
                .map(|container| (&container.name, "containers.name")),
        )
        .chain(config.pods.iter().map(|pod| (&pod.name, "pods.name")));
    let mut seen: Vec<(&crate::schema::Spanned<String>, &str)> = Vec::new();
    for (name, field) in names {
        if let Some((first, first_field)) = seen.iter().find(|(seen, _)| seen.value == name.value) {
            return Err(refused(
                path,
                format!("two of what this machine runs are called {:?}", name.value),
                Anchor {
                    location: location(name),
                    field: field.to_owned(),
                    note: "the second".to_owned(),
                },
                vec![Anchor {
                    location: location(*first),
                    field: (*first_field).to_owned(),
                    note: "the first".to_owned(),
                }],
                "a name is a unit, a journal identifier and Podman's name for it: give each its \
                 own",
            ));
        }
        seen.push((name, field));
    }
    Ok(())
}

/// A container is on one network: its own, or its pod's.
fn each_joins_one_network(path: &str, config: &Config) -> Result<(), ConfigError> {
    for container in &config.containers {
        match (&container.network, &container.pod) {
            (Some(network), Some(pod)) => {
                return Err(refused(
                    path,
                    format!("{:?} joins a network and a pod", container.name.value),
                    Anchor {
                        location: location(network),
                        field: "containers.network".to_owned(),
                        note: "a network of its own".to_owned(),
                    },
                    vec![Anchor {
                        location: location(pod),
                        field: "containers.pod".to_owned(),
                        note: "and its pod's".to_owned(),
                    }],
                    "a container in a pod is on the pod's network: take `network` out, or the \
                     container out of the pod",
                ));
            }
            (None, None) => {
                return Err(refused(
                    path,
                    format!("{:?} joins no network", container.name.value),
                    Anchor {
                        location: location(&container.name),
                        field: "containers.name".to_owned(),
                        note: "has neither `network` nor `pod`".to_owned(),
                    },
                    Vec::new(),
                    "name the container network it joins, or the pod it is in: none is made in \
                     the background (Q-219)",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// A container in a pod is reached as the pod is, at its address, on its
/// port, from its networks: none of that is the container's to say.
fn in_a_pod_it_is_reached_as_the_pod(path: &str, config: &Config) -> Result<(), ConfigError> {
    for container in &config.containers {
        let Some(pod) = &container.pod else {
            continue;
        };
        if !config
            .pods
            .iter()
            .any(|declared| declared.name.value == pod.value)
        {
            let known: Vec<&str> = config
                .pods
                .iter()
                .map(|pod| pod.name.value.as_str())
                .collect();
            return Err(refused(
                path,
                format!(
                    "{:?} is in a pod called {:?}, which is not declared",
                    container.name.value, pod.value
                ),
                Anchor {
                    location: location(pod),
                    field: "containers.pod".to_owned(),
                    note: format!("names {:?}", pod.value),
                },
                Vec::new(),
                &if known.is_empty() {
                    "no pods are declared at all; declare it under `pods`".to_owned()
                } else {
                    format!("the declared pods are: {}", known.join(", "))
                },
            ));
        }
        if let Some((field, line)) = said_of_itself(container) {
            return Err(refused(
                path,
                format!(
                    "{:?} is in the pod {:?}, and says how it is reached",
                    container.name.value, pod.value
                ),
                Anchor {
                    location: line,
                    field: field.to_owned(),
                    note: "the pod's to say".to_owned(),
                },
                vec![Anchor {
                    location: location(pod),
                    field: "containers.pod".to_owned(),
                    note: "puts it in the pod".to_owned(),
                }],
                "write it on the pod: its containers share one address and are reached as one",
            ));
        }
    }
    Ok(())
}

/// The first of a container's own fields about being reached, where it
/// writes one.
fn said_of_itself(container: &Container) -> Option<(&'static str, crate::error::Location)> {
    container
        .address
        .as_ref()
        .map(|field| ("containers.address", location(field)))
        .or_else(|| {
            container
                .port
                .as_ref()
                .map(|field| ("containers.port", location(field)))
        })
        .or_else(|| {
            container
                .proxied
                .as_ref()
                .map(|field| ("containers.proxied", location(field)))
        })
        .or_else(|| {
            container
                .certificate
                .as_ref()
                .map(|field| ("containers.certificate", location(field)))
        })
        .or_else(|| {
            container
                .reachable_from
                .first()
                .map(|field| ("containers.reachable_from", location(field)))
        })
}

/// A pod runs containers; one with none is a network namespace nothing uses.
fn every_pod_has_a_container(path: &str, config: &Config) -> Result<(), ConfigError> {
    for pod in &config.pods {
        let used = config.containers.iter().any(|container| {
            container
                .pod
                .as_ref()
                .is_some_and(|named| named.value == pod.name.value)
        });
        if !used {
            return Err(refused(
                path,
                format!("the pod {:?} has no container", pod.name.value),
                Anchor {
                    location: location(&pod.name),
                    field: "pods.name".to_owned(),
                    note: "no container names it as its `pod`".to_owned(),
                },
                Vec::new(),
                "put a container in it with `pod:`, or take the pod out",
            ));
        }
    }
    Ok(())
}

/// The network a container or a pod joins is one the machine runs for its
/// containers: declared, `provider`, with an address of the machine's on
/// it, which Podman's bridge has -- and on no wire, with nothing handed out:
/// the containers' addresses are the file's.
fn the_network_is_a_container_network(path: &str, config: &Config) -> Result<(), ConfigError> {
    for placed in config.placed() {
        let named = placed.network;
        let joiner = Anchor {
            location: location(named),
            field: placed.served.field("network"),
            note: format!("joins {:?}", named.value),
        };
        let Some(network) = config
            .networks
            .iter()
            .find(|network| network.name.value == named.value)
        else {
            let known: Vec<&str> = config
                .networks
                .iter()
                .map(|n| n.name.value.as_str())
                .collect();
            return Err(refused(
                path,
                format!(
                    "{:?} joins a network called {:?}, which is not declared",
                    placed.served.name.value, named.value
                ),
                joiner,
                Vec::new(),
                &if known.is_empty() {
                    "no networks are declared at all; declare the container network under \
                     `networks`, `role: provider`, with the machine's address on it"
                        .to_owned()
                } else {
                    format!("the declared networks are: {}", known.join(", "))
                },
            ));
        };
        if let Some((field, line, why)) = not_for_containers(config, network) {
            return Err(refused(
                path,
                format!(
                    "{:?} joins {:?}, which is not a network of containers",
                    placed.served.name.value, named.value
                ),
                joiner,
                vec![Anchor {
                    location: line,
                    field: field.to_owned(),
                    note: why.to_owned(),
                }],
                "a container network is `role: provider` with the machine's address and its \
                 prefix, and nothing else: no `vlan`, `port`, `dhcp`, `wlan` or `pppoe`, not \
                 `public`, and not WireGuard's -- Podman makes its bridge, and the addresses on \
                 it are the file's",
            ));
        }
    }
    Ok(())
}

/// What makes a network one containers cannot join, where something does.
fn not_for_containers(
    config: &Config,
    network: &Network,
) -> Option<(&'static str, crate::error::Location, &'static str)> {
    if network.role.value != Role::Provider {
        return Some((
            "networks.role",
            location(&network.role),
            "somebody else runs it",
        ));
    }
    if parse_cidr(&network.address.value).is_none() {
        return Some((
            "networks.address",
            location(&network.address),
            "no address of the machine's with a prefix",
        ));
    }
    if parse_cidr(&network.address.value).is_some_and(|(octets, prefix)| {
        let (podman, podman_prefix) = PODMANS_OWN;
        let shorter = prefix.min(podman_prefix);
        u32::from_be_bytes(octets) & mask(shorter) == u32::from_be_bytes(podman) & mask(shorter)
    }) {
        return Some((
            "networks.address",
            location(&network.address),
            "in 192.0.2.0/24, where Podman's own default network is put, out of the way",
        ));
    }
    if let Some(vlan) = &network.vlan {
        return Some(("networks.vlan", location(vlan), "a wire carries it"));
    }
    if let Some(port) = &network.port {
        return Some(("networks.port", location(port), "a socket carries it"));
    }
    if let Some(public) = network.marked_public() {
        return Some(("networks.public", location(public), "it faces outward"));
    }
    if let Some(dhcp) = &network.dhcp {
        return Some((
            "networks.dhcp.range",
            location(&dhcp.range),
            "addresses handed out on it",
        ));
    }
    if config
        .wireguard
        .iter()
        .any(|access| access.network.value == network.name.value)
    {
        return Some(("networks.name", location(&network.name), "WireGuard's"));
    }
    None
}

/// Every address on a container network is in it, is neither its own nor
/// its broadcast address nor the machine's, and is one container's or
/// pod's alone -- derived from a name or written.
fn each_address_is_one_and_its_own(path: &str, config: &Config) -> Result<(), ConfigError> {
    let placed = config.placed();
    for (index, one) in placed.iter().enumerate() {
        let Some(network) = config
            .networks
            .iter()
            .find(|network| network.name.value == one.network.value)
        else {
            continue;
        };
        let Some((machine, prefix)) = parse_cidr(&network.address.value) else {
            continue;
        };
        let at = one
            .written
            .map_or_else(|| location(one.served.name), location);
        let field = one.served.field(if one.written.is_some() {
            "address"
        } else {
            "name"
        });
        let Some(address) = one.address else {
            continue;
        };
        if let Some(why) = misplaced(address, machine, prefix) {
            return Err(refused(
                path,
                format!(
                    "{:?} is at {}, which {why} {:?}",
                    one.served.name.value,
                    one.address_text().unwrap_or_default(),
                    one.network.value
                ),
                Anchor {
                    location: at,
                    field,
                    note: "its address".to_owned(),
                },
                vec![Anchor {
                    location: location(&network.address),
                    field: "networks.address".to_owned(),
                    note: "the network, and the machine's address on it".to_owned(),
                }],
                "write an address of the network's that is no other's",
            ));
        }
        if let Some(other) = placed[..index]
            .iter()
            .find(|other| other.network.value == one.network.value && other.address == one.address)
        {
            return Err(refused(
                path,
                format!(
                    "{:?} and {:?} are both at {} on {:?}",
                    other.served.name.value,
                    one.served.name.value,
                    one.address_text().unwrap_or_default(),
                    one.network.value
                ),
                Anchor {
                    location: at,
                    field,
                    note: if one.written.is_some() {
                        "written".to_owned()
                    } else {
                        "derived from its name".to_owned()
                    },
                },
                vec![Anchor {
                    location: other
                        .written
                        .map_or_else(|| location(other.served.name), location),
                    field: other.served.field(if other.written.is_some() {
                        "address"
                    } else {
                        "name"
                    }),
                    note: "the other".to_owned(),
                }],
                "write an `address` for one of them: an address derived from a name is the \
                 same at every build, and two names may pick one",
            ));
        }
    }
    Ok(())
}

/// What is wrong with an address on a network whose machine's address and
/// prefix are these, if anything.
fn misplaced(address: [u8; 4], machine: [u8; 4], prefix: u8) -> Option<&'static str> {
    let (value, own) = (u32::from_be_bytes(address), u32::from_be_bytes(machine));
    let base = own & mask(prefix);
    if value & mask(prefix) != base {
        Some("is not on the network")
    } else if value == base {
        Some("is the network's own address")
    } else if value == base | !mask(prefix) {
        Some("is the network's broadcast address")
    } else if value == own {
        Some("is the machine's own on it")
    } else {
        None
    }
}

/// The ranges of ids containers run in never meet (Q-215): each a block of
/// its name's, a pod's for its containers.
fn no_two_ranges_meet(path: &str, config: &Config) -> Result<(), ConfigError> {
    let placed = config.placed();
    for (index, one) in placed.iter().enumerate() {
        if let Some(other) = placed[..index]
            .iter()
            .find(|other| other.first_id == one.first_id)
        {
            return Err(refused(
                path,
                format!(
                    "{:?} and {:?} pick one range of ids, {} to {}",
                    other.served.name.value,
                    one.served.name.value,
                    one.first_id,
                    one.first_id + (IDS - 1)
                ),
                Anchor {
                    location: location(one.served.name),
                    field: one.served.field("name"),
                    note: "picks the range by its name".to_owned(),
                },
                vec![Anchor {
                    location: location(other.served.name),
                    field: other.served.field("name"),
                    note: "and so does this".to_owned(),
                }],
                "rename one of them: each runs in a user namespace of its own, its ids a \
                 range its name picks among some 28,000, and two that pick one would share \
                 their files' owners (Q-259)",
            ));
        }
    }
    Ok(())
}
