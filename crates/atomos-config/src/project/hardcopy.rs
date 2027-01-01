// SPDX-License-Identifier: Apache-2.0

//! Where the print service's devices are written, and where each lies
//! (the owner, D-20261224-1340-2, -1431, -1431-2; decided.md "Projects":
//! a machine declares its services, only a single machine provides, never
//! a class, and every derived relationship is printed at build time).
//!
//! - **Provided by a single machine, one a site.** `hardcopy_devices` is
//!   the print service a machine provides its site: a class's file that
//!   writes it is refused at it (rule 1), and so are two machines of one
//!   site that both do, naming both (decided.md "Choosing a provider";
//!   D-20261224-1329-3). Every other machine of the site is bound to its
//!   service and names no device. A device's name is the project's: one
//!   name, one device, whatever site's service serves it.
//! - **In a project with a plane.** A machine without a print service
//!   prints by USB alone (D-20261224-1431): in an image project, which has
//!   no plane, the field is refused at its line.
//! - **Each device in a network of the project** ([`placed`]): an address
//!   inside a network's range, a name inside a network's zone -- its
//!   subdomain under the project's domain -- which answers it; any other
//!   is refused at its line. That network is derived, and so is the print
//!   service's reach to the device: its address alone, or, for a name,
//!   whose address its zone answers as it is asked, its network's range.
//! - **The service's machine apart from its devices.** It is never a
//!   member of a network one of its devices lies in: it reaches them
//!   through the router, whose rules are then the devices' single path
//!   (brief L, D-20261224-1433); a device's network the machine is on is
//!   refused at the device's line, naming the machine's.

use std::net::Ipv4Addr;

use super::plane::Management;
use super::{Entry, ImageFile, Instances, Project, ProjectNetwork};
use crate::error::{Anchor, Contradiction, Error, Invalid, Location};
use crate::schema::hardcopy::{FIELD, HardcopyDevice, LOCAL_RANGES, Place, Placed, local};
use crate::schema::networks::parse_cidr;
use crate::schema::{Config, at};

/// That `hardcopy_devices` is written on a single machine of each site at
/// most, and names each device once in the project.
///
/// # Errors
///
/// [`Error::Invalid`] at a class's devices; [`Error::Contradiction`] naming
/// two machines of one site that both provide the print service, or two
/// devices of one name, each in its file.
pub(super) fn provided_once_a_site(machines: &[(&Entry, String, ImageFile)]) -> Result<(), Error> {
    let providers: Vec<(&Entry, &str, &[HardcopyDevice])> = machines
        .iter()
        .filter(|(_, _, file)| !file.hardcopy_devices.is_empty())
        .map(|(entry, path, file)| (*entry, path.as_str(), file.hardcopy_devices.as_slice()))
        .collect();
    for (index, (entry, path, devices)) in providers.iter().enumerate() {
        let first = &devices[0];
        let several = match entry.instances.value {
            Instances::One => None,
            Instances::Many => Some("a class"),
            Instances::Pair => Some("a router pair"),
        };
        if let Some(several) = several {
            return Err(Invalid {
                path: (*path).to_owned(),
                location: at(&first.name),
                field: FIELD.to_owned(),
                problem: format!("{several} that provides the print service"),
                expected: "the devices on the single machine of the site that provides it"
                    .to_owned(),
                found: format!("{} devices", devices.len()),
                remedy: "only a single machine provides anything (rule 1): every member \
                         would serve them as one, and none could be found by the others; write \
                         them on the one machine that provides the print service, and these \
                         print through it"
                    .to_owned(),
            }
            .at());
        }
        let site = entry.site.as_ref().map(|site| site.value.as_str());
        if let Some((other, other_path, other_devices)) = providers[..index]
            .iter()
            .find(|(other, ..)| other.site.as_ref().map(|site| site.value.as_str()) == site)
        {
            return Err(Contradiction {
                path: (*path).to_owned(),
                problem: format!(
                    "two machines provide the print service at one site: {} and {}",
                    entry.name.value.host_name(),
                    other.name.value.host_name()
                ),
                primary: Anchor {
                    file: None,
                    location: at(&first.name),
                    field: FIELD.to_owned(),
                    note: format!("{} provides it", entry.name.value.host_name()),
                },
                related: vec![Anchor {
                    file: Some((*other_path).to_owned()),
                    location: at(&other_devices[0].name),
                    field: FIELD.to_owned(),
                    note: format!("and so does {}", other.name.value.host_name()),
                }],
                remedy: "a site has one print service, which every machine of it prints \
                         through (D-20261224-1329-3): write the devices on one of the two"
                    .to_owned(),
            }
            .at());
        }
        for device in *devices {
            let earlier = providers[..index]
                .iter()
                .flat_map(|(_, other_path, others)| {
                    others.iter().map(move |other| (*other_path, other))
                })
                .find(|(_, other)| other.name.value == device.name.value);
            if let Some((other_path, other)) = earlier {
                return Err(Contradiction {
                    path: (*path).to_owned(),
                    problem: format!("one name for two devices: {:?}", device.name.value),
                    primary: Anchor {
                        file: None,
                        location: at(&device.name),
                        field: "hardcopy_devices.name".to_owned(),
                        note: format!("{:?} at {}", device.name.value, device.host()),
                    },
                    related: vec![Anchor {
                        file: Some(other_path.to_owned()),
                        location: at(&other.name),
                        field: "hardcopy_devices.name".to_owned(),
                        note: format!("and {:?} at {}", other.name.value, other.host()),
                    }],
                    remedy: "a device's name is the project's, as `atomos device` names its \
                             certificate (Q-448): give each device its own"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}

/// Each device of each machine `machines` are placed in the project: the
/// network it lies in and the print service's reach to it, derived.
///
/// # Errors
///
/// [`Error::Invalid`] at the devices of a machine of an image project, and
/// at a device in no network of the project; [`Error::Contradiction`] at a
/// device in a network its service's machine is on, naming the machine's
/// line.
pub(super) fn placed(
    project: &Project,
    machines: &mut [(&Entry, String, Config)],
) -> Result<(), Error> {
    for (_, path, config) in machines.iter_mut() {
        let Some(first) = config.hardcopy_devices.first() else {
            continue;
        };
        if matches!(config.management, Management::Image(_)) {
            return Err(Invalid {
                path: path.clone(),
                location: at(&first.name),
                field: FIELD.to_owned(),
                problem: "a print service in a project without a plane".to_owned(),
                expected: "the devices on the machine of a project with a plane that provides \
                           the print service"
                    .to_owned(),
                found: format!("{} devices", config.hardcopy_devices.len()),
                remedy: "a machine without a print service prints by USB alone \
                         (D-20261224-1431): take the devices out, or write the project's \
                         `plane` and let this machine provide the print service its site \
                         prints through"
                    .to_owned(),
            }
            .at());
        }
        let resolved = crate::printing::resolves_locally(config);
        let mut placements = Vec::with_capacity(config.hardcopy_devices.len());
        for device in &config.hardcopy_devices {
            let placement = place(project, path, device)?;
            if let Some(hostname) = device.hostname.as_ref().filter(|_| !resolved) {
                return Err(Invalid {
                    path: path.clone(),
                    location: at(hostname),
                    field: "hardcopy_devices.hostname".to_owned(),
                    problem: "a device by its name on a machine that runs no resolver of its \
                              own"
                    .to_owned(),
                    expected: "the device's address, which no resolver is asked".to_owned(),
                    found: format!("{:?}", hostname.value),
                    remedy: "the print service asks a name of this machine's own resolver on \
                             the loopback, and reaches nothing beside its devices: give the \
                             machine a `dns` block, so that it runs one, or write the device's \
                             address"
                        .to_owned(),
                }
                .at());
            }
            if let Some(attached) = config
                .networks
                .iter()
                .find(|attached| attached.name.value == placement.network)
            {
                let (location, field) = device.placed_at();
                return Err(Contradiction {
                    path: path.clone(),
                    problem: format!(
                        "the print service's machine on its device's network {:?}",
                        placement.network
                    ),
                    primary: Anchor {
                        file: None,
                        location,
                        field: field.to_owned(),
                        note: format!("{:?} lies in {:?}", device.name.value, placement.network),
                    },
                    related: vec![Anchor {
                        file: None,
                        location: at(&attached.name),
                        field: "networks.network".to_owned(),
                        note: format!(
                            "and {} is on {:?}",
                            config.name.value.host_name(),
                            placement.network
                        ),
                    }],
                    remedy: "the service reaches its devices through the router, whose rules \
                             are then their single path (D-20261224-1433): take this machine \
                             off the devices' network, or put the device on a network of its \
                             own"
                    .to_owned(),
                }
                .at());
            }
            placements.push(placement);
        }
        for (device, placement) in config.hardcopy_devices.iter_mut().zip(placements) {
            device.placed = Some(placement);
        }
    }
    Ok(())
}

/// The network of `project` `device`, written in the file `path`, lies in,
/// and the reach to it.
fn place(project: &Project, path: &str, device: &HardcopyDevice) -> Result<Placed, Error> {
    let ranged = || {
        project.networks.iter().filter_map(|network| {
            let range = network.range.as_ref()?;
            let range = parse_cidr(&range.value)?;
            Some((network, (range.first(), range.prefix())))
        })
    };
    let (location, field) = device.placed_at();
    let place = device.place();
    let Some(Place::Hostname(hostname)) = place else {
        // By its address: one its own check read.
        return place
            .and_then(Place::address)
            .and_then(|address| {
                ranged()
                    .find(|(_, range)| crate::printing::inside(address, *range))
                    .map(|(network, _)| Placed {
                        network: network.name.value.clone(),
                        reach: (address, 32),
                    })
            })
            .ok_or_else(|| {
                nowhere(
                    path,
                    (location, field),
                    device,
                    "an address inside none of the project's networks",
                    &ranges(ranged().map(|(network, _)| network)),
                )
            });
    };
    let Some(domain) = &project.domain else {
        return Err(nowhere(
            path,
            (location, field),
            device,
            "a name in a project without a domain, which no network's zone answers",
            &ranges(ranged().map(|(network, _)| network)),
        ));
    };
    ranged()
        .find(|(network, _)| {
            network.own_subdomain().is_some_and(|subdomain| {
                hostname
                    .strip_suffix(&format!(".{}.{}", subdomain.value, domain.value))
                    .is_some_and(|label| !label.is_empty())
            })
        })
        .map_or_else(
            || {
                Err(nowhere(
                    path,
                    (location, field),
                    device,
                    &format!("a name inside no network's zone under {:?}", domain.value),
                    &zones(ranged().map(|(network, _)| network), &domain.value),
                ))
            },
            |(network, range)| {
                // Every address the name may answer is one the service reaches:
                // the range's first and last are both of the local network's.
                let last = Ipv4Addr::from(
                    u32::from(range.0) | u32::MAX.checked_shr(u32::from(range.1)).unwrap_or(0),
                );
                if !local(range.0) || !local(last) {
                    return Err(Invalid {
                        path: path.to_owned(),
                        location,
                        field: field.to_owned(),
                        problem: format!(
                            "a name in {:?}, whose range is outside the local network's ranges",
                            network.name.value
                        ),
                        expected: format!(
                            "a name in a network's zone whose range is {LOCAL_RANGES}"
                        ),
                        found: format!("{:?} at {:?}", device.name.value, device.host()),
                        remedy:
                            "the print service reaches a device of the local network alone, and \
                             refuses any other as it reaches it (decision 0249): put the device \
                             on a network of the project with a private range"
                                .to_owned(),
                    }
                    .at());
                }
                Ok(Placed {
                    network: network.name.value.clone(),
                    reach: range,
                })
            },
        )
}

/// The networks' ranges, as a refusal lists them.
fn ranges<'a>(networks: impl Iterator<Item = &'a ProjectNetwork>) -> String {
    let listed: Vec<String> = networks
        .filter_map(|network| {
            let range = network.range.as_ref()?;
            Some(format!("{} {}", network.name.value, range.value))
        })
        .collect();
    if listed.is_empty() {
        "a network of the project with its range: none has one".to_owned()
    } else {
        format!("an address inside one of {}", listed.join(", "))
    }
}

/// The networks' zones under `domain`, as a refusal lists them.
fn zones<'a>(networks: impl Iterator<Item = &'a ProjectNetwork>, domain: &str) -> String {
    let listed: Vec<String> = networks
        .filter_map(|network| {
            let subdomain = network.own_subdomain()?;
            Some(format!("<name>.{}.{domain}", subdomain.value))
        })
        .collect();
    if listed.is_empty() {
        "a name in a network's zone: none of the project's networks has one".to_owned()
    } else {
        format!("a name in one of {}", listed.join(", "))
    }
}

/// A device in no network of the project, refused at its line, saying
/// both ways to write one.
fn nowhere(
    path: &str,
    (location, field): (Location, &str),
    device: &HardcopyDevice,
    problem: &str,
    expected: &str,
) -> Error {
    Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: format!("{:?} at {:?}", device.name.value, device.host()),
        remedy: "the print service reaches the devices of the project's own networks alone: \
                 write the device's address inside a network's range, or its name inside the \
                 zone of a network that hands addresses out"
            .to_owned(),
    }
    .at()
}
