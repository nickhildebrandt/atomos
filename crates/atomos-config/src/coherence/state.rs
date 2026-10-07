// SPDX-License-Identifier: Apache-2.0

//! Where a service keeps what it keeps (Q-093).
//!
//! The writable layer is in memory. A service's state directory on it outlives
//! the service restarting and is gone at the next boot, so `state: true` alone
//! would be a promise the machine breaks every time it starts. What keeps state
//! is a subvolume: one a service names, mounted where the service keeps its
//! state, or one whose own mount covers that place.
//!
//! A subvolume a service names is mounted where that service's state is, and
//! nowhere else: the service's name is the path, so the subvolume has no
//! `mount` of its own -- one place per thing (§11c).

use std::collections::BTreeMap;

use super::{Anchor, mounted};
use crate::error::{ConfigError, Contradiction, Location};
use crate::schema::{Config, Service, Subvolume, Target, at as location};

/// Every check about where a service's state lives.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    nothing_is_kept_on_a_machine_with_no_disk(path, config)?;
    a_named_subvolume_is_declared_once(path, config)?;
    a_subvolume_is_one_services(path, config)?;
    a_subvolume_is_mounted_somewhere(path, config)?;
    state_is_kept_on_a_subvolume(path, config)?;
    Ok(())
}

/// The anchor for whatever gives a service its state: the subvolume it names,
/// or `state: true`.
fn what_keeps(service: &Service) -> Option<(Location, &'static str)> {
    service
        .subvolume
        .as_ref()
        .map(|named| (location(named), "services.subvolume"))
        .or_else(|| {
            service
                .keeps_state()
                .map(|state| (location(state), "services.state"))
        })
}

/// A network-booted machine has no disk, so nothing it keeps outlives a boot.
fn nothing_is_kept_on_a_machine_with_no_disk(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let Some(target) = &config.target else {
        return Ok(());
    };
    if target.value != Target::NetworkBoot {
        return Ok(());
    }
    for service in &config.services {
        let Some((at, field)) = what_keeps(service) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} keeps state on a machine that keeps nothing between boots",
                service.name.value
            ),
            primary: Anchor {
                location: at,
                field: field.to_owned(),
                note: "somewhere to keep what it writes".to_owned(),
            },
            related: vec![Anchor {
                location: location(target),
                field: "target".to_owned(),
                note: "network_boot: there is no disk, and the writable layer is memory".to_owned(),
            }],
            remedy: "a network-booted machine starts from its image every time. Keep the state \
                     on another machine the service reaches, or take the line out"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// The subvolumes a service could mean by a name, wherever they are.
fn named<'a>(config: &'a Config, name: &str) -> Vec<&'a Subvolume> {
    config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .flat_map(|pool| &pool.subvolumes)
        .filter(|subvolume| subvolume.name.value == name)
        .collect()
}

/// The name is a declared subvolume's, it is only one subvolume's, and that
/// subvolume waits for the service rather than being mounted somewhere already.
fn a_named_subvolume_is_declared_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    for service in &config.services {
        let Some(name) = &service.subvolume else {
            continue;
        };
        let primary = Anchor {
            location: location(name),
            field: "services.subvolume".to_owned(),
            note: format!("names {:?}", name.value),
        };
        let found = named(config, &name.value);
        let (problem, related, remedy) = match found.as_slice() {
            [] => (
                format!(
                    "{:?} keeps its state on a subvolume nobody declares",
                    service.name.value
                ),
                Vec::new(),
                format!(
                    "declare it under storage.pools[].subvolumes, with a name and no mount -- \
                     the service decides where it goes. Declared: {}",
                    declared(config)
                ),
            ),
            [one] => match &one.mount {
                None => continue,
                Some(mount) => (
                    format!(
                        "{:?} names a subvolume that is mounted somewhere of its own",
                        service.name.value
                    ),
                    vec![Anchor {
                        location: location(mount),
                        field: "storage.pools.subvolumes.mount".to_owned(),
                        note: format!("mounts {:?} at {}", name.value, mount.value),
                    }],
                    format!(
                        "a subvolume a service keeps its state on is mounted where that state \
                         is, {}: take its mount out, and the service's name says where it goes",
                        service.state_path()
                    ),
                ),
            },
            [first, second, ..] => (
                format!("two subvolumes are called {:?}", name.value),
                vec![
                    Anchor {
                        location: location(&first.name),
                        field: "storage.pools.subvolumes.name".to_owned(),
                        note: "one".to_owned(),
                    },
                    Anchor {
                        location: location(&second.name),
                        field: "storage.pools.subvolumes.name".to_owned(),
                        note: "and another, in another pool".to_owned(),
                    },
                ],
                "the service names one of them and the file does not say which: give one of \
                 them another name"
                    .to_owned(),
            ),
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem,
            primary,
            related,
            remedy,
        }
        .at());
    }
    Ok(())
}

/// One service's state on one subvolume: two services sharing it would read
/// what the other wrote, which is the thing a state directory of one's own is
/// there to prevent.
fn a_subvolume_is_one_services(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, &Service> = BTreeMap::new();
    for service in &config.services {
        let Some(name) = &service.subvolume else {
            continue;
        };
        if let Some(first) = seen.get(name.value.as_str()) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two services keep their state on {:?}", name.value),
                primary: Anchor {
                    location: location(name),
                    field: "services.subvolume".to_owned(),
                    note: format!("{:?}", service.name.value),
                },
                related: first
                    .subvolume
                    .iter()
                    .map(|there| Anchor {
                        location: location(there),
                        field: "services.subvolume".to_owned(),
                        note: format!("and {:?}", first.name.value),
                    })
                    .collect(),
                remedy: "a subvolume is mounted where one service keeps its state; give each \
                         service a subvolume of its own"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(name.value.as_str(), service);
    }
    Ok(())
}

/// A subvolume with no mount that no service names is made and never mounted.
fn a_subvolume_is_mounted_somewhere(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mounted = mounted(config);
    for subvolume in config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .flat_map(|pool| &pool.subvolumes)
    {
        if mounted
            .iter()
            .any(|one| std::ptr::eq(one.subvolume, subvolume))
        {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("subvolume {:?} is mounted nowhere", subvolume.name.value),
            primary: Anchor {
                location: location(&subvolume.name),
                field: "storage.pools.subvolumes.name".to_owned(),
                note: "has no mount, and no service names it".to_owned(),
            },
            related: Vec::new(),
            remedy: "give it a mount, or name it from the service whose state it holds with \
                     `subvolume:`"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// `state: true` is kept on a subvolume, or it is kept in memory and gone at
/// the next boot -- and a subvolume a service names is its state, so it does
/// not also say it keeps none.
fn state_is_kept_on_a_subvolume(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mounted = mounted(config);
    for service in &config.services {
        if let (Some(subvolume), Some(state)) = (&service.subvolume, &service.state)
            && !state.value
        {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} keeps no state and names a subvolume to keep it on",
                    service.name.value
                ),
                primary: Anchor {
                    location: location(state),
                    field: "services.state".to_owned(),
                    note: "false: nothing to keep".to_owned(),
                },
                related: vec![Anchor {
                    location: location(subvolume),
                    field: "services.subvolume".to_owned(),
                    note: "somewhere to keep it".to_owned(),
                }],
                remedy: "a subvolume gives the service its state directory; take out one line \
                         or the other"
                    .to_owned(),
            }
            .at());
        }
        let Some(state) = service.keeps_state() else {
            continue;
        };
        if service.subvolume.is_some() {
            continue;
        }
        let kept = service.state_path();
        if mounted
            .iter()
            .any(|one| kept == one.path || kept.starts_with(&format!("{}/", one.path)))
        {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} keeps its state in memory, and it is gone at the next boot",
                service.name.value
            ),
            primary: Anchor {
                location: location(state),
                field: "services.state".to_owned(),
                note: format!("{kept}, on the writable layer"),
            },
            related: Vec::new(),
            remedy: format!(
                "name a subvolume to keep it on -- `subvolume: {}`, declared under \
                 storage.pools[].subvolumes with no mount of its own -- and atomos mounts it at \
                 {kept}",
                service.name.value
            ),
        }
        .at());
    }
    Ok(())
}

/// The subvolumes the file declares, for a message that names them.
fn declared(config: &Config) -> String {
    let names: Vec<&str> = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .flat_map(|pool| &pool.subvolumes)
        .map(|subvolume| subvolume.name.value.as_str())
        .collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}
