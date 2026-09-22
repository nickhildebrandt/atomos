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
use crate::schema::{
    Allow, Artefact, Config, KeySource, Network, Pool, Role, Subvolume, Target,
    networks::parse_cidr, storage::SYSTEM_PATHS,
};

/// Check the configuration as a whole.
///
/// # Errors
///
/// Returns the first [`ConfigError::Contradiction`] found.
pub(crate) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    networks_are_named_once(path, config)?;
    provider_networks_have_a_fixed_address(path, config)?;
    provider_addresses_are_host_addresses(path, config)?;
    networks_do_not_overlap(path, config)?;
    ssh_reaches_declared_networks(path, config)?;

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

    files_do_not_overwrite_each_other(path, config)?;
    files_are_not_hidden_by_a_mount(path, config)?;
    files_do_not_fight_a_generated_file(path, config)?;
    files_land_somewhere_that_persists(path, config)?;
    file_ownership_names_an_account_that_exists(path, config)?;

    firewall_rules_name_declared_networks(path, config)?;
    firewall_rules_have_two_ends(path, config)?;
    firewall_pairs_are_stated_once(path, config)?;
    routing_does_not_expose_our_own_networks(path, config)?;

    artefacts_are_asked_for_once(path, config)?;
    a_network_booted_system_has_no_installer(path, config)?;
    Ok(())
}

// --- networks ----------------------------------------------------------

/// Two networks under one name: every later reference means one of them, and
/// which one is an implementation detail nobody should have to know.
fn networks_are_named_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for network in &config.networks {
        let name = network.name.value.as_str();
        let here = location(&network.name);
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two networks are both called {name:?}"),
                primary: Anchor {
                    location: here,
                    field: "networks.name".to_owned(),
                    note: format!("declares {name:?}"),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "networks.name".to_owned(),
                    note: format!("already declared {name:?}"),
                }],
                remedy: "every reference to this name would mean one of the two, and which one \
                         is not something a reader can tell"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(name, here);
    }
    Ok(())
}

/// A provider hands out addresses. It cannot ask for one.
fn provider_networks_have_a_fixed_address(path: &str, config: &Config) -> Result<(), ConfigError> {
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        let address = &network.address.value;
        if address != "dhcp" && address != "pppoe" {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "network {:?} serves the network and also asks it for an address",
                network.name.value
            ),
            primary: Anchor {
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: we are this network, and we run its DHCP server".to_owned(),
            },
            related: vec![Anchor {
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!("{address}: we ask somebody else for an address"),
            }],
            remedy: "give the provider a fixed address with a prefix length, such as \
                     192.168.10.1/24; there is nobody else on this network to ask"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// The network address and the broadcast address are not addresses a host can
/// hold, and a `/31` or `/32` has no room for clients at all.
fn provider_addresses_are_host_addresses(path: &str, config: &Config) -> Result<(), ConfigError> {
    // Providers whose address parses. Level one accepts only `dhcp`, `pppoe`
    // or a CIDR, and the dynamic forms were rejected for a provider just
    // above, so in practice that is all of them -- selecting in the loop
    // header rather than guarding inside it keeps that fact from becoming a
    // branch nothing can reach.
    let providers = config
        .networks
        .iter()
        .filter(|n| n.role.value == Role::Provider)
        .filter_map(|n| parse_cidr(&n.address.value).map(|(o, p)| (n, o, p)));

    for (network, octets, prefix) in providers {
        let problem = if prefix >= 31 {
            Some(format!(
                "a /{prefix} has no room for anyone to be handed an address"
            ))
        } else {
            let address = u32::from_be_bytes(octets);
            let mask = u32::MAX << (32 - u32::from(prefix));
            if address == address & mask {
                Some("this is the network address, which no host holds".to_owned())
            } else if address == (address & mask) | !mask {
                Some("this is the broadcast address, which no host holds".to_owned())
            } else {
                None
            }
        };

        let Some(problem) = problem else { continue };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "network {:?} cannot serve from {}",
                network.name.value, network.address.value
            ),
            primary: Anchor {
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: problem,
            },
            related: vec![Anchor {
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: this address is where clients will look for us".to_owned(),
            }],
            remedy: "give the interface a host address inside the range, conventionally the \
                     first one"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Overlapping ranges make routing ambiguous, and the ambiguity shows up as
/// traffic going to the wrong place under load rather than as an error.
fn networks_do_not_overlap(path: &str, config: &Config) -> Result<(), ConfigError> {
    let ranges: Vec<(&Network, u32, u32)> = config
        .networks
        .iter()
        .filter_map(|n| {
            let (octets, prefix) = parse_cidr(&n.address.value)?;
            let address = u32::from_be_bytes(octets);
            let mask = u32::MAX << (32 - u32::from(prefix));
            Some((n, address & mask, mask))
        })
        .collect();

    for (index, (network, base, mask)) in ranges.iter().enumerate() {
        for (other, other_base, other_mask) in ranges.iter().take(index) {
            // Two ranges overlap when one contains the other, so they are
            // compared under the *less* specific of the two masks -- the one
            // with fewer bits set. Using the more specific mask would miss a
            // subnet sitting inside a larger one, which is the common case.
            let wider = mask.min(other_mask);
            if base & wider != other_base & wider {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "networks {:?} and {:?} cover the same addresses",
                    other.name.value, network.name.value
                ),
                primary: Anchor {
                    location: location(&network.address),
                    field: "networks.address".to_owned(),
                    note: network.address.value.clone(),
                },
                related: vec![Anchor {
                    location: location(&other.address),
                    field: "networks.address".to_owned(),
                    note: other.address.value.clone(),
                }],
                remedy: "an address in the overlap belongs to both networks, so which one \
                         carries it is decided by routing order rather than by this file"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

// --- ssh ---------------------------------------------------------------

/// A service cannot answer on a network the file never describes.
fn ssh_reaches_declared_networks(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(ssh) = &config.ssh else {
        return Ok(());
    };
    for wanted in &ssh.reachable_from {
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
    let mut pairs = Vec::with_capacity(ssh.users.len());
    for granted in &ssh.users {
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
fn keys_are_served_by_something(path: &str, config: &Config) -> Result<(), ConfigError> {
    for account in &config.users {
        let Some(first_key) = account.ssh_keys.first() else {
            continue;
        };
        let granted = config
            .ssh
            .as_ref()
            .is_some_and(|ssh| ssh.users.iter().any(|u| u.name.value == account.name.value));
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

fn location<T>(spanned: &serde_saphyr::Spanned<T>) -> Location {
    Location {
        line: spanned.defined.line(),
        column: spanned.defined.column(),
    }
}

// --- storage -----------------------------------------------------------

/// Every pool and subvolume in the file, flattened, because most of the
/// storage contradictions are between pools rather than inside one.
fn subvolumes(config: &Config) -> impl Iterator<Item = (&Pool, &Subvolume)> {
    config
        .storage
        .iter()
        .flat_map(|s| &s.pools)
        .flat_map(|pool| pool.subvolumes.iter().map(move |sub| (pool, sub)))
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
            remedy: if declared {
                "give the pool two disks, or accept detection without repair by setting \
                 enforce_integrity: false"
                    .to_owned()
            } else {
                "integrity enforcement is on by default, because detection without repair is \
                 not integrity. Give the pool two disks, or set enforce_integrity: false to \
                 say in the file that errors will be found and not fixed"
                    .to_owned()
            },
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
    let mut seen: BTreeMap<&str, (Location, &str)> = BTreeMap::new();
    for (pool, subvolume) in subvolumes(config) {
        let mount = subvolume.mount.value.as_str();
        if let Some((there, other_pool)) = seen.get(mount) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two subvolumes are both mounted at {mount}"),
                primary: Anchor {
                    location: location(&subvolume.mount),
                    field: "storage.pools.subvolumes.mount".to_owned(),
                    note: format!("from pool {:?}", pool.name.value),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "storage.pools.subvolumes.mount".to_owned(),
                    note: format!("from pool {other_pool:?}"),
                }],
                remedy: "whichever mounts second hides the first, and the file does not say \
                         which that is"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(
            mount,
            (location(&subvolume.mount), pool.name.value.as_str()),
        );
    }
    Ok(())
}

/// A mount point inside another pool's mount point. Legitimate within one pool,
/// because the pool mounts or does not as a unit. Across pools it means the
/// inner data disappears whenever the outer pool is missing or degraded, and
/// nothing reports that -- the directory is simply empty.
fn mount_points_do_not_cross_pools(path: &str, config: &Config) -> Result<(), ConfigError> {
    let all: Vec<(&Pool, &Subvolume)> = subvolumes(config).collect();
    for (pool, subvolume) in &all {
        for (other_pool, other) in &all {
            if std::ptr::eq(*pool, *other_pool) {
                continue;
            }
            let inner = subvolume.mount.value.as_str();
            let outer = other.mount.value.as_str();
            let nested = outer != "/" && inner.starts_with(&format!("{outer}/"));
            if !nested {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{inner} is inside {outer}, and they are on different pools"),
                primary: Anchor {
                    location: location(&subvolume.mount),
                    field: "storage.pools.subvolumes.mount".to_owned(),
                    note: format!("{inner}, from pool {:?}", pool.name.value),
                },
                related: vec![Anchor {
                    location: location(&other.mount),
                    field: "storage.pools.subvolumes.mount".to_owned(),
                    note: format!("{outer}, from pool {:?}", other_pool.name.value),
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
    for (pool, subvolume) in subvolumes(config) {
        let mount = subvolume.mount.value.as_str();
        let clash = SYSTEM_PATHS.iter().find(|system| {
            **system == mount || (**system != "/" && mount.starts_with(&format!("{system}/")))
        });
        let Some(system) = clash else { continue };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("pool {:?} mounts data over {mount}", pool.name.value),
            primary: Anchor {
                location: location(&subvolume.mount),
                field: "storage.pools.subvolumes.mount".to_owned(),
                note: if *system == mount {
                    format!("{mount} belongs to the image")
                } else {
                    format!("{mount} is inside {system}, which belongs to the image")
                },
            },
            related: Vec::new(),
            remedy: "the root filesystem is a read-only squashfs in RAM and the image owns \
                     these paths; mounting over one hides the running system. Persistent data \
                     belongs under /srv, /var/lib or /home"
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
        for (pool, subvolume) in subvolumes(config) {
            let mount = subvolume.mount.value.as_str();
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
                    location: location(&subvolume.mount),
                    field: "storage.pools.subvolumes.mount".to_owned(),
                    note: format!("{mount} is mounted from pool {:?}", pool.name.value),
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
            remedy: format!(
                "which one survives depends on the order the builder runs them in. Remove the \
                 copy and let {owner_field} describe it, or remove {owner_field}"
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
        "/etc/ssh/sshd_config.d/10-atomos.conf" => config.ssh.as_ref().map(|_| ("ssh", None)),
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

/// A rule about a network the file never describes.
fn firewall_rules_name_declared_networks(path: &str, config: &Config) -> Result<(), ConfigError> {
    for rule in &config.firewall {
        for (end, field) in [(&rule.from, "firewall.from"), (&rule.to, "firewall.to")] {
            if config.networks.iter().any(|n| n.name.value == end.value) {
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
                    "a firewall rule names a network called {:?}, which is not declared",
                    end.value
                ),
                primary: Anchor {
                    location: location(end),
                    field: field.to_owned(),
                    note: format!("names {:?}", end.value),
                },
                related: Vec::new(),
                remedy: if known.is_empty() {
                    "no networks are declared at all; add them under `networks`".to_owned()
                } else {
                    format!("the declared networks are: {}", known.join(", "))
                },
            }
            .at());
        }
    }
    Ok(())
}

/// A rule from a network to itself. Traffic inside one network does not pass
/// through us, so the rule describes nothing and a reader will assume it does.
fn firewall_rules_have_two_ends(path: &str, config: &Config) -> Result<(), ConfigError> {
    for rule in &config.firewall {
        if rule.from.value != rule.to.value {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("a firewall rule goes from {:?} to itself", rule.from.value),
            primary: Anchor {
                location: location(&rule.from),
                field: "firewall.from".to_owned(),
                note: rule.from.value.clone(),
            },
            related: vec![Anchor {
                location: location(&rule.to),
                field: "firewall.to".to_owned(),
                note: "the same network".to_owned(),
            }],
            remedy: "traffic within one network does not pass through this host, so the rule \
                     has no effect -- and reads as though it does"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// The same ordered pair twice. One of the two decides, and the file does not
/// say which.
fn firewall_pairs_are_stated_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<(&str, &str), Location> = BTreeMap::new();
    for rule in &config.firewall {
        let pair = (rule.from.value.as_str(), rule.to.value.as_str());
        if let Some(there) = seen.get(&pair) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{} to {} is decided twice", pair.0, pair.1),
                primary: Anchor {
                    location: location(&rule.allow),
                    field: "firewall.allow".to_owned(),
                    note: format!("{:?}", rule.allow.value),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "firewall.allow".to_owned(),
                    note: "already decided here".to_owned(),
                }],
                remedy: "keep one. If they disagree, the file does not say which wins".to_owned(),
            }
            .at());
        }
        seen.insert(pair, location(&rule.allow));
    }
    Ok(())
}

/// `allow: all` is the router case and it has a direction: a network we run,
/// out to a network we merely join.
///
/// The reverse exposes the infrastructure services that live on a network we
/// provide — DNS, DHCP and NTP — to a network we do not control. Master prompt
/// section 12 says those can never be opened outward at all, and the way to
/// keep that true is to make the configuration unable to say it, rather than
/// to allow it and regret it.
fn routing_does_not_expose_our_own_networks(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let role_of = |name: &str| {
        config
            .networks
            .iter()
            .find(|n| n.name.value == name)
            .map(|n| n.role.value)
    };

    // Rules that permit everything, with both roles resolved.
    // firewall_rules_name_declared_networks ran first, so both endpoints
    // exist; selecting here rather than guarding inside keeps that from
    // becoming a branch nothing can reach.
    let permissive = config
        .firewall
        .iter()
        .filter(|r| r.allow.value == Allow::All)
        .filter_map(|r| {
            let from_role = role_of(&r.from.value)?;
            let to_role = role_of(&r.to.value)?;
            Some((r, from_role, to_role))
        });

    for (rule, from_role, to_role) in permissive {
        if from_role == Role::Provider && to_role == Role::Participant {
            continue;
        }

        let why = if to_role == Role::Provider {
            format!(
                "{} is a network we provide, so routing everything into it reaches its DNS, \
                 DHCP and NTP",
                rule.to.value
            )
        } else {
            format!(
                "{} is a network we only join, so routing everything out of it is inbound \
                 traffic from somewhere we do not control",
                rule.from.value
            )
        };

        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "routing everything from {} to {} opens more than it looks like",
                rule.from.value, rule.to.value
            ),
            primary: Anchor {
                location: location(&rule.allow),
                field: "firewall.allow".to_owned(),
                note: why,
            },
            related: vec![
                Anchor {
                    location: location(&rule.from),
                    field: "firewall.from".to_owned(),
                    note: role_name(from_role).to_owned(),
                },
                Anchor {
                    location: location(&rule.to),
                    field: "firewall.to".to_owned(),
                    note: role_name(to_role).to_owned(),
                },
            ],
            remedy: "`allow: all` goes from a network we provide out to one we join. To make \
                     a service reachable, say so on the service with reachable_from -- that \
                     is the one way to open a port, and it cannot reach DNS, DHCP or NTP"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// The role as the configuration spells it, not as Rust spells it: a reader
/// who sees `Participant` in an error has to go and check whether that is a
/// value they can write.
fn role_name(role: Role) -> &'static str {
    match role {
        Role::Participant => "participant",
        Role::Provider => "provider",
    }
}

// --- delivery ----------------------------------------------------------

/// The same artefact twice. Harmless to build and a sign the reader and the
/// writer disagree about what the list means.
fn artefacts_are_asked_for_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for artefact in &config.output {
        let name = artefact.value.as_str();
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{name} is asked for twice"),
                primary: Anchor {
                    location: location(artefact),
                    field: "output".to_owned(),
                    note: name.to_owned(),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "output".to_owned(),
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
        .output
        .iter()
        .find(|a| a.value == Artefact::LiveInstaller)
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "a network-booted system is asked to ship an installer".to_owned(),
            primary: Anchor {
                location: location(live),
                field: "output".to_owned(),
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

/// A copied file owned by a name no account creates. The copy would succeed
/// and the file would end up owned by whatever the name resolved to, which on
/// a system that does not have it is nobody.
///
/// A numeric id is passed through untouched: there is nothing in the
/// configuration to check it against, and inventing a check would mean
/// inventing an answer.
fn file_ownership_names_an_account_that_exists(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    for file in &config.files {
        for (declared, field, kind) in [
            (file.owner.as_ref(), "files.owner", "owner"),
            (file.group.as_ref(), "files.group", "group"),
        ] {
            let Some(name) = declared else { continue };
            if name.value.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if name.value == "root" {
                continue;
            }
            let exists = match kind {
                "owner" => config.users.iter().any(|u| u.name.value == name.value),
                _ => config
                    .users
                    .iter()
                    .any(|u| u.groups.iter().any(|g| g.value == name.value)),
            };
            if exists {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{} is given to {:?}, which this image does not create",
                    file.to.value, name.value
                ),
                primary: Anchor {
                    location: location(name),
                    field: field.to_owned(),
                    note: format!("names {:?}", name.value),
                },
                related: vec![Anchor {
                    location: location(&file.to),
                    field: "files.to".to_owned(),
                    note: "the file copied here".to_owned(),
                }],
                remedy: format!(
                    "declare the {kind} under `users`, use a numeric id if it is created by a \
                     package, or leave it out and the file stays root's"
                ),
            }
            .at());
        }
    }
    Ok(())
}
