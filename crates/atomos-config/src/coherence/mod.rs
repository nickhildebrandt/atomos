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

pub(crate) mod acknowledge;
pub(crate) mod claims;
mod desktop;
mod dyndns;
mod firewall;
mod kiosk;
mod networks;
mod operator_tests;
mod services;
mod users;
mod vault;
mod wireguard;

use std::collections::BTreeMap;

use crate::error::{Anchor, Contradiction, Error, Location};
use crate::schema::dns::{RESILIENT, Resolution, Told};
use crate::schema::networks::parse_octets;
use crate::schema::storage::{Mounted, hides_the_system};
use crate::schema::{Config, Target, at as location};

pub(crate) use firewall::a_network_s_ceilings_have_connections_to_hold;
pub(crate) use networks::a_subdomain_hides;

/// Check the configuration as a whole.
///
/// # Errors
///
/// Returns the first [`Error::Contradiction`] found.
pub(crate) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    acknowledge::validate(path, &config.acknowledge)?;
    let judged = claims::judged(path, config)?;
    atomos_s_own_programs_do_not_clash(path, config, &judged)?;
    networks::validate(path, config)?;
    firewall::validate(path, config)?;
    wireguard::validate(path, config, &judged)?;
    ssh_reaches_declared_networks(path, config)?;

    // Resolving once and reusing the pairs is not only tidier: it is what
    // keeps the later checks from having to handle an account that cannot be
    // missing, which would be a branch nothing could ever reach.
    granted_accounts_exist(path, config)?;

    pools_are_named_once(path, config)?;
    datasets_are_named_once_per_pool(path, config)?;
    mount_points_are_not_shared(path, config)?;
    mount_points_do_not_cross_pools(path, config)?;
    mount_points_do_not_hide_the_system(path, config)?;
    pools_are_mounted_somewhere(path, config)?;

    files_are_not_covered_at_boot(path, config, &judged)?;
    files_do_not_overwrite_each_other(path, config, &judged)?;
    files_do_not_fight_a_generated_file(path, config, &judged)?;
    a_copy_replaces_only_what_no_block_describes(path, config)?;
    users::validate(path, config)?;

    a_service_user_is_not_a_person(path, config)?;
    a_service_user_has_no_way_in(path, config)?;
    operator_tests::validate(path, config)?;
    services::validate(path, config, &judged)?;
    inward_services_know_their_subnet(path, config)?;
    kiosk::validate(path, config)?;
    desktop::validate(path, config)?;

    updates_name_its_networks(path, config)?;
    a_vm_is_sized_by_its_image(path, config)?;
    vault::validate(path, config)?;
    // After the vault, so that what the block refers to is held to the
    // vault's rules before the block is refused as not built.
    dyndns::validate(path, config)?;
    crate::schema::cryptography::for_a_resolver(path, config)?;

    // Last, because it is the one a file gets to only after everything else
    // about it holds: a configuration whose networks contradict each other has
    // a more useful thing to be told first.
    a_machine_that_serves_dns_says_where_it_asks(path, config)?;
    every_resolver_is_reached(path, config)?;
    resolvers_are_two_different_machines(path, config)?;
    a_resolver_is_not_this_machine(path, config)?;
    Ok(())
}

// --- networks ----------------------------------------------------------

/// A machine that serves a network answers for the names on it and has to ask
/// somebody about everything else -- where it has a way out to ask through.
///
/// That somebody is the operator's decision — their network, their contract —
/// so it is a field rather than something this project picks. A served network
/// with nothing behind it is a network whose clients are told to use a
/// resolver that answers only for the names it already knows. A machine with
/// no way out has nobody to ask, and needs no block (Q-268): it answers its
/// own names, and refuses every other at once. A network whose `without`
/// leaves its DNS out (roadmap M3.172) has its names answered by nobody
/// here, and asks nothing of this machine's resolver.
fn a_machine_that_serves_dns_says_where_it_asks(path: &str, config: &Config) -> Result<(), Error> {
    let Some(serves) = config.first_serving(crate::schema::networks::Served::Dns) else {
        return Ok(());
    };
    if config.dns.is_some()
        || !config
            .networks
            .iter()
            .any(|n| n.reaches_internet().is_some())
    {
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
            file: None,
            location: location(&serves.role),
            field: "networks.role".to_owned(),
            note: "this machine answers DNS on this network".to_owned(),
        },
        related: vec![Anchor {
            file: None,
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

/// Whether the machine holds a fixed address on `network` and joins it:
/// what no DHCP server tells a resolver to.
fn fixed(network: &crate::schema::networks::Network) -> bool {
    matches!(network.told(), Told::ByItsProvider(_) | Told::Nothing)
}

/// A machine that runs no network asks a resolver somebody tells it of: a
/// DHCP server or a PPPoE session, the project's provider of a network it
/// holds a fixed address on -- its address -- or its own `dns.upstream`.
/// One with a way out through a fixed address and told of none has no
/// resolver at all, and nothing it asks by name answers: its clock's servers
/// are names. A machine with no way out asks nothing beyond its networks.
/// Checked once the project's providers are introduced, as which networks
/// they run, and which are a machine's way out, is the project's.
///
/// # Errors
///
/// [`Error::Contradiction`] at the first fixed address.
pub(crate) fn told_a_resolver(path: &str, config: &Config) -> Result<(), Error> {
    let Some(first) = config
        .networks
        .iter()
        .find(|network| fixed(network) && network.reaches_internet().is_some())
    else {
        return Ok(());
    };
    if !matches!(config.resolution(), Resolution::Absent) {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "nothing tells this machine a resolver to ask".to_owned(),
        primary: Anchor {
            file: None,
            location: location(&first.address),
            field: "networks.address".to_owned(),
            note: format!(
                "a fixed address on {:?}, its way out: nothing tells it a resolver",
                first.name.value
            ),
        },
        related: Vec::new(),
        remedy: format!(
            "a fixed address is told no resolver: write {RESILIENT} resolvers for it to ask in \
             `dns.upstream` -- asked by a resolver of its own that checks every answer's \
             signatures, so resolvers that pass them on, as public validating ones do and many \
             a router's forwarder does not -- or let the project's machine that runs the \
             network provide it, which tells its address where it serves the network's names \
             (its `without` does not leave `dns` out)"
        ),
    }
    .at())
}

/// Every resolver is one the machine has a way to (Q-268): through its way
/// out, or on a network of its own. One nothing reaches is a resolver every
/// query waits for, until it gives up -- and a machine with no way out
/// answers its own names without one.
fn every_resolver_is_reached(path: &str, config: &Config) -> Result<(), Error> {
    let Some(dns) = config.dns.as_ref().map(|dns| &dns.value) else {
        return Ok(());
    };
    let Some(unreached) = dns
        .upstream
        .iter()
        .find(|resolver| !crate::schema::dns::reached(config, &resolver.value))
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "nothing on this machine reaches the resolver {:?}: no network of its holds the \
             address, and none is its way out",
            unreached.value
        ),
        primary: Anchor {
            file: None,
            location: location(unreached),
            field: "dns.upstream".to_owned(),
            note: "every query would wait for it".to_owned(),
        },
        related: Vec::new(),
        remedy: "name resolvers on one of its networks, or say what the internet is to the \
                 network it goes out by, `internet: outbound` or `exposed` -- or, where it has \
                 no way out, take the block out: it then answers its own names and refuses \
                 every other at once"
            .to_owned(),
    }
    .at())
}

/// Two resolvers, and two *different* ones.
///
/// The same address twice is a list of length two and a single point of
/// failure, which is the one thing asking for two was about.
fn resolvers_are_two_different_machines(path: &str, config: &Config) -> Result<(), Error> {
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
                file: None,
                location: location(again),
                field: "dns.upstream".to_owned(),
                note: "the same resolver again".to_owned(),
            },
            related: vec![Anchor {
                file: None,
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
fn a_resolver_is_not_this_machine(path: &str, config: &Config) -> Result<(), Error> {
    let Some(dns) = config.dns.as_ref().map(|dns| &dns.value) else {
        return Ok(());
    };
    let own = config.networks.iter().filter_map(|network| {
        let fixed = network.address.value.fixed()?;
        let address = u32::from(fixed.host());
        let broadcast = (fixed.prefix() <= 30).then(|| u32::from(fixed.last()));
        Some((network, address, broadcast))
    });
    for (network, address, broadcast) in own {
        let found = dns.upstream.iter().find_map(|resolver| {
            let asked = u32::from_be_bytes(parse_octets(&resolver.value)?);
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
                file: None,
                location: location(resolver),
                field: "dns.upstream".to_owned(),
                note: "asked about every name this machine does not know".to_owned(),
            },
            related: vec![Anchor {
                file: None,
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

/// The mend of a network named that `config` does not declare, `wanted`:
/// the declared network nearest the name first, where one is
/// ([`atomos_yaml::near`]), then every network declared -- or that none is.
pub(super) fn declared_networks(config: &Config, wanted: &str) -> String {
    let known: Vec<&str> = config
        .networks
        .iter()
        .map(|network| network.name.value.as_str())
        .collect();
    if known.is_empty() {
        return "no networks are declared at all; add one under `networks`".to_owned();
    }
    let nearest = atomos_yaml::near::nearest(wanted, known.iter().copied());
    let declared = format!("the declared networks are: {}", known.join(", "));
    if nearest.is_empty() {
        declared
    } else {
        format!(
            "did you mean {}? {declared}",
            atomos_yaml::near::either(&nearest)
        )
    }
}

// --- ssh ---------------------------------------------------------------

/// A service cannot answer on a network the file never describes.
fn ssh_reaches_declared_networks(path: &str, config: &Config) -> Result<(), Error> {
    let Some(ssh) = &config.ssh else {
        return Ok(());
    };
    for wanted in &ssh.reachable_from.value {
        if config.networks.iter().any(|n| n.name.value == wanted.value) {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh answers on a network called {:?}, which is not declared",
                wanted.value
            ),
            primary: Anchor {
                file: None,
                location: location(wanted),
                field: "ssh.reachable_from".to_owned(),
                note: format!("names {:?}", wanted.value),
            },
            related: Vec::new(),
            remedy: declared_networks(config, &wanted.value),
        }
        .at());
    }
    Ok(())
}

/// An inward service on a network the internet is behind, and does not
/// reach into, is accepted from the network's own subnet alone (Q-330):
/// behind a router that translates addresses, IPv4 is shielded and IPv6
/// often is not, and a machine never relies on somebody else's firewall
/// alone. A subnet nobody wrote cannot be accepted from.
fn inward_services_know_their_subnet(path: &str, config: &Config) -> Result<(), Error> {
    let openings = crate::openings::openings(config);
    for network in &config.networks {
        let Some(internet) = network
            .internet
            .as_ref()
            .filter(|internet| internet.value == crate::schema::networks::Internet::Outbound)
        else {
            continue;
        };
        if network.inward_subnet().is_some() {
            continue;
        }
        let Some(opening) = openings
            .iter()
            .find(|opening| opening.network() == network.name.value)
        else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?}, which the internet is behind, opens {}/{} -- {} -- and nothing says the \
                 subnet it is accepted from",
                network.name.value,
                opening.protocol().word(),
                opening.port(),
                opening.because()
            ),
            primary: Anchor {
                file: None,
                location: location(internet),
                field: "networks.internet".to_owned(),
                note: "outbound: an inward service here is accepted from the network's subnet \
                       alone"
                    .to_owned(),
            },
            related: vec![Anchor {
                file: None,
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!(
                    "{}: the subnet is the router's to say, and not known when the image is \
                     built",
                    network.address.value
                ),
            }],
            remedy: "write the network's range, e.g. `range: 192.168.1.0/24`: accepting every \
                     source on the interface would trust somebody else's router to keep the \
                     internet out, which it does for IPv4 alone, if at all"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

// --- identity ----------------------------------------------------------

// --- services ----------------------------------------------------------

/// A service user is not a person, and neither half of that is a default.
///
/// The marker decides six things at once (§12b), and two of the fields a person
/// has contradict it outright: a shell and a set of keys are both ways in, and a
/// service user has none. Refused rather than ignored, because a key nobody ever
/// uses is a key nobody notices either.
fn a_service_user_is_not_a_person(path: &str, config: &Config) -> Result<(), Error> {
    for user in config.users.iter().filter(|user| user.is_a_service()) {
        if let Some(shell) = &user.shell {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} is a service user and declares a login shell",
                    user.name.value
                ),
                primary: Anchor {
                    file: None,
                    location: location(&user.service),
                    field: "users.service".to_owned(),
                    note: "a service user has no shell at all".to_owned(),
                },
                related: vec![Anchor {
                    file: None,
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

/// A service user granted SSH access is a way in nobody should have.
fn a_service_user_has_no_way_in(path: &str, config: &Config) -> Result<(), Error> {
    for user in config.users.iter().filter(|user| user.is_a_service()) {
        // Access granted to it in the `ssh` block.
        let granted = config
            .ssh
            .as_ref()
            .and_then(|ssh| {
                ssh.users
                    .value
                    .iter()
                    .find(|granted| granted.user.value == user.name.value)
            })
            .map(|granted| &granted.user);
        if let Some(granted) = granted {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} is a service user and is granted SSH access",
                    user.name.value
                ),
                primary: Anchor {
                    file: None,
                    location: location(&user.service),
                    field: "users.service".to_owned(),
                    note: "a service user has no shell and no keys".to_owned(),
                },
                related: vec![Anchor {
                    file: None,
                    location: location(granted),
                    field: "ssh.users.user".to_owned(),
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

/// Refuse access granted to an account nobody creates.
fn granted_accounts_exist(path: &str, config: &Config) -> Result<(), Error> {
    let Some(ssh) = &config.ssh else {
        return Ok(());
    };
    for granted in &ssh.users.value {
        // Root is every image's, with no entry under `users`: its keys are
        // the ones the `ssh` block gives it, as everybody's are (Q-178, Q-250).
        if granted.user.value == "root" {
            continue;
        }
        if config
            .users
            .iter()
            .any(|u| u.name.value == granted.user.value)
        {
            continue;
        }
        let known: Vec<&str> = config.users.iter().map(|u| u.name.value.as_str()).collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh grants access to {:?}, which no account creates",
                granted.user.value
            ),
            primary: Anchor {
                file: None,
                location: location(&granted.user),
                field: "ssh.users.user".to_owned(),
                note: format!("grants access to {:?}", granted.user.value),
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
    Ok(())
}

// --- storage -----------------------------------------------------------

/// Every dataset that is mounted, with where, flattened, because most of
/// the storage contradictions are between pools rather than inside one.
fn mounted(config: &Config) -> Vec<Mounted<'_>> {
    config.mounted()
}

/// Two pools under one name: the label is how the installer and the settings
/// file refer to a pool, and two filesystems cannot share one.
fn pools_are_named_once(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for pool in &config.pools {
        let name = pool.name.value.as_str();
        let here = location(&pool.name);
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two pools are both called {name:?}"),
                primary: Anchor {
                    file: None,
                    location: here,
                    field: "pools.name".to_owned(),
                    note: format!("declares {name:?}"),
                },
                related: vec![Anchor {
                    file: None,
                    location: *there,
                    field: "pools.name".to_owned(),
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

/// Two datasets of one pool under one name are one dataset.
fn datasets_are_named_once_per_pool(path: &str, config: &Config) -> Result<(), Error> {
    for pool in &config.pools {
        let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
        for dataset in &pool.datasets {
            let name = dataset.name.value.as_str();
            if let Some(there) = seen.get(name) {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "pool {:?} declares two datasets called {name:?}",
                        pool.name.value
                    ),
                    primary: Anchor {
                        file: None,
                        location: location(&dataset.name),
                        field: "pools.datasets.name".to_owned(),
                        note: format!("declares {name:?}"),
                    },
                    related: vec![Anchor {
                        file: None,
                        location: *there,
                        field: "pools.datasets.name".to_owned(),
                        note: "already declared here".to_owned(),
                    }],
                    remedy: "within a pool the name identifies the dataset, so these are one \
                             dataset asked to be in two places"
                        .to_owned(),
                }
                .at());
            }
            seen.insert(name, location(&dataset.name));
        }
    }
    Ok(())
}

/// One path, two datasets: whichever mounts second hides the first, and
/// which that is depends on ordering the file does not express.
fn mount_points_are_not_shared(path: &str, config: &Config) -> Result<(), Error> {
    let all = mounted(config);
    let mut seen: BTreeMap<&str, &Mounted<'_>> = BTreeMap::new();
    for one in &all {
        let mount = one.path.as_str();
        if let Some(other) = seen.get(mount) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two datasets are both mounted at {mount}"),
                primary: Anchor {
                    file: None,
                    location: one.said,
                    field: crate::schema::storage::DATASET_PATH.to_owned(),
                    note: format!("from pool {:?}", one.pool.name.value),
                },
                related: vec![Anchor {
                    file: None,
                    location: other.said,
                    field: crate::schema::storage::DATASET_PATH.to_owned(),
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
fn mount_points_do_not_cross_pools(path: &str, config: &Config) -> Result<(), Error> {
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
                    file: None,
                    location: one.said,
                    field: crate::schema::storage::DATASET_PATH.to_owned(),
                    note: format!("{inner}, from pool {:?}", one.pool.name.value),
                },
                related: vec![Anchor {
                    file: None,
                    location: other.said,
                    field: crate::schema::storage::DATASET_PATH.to_owned(),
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

/// Data mounted over a path the image owns. The root filesystem is the
/// system's read-only image on its slot, read through dm-verity, with a
/// writable layer in memory over it (decision 0061, Q-229); mounting a
/// dataset at /usr hides the system that is running from it.
fn mount_points_do_not_hide_the_system(path: &str, config: &Config) -> Result<(), Error> {
    for one in mounted(config) {
        let mount = one.path.as_str();
        let Some((system, itself)) = hides_the_system(mount) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("pool {:?} mounts data over {mount}", one.pool.name.value),
            primary: Anchor {
                file: None,
                location: one.said,
                field: crate::schema::storage::DATASET_PATH.to_owned(),
                note: if itself {
                    format!("{mount} belongs to the image")
                } else {
                    format!("{mount} is inside {system}, which belongs to the image")
                },
            },
            related: Vec::new(),
            remedy: "the root filesystem is the system's read-only image on its slot, held to \
                     the signed root hash by dm-verity, with a writable layer in memory over \
                     it, and the image owns these paths; mounting over one hides the running \
                     system. Persistent data belongs in a directory of its own under /srv, \
                     /var/lib or /home"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A pool with no datasets is formatted, assigned a disk, and never mounted
/// -- but one that holds the backups, whose datasets are the ones its hub
/// receives (Q-454), the one that keeps the state the machine's services
/// keep, a dataset of its own for each place (decision 0094) and for what
/// each service of the project's keeps (M3.22) -- where one of them is
/// what a pool is declared for ([`Config::keeps_holding_state`]) -- and a
/// cluster member's that holds its state, k3s's among it (decision 0148).
/// The clock's saved time and the timers' records, which every machine
/// with a pool keeps there, are no reason for one: a pool that would keep
/// nothing else is still never mounted.
fn pools_are_mounted_somewhere(path: &str, config: &Config) -> Result<(), Error> {
    let keeping = config
        .state_holder()
        .filter(|_| config.keeps_holding_state() || !config.services.is_empty());
    let clustered = config.state_holder().filter(|_| config.cluster.is_some());
    for pool in &config.pools {
        if !pool.datasets.is_empty()
            || pool.holds.is_some()
            || keeping.is_some_and(|kept| std::ptr::eq(kept, pool))
            || clustered.is_some_and(|kept| std::ptr::eq(kept, pool))
        {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("pool {:?} is never mounted", pool.name.value),
            primary: Anchor {
                file: None,
                location: location(&pool.name),
                field: "pools.name".to_owned(),
                note: "declares a pool with no datasets".to_owned(),
            },
            related: Vec::new(),
            remedy: "the installer would claim disks for this pool and nothing would ever use \
                     it. Add a dataset with a mount point, let it hold the site's backups \
                     (`holds: [backups]`), let it hold the machine's own state (`holds: [state]`), \
                     or remove the pool"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

// --- atomos's own ------------------------------------------------------

/// Two of atomos's own programs on one port: a clash of two holders both
/// atomos's, which is atomos's defect (decision 0276 point 6; the
/// coordinator's ruling on the review of block conflictalgebra, finding
/// 7), said as such, with no way out offered to the person. A query over
/// the one judgement: its findings between two openings of atomos's
/// programs on ports atomos chose ([`claims`]) -- a link's port the
/// project file writes is the person's, and a clash of it theirs
/// ([`wireguard`]). That every
/// configuration the repository keeps passes the check is the test that
/// atomos's own choices hold none.
fn atomos_s_own_programs_do_not_clash(
    path: &str,
    config: &Config,
    judged: &claims::Judged<'_>,
) -> Result<(), Error> {
    use crate::openings::{Of, Opening};
    use crate::schema::firewall::Port;
    let port = |opening: &Opening| Port {
        protocol: opening.protocol(),
        number: opening.port(),
    };
    let its = |program: &Of| {
        let program = program.clone();
        move |opening: &&Opening| claims::program(opening.of()) == program
    };
    let clash = judged
        .findings
        .iter()
        .filter_map(|finding| match (&finding.subject, &finding.other) {
            (claims::Holder::Opening(one), claims::Holder::Opening(other)) => {
                Some((finding, one, other))
            }
            _ => None,
        })
        // A link's port the project file writes is the person's: its clash
        // is said as theirs ([`wireguard`]).
        .filter(|(finding, ..)| finding.is_atomos_s_defect())
        .find_map(|(_, one, other)| {
            judged.openings.iter().filter(its(one)).find_map(|first| {
                judged
                    .openings
                    .iter()
                    .filter(its(other))
                    .find(|second| port(first).overlaps(port(second)))
                    .map(|second| (first, second))
            })
        });
    let Some((first, second)) = clash else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{} and {} both answer on {}: two of atomos's own programs on one port, a defect of \
             atomos",
            first.because(),
            second.because(),
            port(first).written()
        ),
        primary: Anchor {
            file: None,
            location: location(&config.name),
            field: "name".to_owned(),
            note: "atomos runs both programs on this machine".to_owned(),
        },
        related: [first, second]
            .into_iter()
            .filter_map(|opening| services::whose(config, opening))
            .collect(),
        remedy: "nothing in the files is to change for it: two programs atomos runs are not to \
                 share a port, and atomos is to mend that -- report it with this message"
            .to_owned(),
    }
    .at())
}

// --- files -------------------------------------------------------------

/// A copy the machine never sees: written into the image under a path a
/// filesystem is mounted over at every boot -- a pool's dataset, or one the
/// kernel mounts fresh -- so that the
/// copy succeeds, the file is there in the image, and the running system
/// sees what is mounted instead. One relation, a mount's claim on
/// everything below its path taking effect at every boot over a copy's
/// claim on its path (a displacement of the copy, decision 0276 point 6),
/// said once whatever covers it -- by its [`crate::conflicts::Conflict`],
/// as every command says it -- with the remedy of its cause.
fn files_are_not_covered_at_boot(
    path: &str,
    config: &Config,
    judged: &claims::Judged<'_>,
) -> Result<(), Error> {
    let Some((finding, file, cover)) =
        judged
            .findings
            .iter()
            .find_map(|finding| match (&finding.subject, &finding.other) {
                (claims::Holder::Copy(_, file), claims::Holder::Mounted(cover)) => {
                    Some((finding, *file, *cover))
                }
                _ => None,
            })
    else {
        return Ok(());
    };
    let copied = Anchor {
        file: None,
        location: location(&file.to),
        field: "files.to".to_owned(),
        note: format!("copied from {}", file.from.value),
    };
    let (primary, related, remedy) = match cover {
        claims::Cover::Dataset(_, pool, dataset) => (
            copied,
            Some(Anchor {
                file: None,
                location: location(&dataset.path),
                field: crate::schema::storage::DATASET_PATH.to_owned(),
                note: format!(
                    "{} is mounted from pool {:?}",
                    dataset.path.value, pool.name.value
                ),
            }),
            "put the file outside the mount point, or create it at first boot on the mounted \
             filesystem",
        ),
        claims::Cover::Kernel(root) => (
            Anchor {
                file: None,
                note: format!("{root} is mounted fresh by the kernel on every boot"),
                ..copied
            },
            None,
            "use a tmpfiles rule if the file has to exist at runtime",
        ),
    };
    Err(claims::refused(
        path,
        &judged.conflict(config, finding),
        primary,
        related.into_iter().collect(),
        &format!("the copy would succeed and the running system would never see it: {remedy}"),
    ))
}

/// Two copies to one destination: the second wins, and the file does not say
/// which is second -- two claims on one path with no written order between
/// them, a contradiction (decision 0276 point 6), said by its
/// [`crate::conflicts::Conflict`].
fn files_do_not_overwrite_each_other(
    path: &str,
    config: &Config,
    judged: &claims::Judged<'_>,
) -> Result<(), Error> {
    let Some((_, finding, earlier, file)) = judged
        .findings
        .iter()
        .filter_map(|finding| match (&finding.subject, &finding.other) {
            (claims::Holder::Copy(first, earlier), claims::Holder::Copy(second, file)) => {
                Some(((*second, *first), finding, *earlier, *file))
            }
            _ => None,
        })
        .min_by_key(|(order, _, _, _)| *order)
    else {
        return Ok(());
    };
    Err(claims::refused(
        path,
        &judged.conflict(config, finding),
        Anchor {
            file: None,
            location: location(&file.to),
            field: "files.to".to_owned(),
            note: format!("from {}", file.from.value),
        },
        vec![Anchor {
            file: None,
            location: location(&earlier.to),
            field: "files.to".to_owned(),
            note: "already written here".to_owned(),
        }],
        "whichever is copied second wins, and the file does not express an order",
    ))
}

/// A copy to a path the build generates from another block, or writes into
/// every image. Both are valid, and which one ends up on disk depends on
/// the order the builder happens to run them in: two claims on one path
/// with no written order between them, a contradiction (decision 0276
/// point 6) -- and over a file of the locked core one even where the copy
/// says it replaces atomos's (point 9) -- said by its
/// [`crate::conflicts::Conflict`].
fn files_do_not_fight_a_generated_file(
    path: &str,
    config: &Config,
    judged: &claims::Judged<'_>,
) -> Result<(), Error> {
    let generated = claims::generated(config);
    let Some((finding, file, owner)) = judged.findings.iter().find_map(|finding| {
        let (claims::Holder::Copy(_, file), claims::Holder::Generated(field)) =
            (&finding.subject, &finding.other)
        else {
            return None;
        };
        generated
            .iter()
            .find(|written| written.field == *field)
            .map(|written| (finding, *file, written))
    }) else {
        return Ok(());
    };
    let owner_field = owner.field;
    Err(claims::refused(
        path,
        &judged.conflict(config, finding),
        Anchor {
            file: None,
            location: location(&file.to),
            field: "files.to".to_owned(),
            note: format!("copied from {}", file.from.value),
        },
        owner
            .place
            .map(|location| Anchor {
                file: None,
                location,
                field: owner_field.to_owned(),
                note: "generates the same path".to_owned(),
            })
            .into_iter()
            .collect(),
        &if file.replaces_atomos() {
            // The field says the copy means it, and it still may not: it is
            // for a file atomos writes of its own accord, not one this file
            // describes somewhere else (Q-099), nor one of the locked core.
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
    ))
}

/// A copy that says it replaces a file atomos writes may replace one atomos
/// writes of its own accord -- not one another block of the configuration
/// describes (Q-099).
///
/// Which files a block describes is what its claims say: every field is a
/// claim about the machine (§7), and a claim about a file's contents or shape
/// names the file. A copy over one would be a second answer in that file, and
/// replacing it would leave the first block's claim checking a file the
/// configuration chose to replace. An operator's test is no answer: it
/// writes nothing and checks the machine as built, the copy among it -- a
/// project's own greeting in place of atomos's, and the test that it is
/// there (roadmap M18.55; Q-099 as amended 2026-12-28, the coordinator's
/// ruling).
fn a_copy_replaces_only_what_no_block_describes(path: &str, config: &Config) -> Result<(), Error> {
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
            !claim.origin.field().starts_with("files")
                && claim.origin.field().split('.').next() != Some("tests")
                && claim.check.file() == Some(to)
        }) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{to} is replaced by a copy and described by {}",
                claim.origin.field()
            ),
            primary: Anchor {
                file: None,
                location: location(&file.to),
                field: "files.to".to_owned(),
                note: format!("replaced by {}, as `replaces_atomos` says", file.from.value),
            },
            related: claim
                .origin
                .place()
                .map(|location| Anchor {
                    file: None,
                    location,
                    field: claim.origin.field().to_owned(),
                    note: format!("says what is in it, which {} checks", claim.id),
                })
                .into_iter()
                .collect(),
            remedy: format!(
                "`replaces_atomos` is for a file atomos writes of its own accord, and this one \
                 is what {} says: two answers in one file. Remove the copy, or say it there",
                claim.origin.field()
            ),
        }
        .at());
    }
    Ok(())
}

/// Where `value` was read, where it was read at all: a value atomos made
/// rather than read is at line nought, no place.
fn known<T>(value: Option<&atomos_yaml::Spanned<T>>) -> Option<Location> {
    value.filter(|value| value.defined.is_known()).map(location)
}

/// Which block, if any, already writes this path: the file's claim on it
/// ([`claims::generated`]).
pub(super) fn generated_by(
    config: &Config,
    path: &str,
) -> Option<(&'static str, Option<Location>)> {
    claims::generated(config)
        .into_iter()
        .find(|written| written.path == path)
        .map(|written| (written.field, written.place))
}

// --- firewall ----------------------------------------------------------

/// Each network `updates.reachable_from` names is one the machine is on:
/// the choice is written only where it applies ([`crate::choices`]), on a
/// single machine on a network of a project that pushes versions.
fn updates_name_its_networks(path: &str, config: &Config) -> Result<(), Error> {
    let Some(updates) = &config.updates else {
        return Ok(());
    };
    let written = &updates.value.reachable_from;
    for wanted in &written.value {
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
                "the receiver of pushed versions answers on a network called {:?}, which the \
                 machine is not on",
                wanted.value
            ),
            primary: Anchor {
                file: None,
                location: location(wanted),
                field: "updates.reachable_from".to_owned(),
                note: format!("names {:?}", wanted.value),
            },
            related: Vec::new(),
            remedy: format!("the machine is on: {}", known.join(", ")),
        }
        .at());
    }
    Ok(())
}

/// A virtual machine's disk is laid out whole for it, its pools partitions of
/// the sizes the configuration gives them; every other target's pools are
/// sized by real disks (Q-070). Everything that would contradict that is refused here.
fn a_vm_is_sized_by_its_image(path: &str, config: &Config) -> Result<(), Error> {
    a_pool_is_sized_on_a_vm_alone(path, config)?;
    if config.target.value == Target::Vm {
        the_state_pool_keeps_its_reservations_with_room_left(path, config)?;
        every_vm_pool_is_one_sized_partition(path, config)?;
        no_vm_pool_is_external(path, config)?;
    }
    Ok(())
}

/// A virtual machine's state pool is given the room to keep what its
/// datasets reserve with room left (REQ-STORAGE-317): its `capacity` at
/// least the least member a disk of a real machine is held to by atomos
/// Setup ([`Config::least_member`]), so that no pool is made that its
/// reservations alone fill, warned of as nearly full a minute after it was
/// made. A virtual machine's pool with no capacity is refused, as it
/// needs one ([`every_vm_pool_is_one_sized_partition`]); where its least
/// is above the least a pool is ([`crate::schema::vm::MINIMUM_POOL`],
/// what [`crate::schema::vm::laid`] counts for it), it is refused here
/// first, told the least to write.
fn the_state_pool_keeps_its_reservations_with_room_left(
    path: &str,
    config: &Config,
) -> Result<(), Error> {
    let Some(pool) = config.journal_pool() else {
        return Ok(());
    };
    let bytes = crate::schema::vm::laid(pool);
    let least = config.least_member(&pool.name.value);
    let Some(promised) = config.promised_on(bytes).filter(|_| bytes < least) else {
        return Ok(());
    };
    // The least member is whole mebibytes, as a capacity is written.
    let least = format!("{}MiB", least >> 20);
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the pool {:?} is too small for what it keeps: its datasets reserve {} bytes of the \
             {} bytes beside its headroom, {} %, where a pool just made is held below {} %, the \
             share `atomos status` warns from",
            pool.name.value,
            promised.kept,
            promised.room,
            promised.percent(),
            crate::schema::storage::warned_from()
        ),
        primary: pool.capacity.as_ref().map_or_else(
            || Anchor {
                file: None,
                location: location(&pool.name),
                field: "pools.name".to_owned(),
                note: format!(
                    "written with no capacity, which a virtual machine's pool needs; the least \
                     it keeps its reservations in with room left is {least}"
                ),
            },
            |capacity| Anchor {
                file: None,
                location: location(capacity),
                field: "pools.capacity".to_owned(),
                note: "how large the pool's partition is on the disk the installer writes"
                    .to_owned(),
            },
        ),
        related: Vec::new(),
        remedy: format!(
            "write `capacity: {least}` at least: what the journal, the device vault and each place \
             the services keep state in reserve, beside the headroom and ZFS's own reserve, with \
             room left for what keeps none"
        ),
    }
    .at())
}

/// A virtual machine's pool is on the disk the installer writes, which the
/// hypervisor attaches as one of the machine's own, and the build lists its
/// member `internal` (Q-370): `external: true` there says what the image
/// never does.
fn no_vm_pool_is_external(path: &str, config: &Config) -> Result<(), Error> {
    let Some(external) = config
        .pools
        .iter()
        .find_map(|pool| pool.external.as_ref().filter(|external| external.value))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: location(external),
        field: "pools.external".to_owned(),
        problem: "a virtual machine's pool is on the disk the installer writes, which the \
                  hypervisor attaches as one of the machine's own"
            .to_owned(),
        expected: "false, or nothing".to_owned(),
        found: "true".to_owned(),
        remedy: "drop external: a virtual machine's pool is never on a disk anybody can take out"
            .to_owned(),
    }
    .at())
}

/// Where the target is written, for a message about it.
fn target_anchor(config: &Config, note: &str) -> Vec<Anchor> {
    vec![Anchor {
        file: None,
        location: location(&config.target),
        field: "target".to_owned(),
        note: note.to_owned(),
    }]
}

/// A pool's `capacity` only means something for a virtual machine, whose disk
/// the installer writes (decision 0141).
fn a_pool_is_sized_on_a_vm_alone(path: &str, config: &Config) -> Result<(), Error> {
    if config.target.value == Target::Vm {
        return Ok(());
    }
    if let Some(size) = config.pools.iter().find_map(|pool| pool.capacity.as_ref()) {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "sizes for a virtual machine's disk, on a machine that is not one".to_owned(),
            primary: Anchor {
                file: None,
                location: location(size),
                field: "pools.capacity".to_owned(),
                note: "how large the pool's partition is on the disk the installer writes"
                    .to_owned(),
            },
            related: target_anchor(
                config,
                &format!(
                    "{}: a machine whose disks are real, and sized by what is in it",
                    config.target.value.word()
                ),
            ),
            remedy:
                "delete the capacity, or say `target: vm`. A real machine's pools are sized by \
                     the disks the installer finds"
                    .to_owned(),
        }
        .at());
    }

    Ok(())
}

/// One partition per pool, each with a capacity, and no capacity without a pool.
fn every_vm_pool_is_one_sized_partition(path: &str, config: &Config) -> Result<(), Error> {
    for pool in &config.pools {
        // One partition per pool: two "disks" on one virtual disk would be two
        // copies of the data on the same failing hardware.
        if pool.disks.value != 1 {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: "a pool on a virtual machine asks for more than one disk".to_owned(),
                primary: Anchor {
                    file: None,
                    location: location(&pool.disks),
                    field: "pools.disks".to_owned(),
                    note: format!("{} disks", pool.disks.value),
                },
                related: target_anchor(config, "vm: one disk, one partition per pool"),
                remedy: "write `disks: 1`: a second copy on the same virtual disk would fail \
                         together with the first, and its redundancy is the hypervisor's"
                    .to_owned(),
            }
            .at());
        }
        // No auxiliary devices: the pool is one partition of one virtual
        // disk, and faster disks are the host's to give (zfs-tuning §4.4).
        if let Some(accelerate) = &pool.accelerate {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: "a pool on a virtual machine asks for faster disks".to_owned(),
                primary: Anchor {
                    file: None,
                    location: location(accelerate),
                    field: "pools.accelerate".to_owned(),
                    note: "a special vdev, a log or a read cache on disks of their own".to_owned(),
                },
                related: target_anchor(config, "vm: one disk, one partition per pool"),
                remedy: "take `accelerate` out: a virtual machine's pool is one partition of one \
                         virtual disk, and its speed the host's storage"
                    .to_owned(),
            }
            .at());
        }
        if pool.capacity.is_some() {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "a pool on a virtual machine has no capacity".to_owned(),
            primary: Anchor {
                file: None,
                location: location(&pool.name),
                field: "pools.name".to_owned(),
                note: format!("pool {:?} becomes a partition on the disk", pool.name.value),
            },
            related: target_anchor(
                config,
                "vm: the installer writes the disk, so it needs the capacity",
            ),
            remedy: "write the partition's capacity on the pool: `capacity: 8GiB`".to_owned(),
        }
        .at());
    }

    Ok(())
}
