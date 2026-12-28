// SPDX-License-Identifier: Apache-2.0

//! Who backs up where ([Q-454](../../../../docs/QUESTIONS.md),
//! [decision 0058](../../../../docs/decisions/0058-the-backup-role.md)):
//! derived as the project is assembled, never written.
//!
//! A pool that `holds: [backups]` makes its machine its site's hub. Every
//! other single machine of that site with a pool is backed up there: the hub
//! pulls it, at its static address on a network both are on, and the machine
//! fetches its own backups back from the hub's address there. A class is not
//! pulled -- its devices have no static address a hub could reach them at --
//! and a hub's own data never goes to itself. One hub per site, until a hub
//! has members (roadmap M10.10).
//!
//! What a hub receives is ciphertext only if what it is sent is: every pool
//! of a machine its hub pulls is encrypted, or the project is refused.

use atomos_yaml::Spanned;

use super::{Entry, Instances, Project, refused};
use crate::error::{Error, Location};
use crate::schema::backup::{Backup, Holding, Hub, Source, invalid, receive_account, scheduled};
use crate::schema::secret_floor::SecretField;
use crate::schema::storage::Holds;
use crate::schema::units::Duration;
use crate::schema::{Config, at};

/// A hub as found: the index of its machine, its pool, and its `holds`'s
/// place in the hub's file.
struct Found {
    index: usize,
    pool: String,
    at: Location,
}

/// Each machine of the project told what it is to the backup: the hub it is
/// backed up to, or what it holds as one.
///
/// # Errors
///
/// [`Error::Invalid`] for a class that holds backups, a second hub on a
/// site, a pool of a machine a hub pulls that is not encrypted, a machine a
/// hub reaches on no network, and -- where every machine is read -- the
/// project's `backup` or `retention.backups` where no pool holds one.
pub(super) fn derived(
    project: &Project,
    project_path: &str,
    settled: Option<&(Spanned<Duration>, Spanned<Duration>)>,
    machines: &mut [(&Entry, String, Config)],
) -> Result<(), Error> {
    let hubs = hubs(project, project_path, machines)?;
    if hubs.is_empty() {
        return unheld(project, project_path, machines.len());
    }
    // The project's `backup.every` and `retention.backups`, written
    // wherever a pool holds backups (`crate::choices`).
    let settled = settled
        .map(|(every, keep)| scheduled(project_path, every).map(|schedule| (schedule, every, keep)))
        .transpose()?;
    let told = |entry: &Entry| {
        settled.map(|(schedule, every, keep)| Backup {
            schedule,
            keep: keep.value.days(),
            every_at: at(every),
            keep_at: at(keep),
            to: None,
            holding: None,
            entered: site_at(entry),
            signer: None,
            deposit: None,
            orders: Vec::new(),
        })
    };
    for found in &hubs {
        let (hub_entry, _, hub) = &machines[found.index];
        let site = project
            .site_of(project_path, hub_entry)?
            .map(|site| &site.name.value);
        let (mut sources, mut reached) = (Vec::new(), Vec::new());
        for (index, (entry, path, config)) in machines.iter().enumerate() {
            let here = project
                .site_of(project_path, entry)?
                .map(|site| &site.name.value);
            if index == found.index
                || here != site
                || entry.instances.value == Instances::Many
                || config.pools.is_empty()
            {
                continue;
            }
            encrypted(path, config, &hub.name.value.to_string())?;
            let Some((network, address, hub_address)) = shared(config, hub) else {
                return Err(refused(
                    project_path,
                    site_at(entry),
                    "machines.site",
                    (
                        "a machine its site's backup hub reaches on no network",
                        "a network both are on, each with a static address",
                    ),
                    format!(
                        "{:?} and its hub {:?} share no network on which both have one",
                        entry.name.value, hub.name.value
                    ),
                    "the hub pulls the machine at its address: put both on one network of the \
                     project, each with a static address there",
                ));
            };
            // Every pool encrypted, so a vault, whose key it is
            // (`coherence::vault`), gives its endpoint the key it takes.
            sources.push(source(
                (*entry, config),
                receive_account(sources.len() + 1),
                (address, network.clone()),
            ));
            reached.push((
                index,
                Hub {
                    name: hub.name.value.to_string(),
                    address: hub_address,
                    network,
                    key: None,
                    host_key: None,
                },
            ));
        }
        for (index, to) in reached {
            let (entry, _, config) = &mut machines[index];
            config.backup = told(entry).map(|backup| Backup {
                to: Some(to),
                ..backup
            });
            entered_in_the_project(config, entry);
        }
        let (entry, _, hub) = &mut machines[found.index];
        hub.backup = told(entry).map(|backup| Backup {
            holding: Some(Holding {
                pool: found.pool.clone(),
                at: found.at,
                sources,
            }),
            ..backup
        });
        entered_in_the_project(hub, entry);
    }
    Ok(())
}

/// Where `entry` says the site its backup's hub is of: its `site`, or --
/// where it writes none, its site the project's one -- the entry itself, at
/// its name.
fn site_at(entry: &Entry) -> Location {
    entry.site.as_ref().map_or_else(|| at(&entry.name), at)
}

/// That `config`'s backup is said of the place its machine is entered at in
/// the project's file, where `entry` is: what its backup's keys are referred
/// to by. Called beside a backup told: the project's `every` and `keep`
/// are written wherever a pool holds backups (`crate::choices`), so a hub
/// is never without them.
fn entered_in_the_project(config: &mut Config, entry: &Entry) {
    config.from_the_project.push(super::FromTheProject {
        at: site_at(entry),
        field: SecretField::MachinesSite.path(),
        written: SecretField::MachinesSite.path(),
    });
}

/// The machine of `entry` as its hub knows it, by its `config`: received
/// as `account`, pulled at `address` on `network`; its pools, and each
/// dataset its backup takes, `<pool>/<dataset>`, as its own configuration
/// says them -- what the hub's tree is made of (`Holding::tree`). Its keys
/// are none until a build made them.
fn source(
    (entry, config): (&Entry, &Config),
    account: String,
    (address, network): (String, String),
) -> Source {
    Source {
        name: entry.name.value.to_string(),
        account,
        address,
        network,
        pools: config
            .pools
            .iter()
            .map(|pool| pool.name.value.clone())
            .collect(),
        datasets: config
            .pools
            .iter()
            .flat_map(|pool| {
                let pool = pool.name.value.as_str();
                config
                    .backed_up(pool)
                    .into_iter()
                    .map(move |(name, _)| format!("{pool}/{name}"))
            })
            .collect(),
        host_key: None,
        key: None,
    }
}

/// Settings of a backup nobody holds, which do nothing: refused where every
/// machine of the project -- `read` of them -- is there to say that none
/// does.
fn unheld(project: &Project, project_path: &str, read: usize) -> Result<(), Error> {
    if read != project.machines.len() {
        return Ok(());
    }
    if let Some(backup) = &project.backup {
        return Err(refused(
            project_path,
            at(backup),
            "backup",
            (
                "the settings of a backup no machine holds",
                "a pool of one of the project's machines that holds the backups",
            ),
            "no pool says `holds: [backups]`".to_owned(),
            "give the pool that is to keep the site's backups `holds: [backups]` in its \
             machine's file, or take `backup` out",
        ));
    }
    if let Some(backups) = project
        .retention
        .as_ref()
        .and_then(|retention| retention.value.backups.as_ref())
    {
        return Err(refused(
            project_path,
            at(backups),
            "retention.backups",
            (
                "a period for backups no machine holds",
                "a pool of one of the project's machines that holds the backups",
            ),
            "no pool says `holds: [backups]`".to_owned(),
            "give the pool that is to keep the site's backups `holds: [backups]` in its \
             machine's file, or take `backups` out of `retention`",
        ));
    }
    Ok(())
}

/// Every pool that holds backups: none on a class, and one on a site.
fn hubs(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<Vec<Found>, Error> {
    let mut out: Vec<(Found, Option<String>)> = Vec::new();
    for (index, (entry, path, config)) in machines.iter().enumerate() {
        for pool in &config.pools {
            let Some(holds) = pool.holding(Holds::Backups) else {
                continue;
            };
            if entry.instances.value == Instances::Many {
                return Err(invalid(
                    path,
                    at(holds),
                    "pools.holds",
                    "a class that holds the backups",
                    "`holds` on a pool of a single machine",
                    format!("{:?}, a class", entry.name.value),
                    "a hub pulls its site's machines and is reached for their restores at its \
                     static address, which a class's machines do not have: let a single machine \
                     hold the backups",
                ));
            }
            let site = project
                .site_of(project_path, entry)?
                .map(|site| site.name.value.clone());
            if let Some((first, _)) = out.iter().find(|(_, other)| *other == site) {
                let (other, ..) = &machines[first.index];
                return Err(invalid(
                    path,
                    at(holds),
                    "pools.holds",
                    "a second pool that holds the backups of one site",
                    "one pool per site that holds its backups",
                    format!(
                        "the pool {:?} of {:?}, where the pool {:?} of {:?} holds them",
                        pool.name.value, entry.name.value, first.pool, other.name.value
                    ),
                    "a site has one hub until a hub has members (roadmap M10.10): take \
                     `holds` off all but one",
                ));
            }
            out.push((
                Found {
                    index,
                    pool: pool.name.value.clone(),
                    at: at(holds),
                },
                site,
            ));
        }
    }
    Ok(out.into_iter().map(|(found, _)| found).collect())
}

/// Every pool of a machine `hub` pulls is encrypted: a hub holds ciphertext
/// alone (decision 0058), and ZFS sends a dataset raw -- as it lies on the
/// disk -- only where it is encrypted there.
fn encrypted(path: &str, config: &Config, hub: &str) -> Result<(), Error> {
    let Some(pool) = config.pools.iter().find(|pool| !pool.is_encrypted()) else {
        return Ok(());
    };
    Err(invalid(
        path,
        at(&pool.name),
        "pools.encrypted",
        "a pool its site's backup hub pulls, and not encrypted",
        "`encrypted: true` on every pool of a machine a hub pulls",
        format!("the pool {:?}, which {hub:?} pulls", pool.name.value),
        "a hub holds ciphertext alone, which it can neither read nor be made to give away \
         (decision 0058, Q-454): write `encrypted: true` on the pool",
    ))
}

/// The network on which `source` and `hub` reach each other, and the two
/// addresses there: each one's static address, without its prefix length, on
/// the first network of `source`'s that both are on with one.
fn shared(source: &Config, hub: &Config) -> Option<(String, String, String)> {
    source.networks.iter().find_map(|network| {
        let mine = network.own_address()?;
        let theirs = hub
            .networks
            .iter()
            .find(|other| other.name.value == network.name.value)
            .and_then(|other| other.address.value.fixed())?
            .host()
            .to_string();
        Some((network.name.value.clone(), mine, theirs))
    })
}
