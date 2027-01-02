// SPDX-License-Identifier: Apache-2.0

//! `backup` — a project's machines backed up by ZFS raw sends, pulled by the
//! backup hub of their site, which holds no key ([Q-454], [decision 0058]).
//!
//! Each machine the hub pulls snapshots every dataset of a pool its backup
//! sends ([`atomos_config::schema::Config::backed_up`]) at one moment,
//! bookmarks each snapshot and signs it with a key of its own, and keeps its
//! own snapshots for two weeks. The hub reaches it through the
//! machine's backup endpoint -- an SSH server of the backup's own -- and asks
//! for each snapshot it lacks as a raw stream: the blocks as they lie on the
//! disk, encrypted with the dataset's key, which neither the hub nor the
//! endpoint ever holds. The hub receives them into a dataset of its own,
//! holds the newest, and thins the rest by `zfs destroy`, none of which
//! needs the key. A machine fetches its own backups back the same way, from
//! the hub's endpoint, all of one moment, and reads them whole with its own
//! key: that is the check of a restore; a restore order the image carries
//! ([`atomos_config::schema::backup::Order`], written by `atomos restore`)
//! puts them in the place of the live datasets as the machine starts again.
//!
//! ## What this module decides, and no configuration can
//!
//! - **Nothing of the backup that reaches a network holds root's power over
//!   the pool.** Each part is an account of its own, given exactly the
//!   powers of ZFS's its part takes by `zfs allow` -- the kernel's own
//!   delegation -- and nothing of root's: the endpoint's may send a
//!   snapshot raw and hold it while it does; the snapshots' may snapshot,
//!   bookmark, sign and destroy what is past keeping, and reaches no
//!   network; a hub's receives each machine's backups as an account of that
//!   machine's alone, which may add a dataset and a snapshot below that
//!   machine's part and never roll one back or destroy one, under a quota;
//!   its thinning's may destroy, and reaches no network. What opens a
//!   backup -- the check, with the pool's key -- and what puts one in place
//!   are root's, and reach no network.
//! - **Only ciphertext leaves the machine**: the endpoint's power is
//!   `send:encrypted`, by which the kernel refuses a stream in the clear --
//!   and the stream of a dataset that is not encrypted at all -- whatever a
//!   receiver asks, a resumed send among it (OpenZFS #14153).
//! - **A machine can add to what its hub holds and never rewrite it**: the
//!   hub receives without `-F`, which ZFS's `receive:append` does not even
//!   allow, keeps its newest snapshot of each dataset under a hold, checks
//!   that each snapshot it received is the one it asked for, by its GUID,
//!   and that it is no clone; a chain the machine broke -- a pool made anew,
//!   a restore -- begins a new generation, said as an error, and the old one
//!   is kept whole under a hold of its own
//!   ([`atomos_config::schema::backup::BROKEN_CHAIN`]), never thinned,
//!   and said again at every pull until a person lets it age out by
//!   keeping (the owner's D-20261225-0413-3); so is one a later stream left
//!   unsealed, held at its last whole snapshot (D-20261231-1241-2).
//! - **A service that fills the pool leaves the backup its room**: one
//!   quota of each backed-up pool's root bounds its datasets together,
//!   the snapshots' room kept beside them, set at a start before any
//!   service writes to the pool and kept while its size is what it was
//!   (`atomos-pools bound`).
//! - **A machine takes back only what it took**: a backup fetched is
//!   accepted where a bookmark of the live dataset has its GUID, and where
//!   the pool lost its bookmarks, where the machine's own signature holds
//!   it; then read whole with the pool's key, every block's MAC checked.
//! - **Incrementals survive the machine's thinning**: every snapshot is
//!   bookmarked, and a bookmark -- a few hundred bytes, no block -- is kept
//!   as long as a hub keeps a backup at the most, so a hub that was away
//!   continues its chain from the bookmark of what it last received.
//! - **A snapshot is held while it is sent**, the hold let go however the
//!   send ends, and any a crash left let go as the machine starts.
//! - **No resumable receive**: a pull cut short leaves nothing, and the next
//!   one starts that step again -- a resume token is one more input a
//!   receiver could forge.
//! - **Each endpoint knows who may ask it, by key and by address**: the
//!   hub's key, from the hub's address alone, on a machine it pulls; each
//!   machine's own key, from its address alone, on the hub -- and each key
//!   runs one fixed scope of the one program, which is the account's shell.
//! - **A restore replaces nothing for good**: what it replaces is moved
//!   aside, never mounted, until the operator confirms the restore.
//! - **Without a vault, nothing is written**: nothing would give the units
//!   their keys.
//!
//! [Q-454]: ../../../../docs/QUESTIONS.md
//! [decision 0058]: ../../../../docs/decisions/0058-the-backup-role.md

pub mod programs;

use std::fmt::Write as _;

use atomos_backup_moment::keeping::{
    ALLOWED_SIGNERS, DATASETS, EVERY, MARKED, NAMESPACE, ORDERS, SETTINGS,
};
use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_config::schema::backup::schedule::Schedule;
use atomos_config::schema::backup::{
    DELEGATION_UNIT, ENDPOINT_ACCOUNT, ENDPOINT_UNIT, Order, PORT, RESTORE_ACCOUNT,
    SNAPSHOT_ACCOUNT, THIN_ACCOUNT, THIN_UNIT, check_unit, fetch_unit, host_entry, mark_unit,
    marker_directory, order_check_unit, order_checked_target, order_fetch_unit, order_restart_unit,
    pull_entry, pull_unit, release_unit, restore_entry, restore_unit, room_unit, signer_entry,
    snapshot_unit, undecided_unit,
};
use atomos_config::schema::storage::{EARLY_KEY_UNIT, import_unit, key_unit, reserve_unit};
use atomos_config::schema::vault::GIVE;
use atomos_cryptography::policy::SSH;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Device, Kind, Mounting, Network, ProgramManifest, Restart, Root, Succeeding,
    SystemCalls, User,
};
use atomos_vault::CREDENTIAL_TABLES;

use self::programs::{
    DELEGATION_PROGRAM, ENDPOINT_PROGRAM, FETCH_PROGRAM, HOST, KEY, KNOWN_HOSTS, PROGRAMS,
    PULL_PROGRAM, RELEASE_PROGRAM, RESTORE_PROGRAM, SNAPSHOT_PROGRAM, SOURCES, THIN_PROGRAM,
    program,
};
use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, First, Service, Stage, Timer};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("backup");

/// What the endpoint answers with, what reaches another's, and what signs a
/// snapshot and verifies a signature (`ssh-keygen -Y`).
const PACKAGES: [&str; 2] = ["openssh-client", "openssh-server"];

/// Who may log in at this machine's endpoint: each key with the one scope
/// of the endpoint's program it runs, and the address it may come from.
pub const AUTHORISED: &str = "/etc/atomos/backup/authorized_keys";

/// The endpoint's SSH server's settings.
pub const SERVER_SETTINGS: &str = "/etc/atomos/backup/sshd_config";

/// The input a pool's datasets are under: `datasets:<pool>`, a line each,
/// its name, where it is mounted and the key that opens it.
const LISTED: &str = "datasets:";

/// The input a hub's machine is under: `source:<machine>`, its address, its
/// endpoint's host key, the key it fetches its backups back with and the
/// account the hub receives it as, a line each, then its pools apart by
/// spaces.
const SOURCE: &str = "source:";

/// The input a pool's restore order is under: `order:<pool>`, the order's
/// line ([`Order::line`]).
const ORDER: &str = "order:";

/// The input the unit that loads a pool's own key is under, where the pool
/// has one ([`Config::pool_key_unit`]): `key:<pool>`, saying the unit's
/// name.
const KEY_UNIT: &str = "key:";

/// The module.
#[derive(Debug)]
pub struct Backup;

impl Module for Backup {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    /// `atomos-backup`, root's and the snapshots' account's to run: the
    /// check of what a restore fetched, and the moment markers'
    /// directories.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::BACKUP,
            mode: 0o755,
        }]
    }

    /// For a machine backed up to a hub, which marks its moments and
    /// checks what it fetches back.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.bounds_its_pools()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Backup {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(backup) = config.backup_carried() else {
            return Ok(Vec::new());
        };
        let mut step = apt::installing(
            Step::new(ID, said(config, backup), crate::limits::INSTALLS),
            PACKAGES,
        )
        .declared(
            if backup.holding.is_some() {
                "pools.holds"
            } else {
                "machines.site"
            },
            backup
                .holding
                .as_ref()
                .map_or(backup.entered, |holding| holding.at),
        )
        .with("machine", config.name.value.to_string())
        .with("every", backup.schedule.days().to_string())
        .with("keep", backup.keep.to_string());
        if let Some(hub) = &backup.to {
            step = step
                .with("hub", hub.address.clone())
                .with("hub_key", hub.key.clone().unwrap_or_default())
                .with("hub_host_key", hub.host_key.clone().unwrap_or_default())
                .with("signer", backup.signer.clone().unwrap_or_default())
                .with("deposit", backup.deposit.clone().unwrap_or_default());
            let pools: Vec<&str> = config
                .pools
                .iter()
                .map(|pool| pool.name.value.as_str())
                .collect();
            for pool in &pools {
                let restored = config.restored(pool);
                let listed: Vec<String> = config
                    .backed_up(pool)
                    .into_iter()
                    .map(|(name, path)| {
                        let key = if restored.contains(&name) {
                            "pool"
                        } else {
                            "early"
                        };
                        format!("{name} {path} {key}")
                    })
                    .collect();
                step = step.with(format!("{LISTED}{pool}"), listed.join("\n"));
                if let Some(key) = config.pool_key_unit(pool) {
                    step = step.with(format!("{KEY_UNIT}{pool}"), key);
                }
            }
            step = step.with("pools", pools.join(" "));
            for order in &backup.orders {
                step = step.with(format!("{ORDER}{}", order.pool()), order.line());
            }
        }
        if let Some(holding) = &backup.holding {
            step = step.with("holding", holding.pool.clone());
            for source in &holding.sources {
                step = step.with(
                    format!("{SOURCE}{}", source.name),
                    format!(
                        "{}\n{}\n{}\n{}\n{}\n{}",
                        source.address,
                        source.host_key.clone().unwrap_or_default(),
                        source.key.clone().unwrap_or_default(),
                        source.account,
                        source.pools.join(" "),
                        holding.machine_tree(source).join(" ")
                    ),
                );
            }
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let inputs = Inputs::read(step)?;
        apt::install(build, &Request::of(PACKAGES)?)?;
        let mut accounts: Vec<Account> = [
            &atomos_config::accounts::BACKUP_SNAPSHOT,
            &atomos_config::accounts::BACKUP_THIN,
            &atomos_config::accounts::BACKUP_RESTORE,
        ]
        .into_iter()
        .map(Account::service)
        .collect();
        if let Some(held) = &inputs.held {
            for source in &held.sources {
                accounts.push(Account::of_family(
                    &atomos_config::accounts::BACKUP_RECEIVERS,
                    source.account,
                )?);
            }
        }
        for made in &accounts {
            account::install(build.image, made)?;
        }
        account::install(
            build.image,
            &Account::service(&atomos_config::accounts::BACKUP_ENDPOINT)
                .restricted_to(ENDPOINT_PROGRAM),
        )?;
        for (path, text) in PROGRAMS {
            build
                .image
                .write(path, program(text).as_bytes(), 0o755)
                .map_err(|error| Error::tree(ID, "a program of the backup's", error))?;
        }
        install_settings(build, &inputs)?;
        let mut table = String::from(
            "# Written by atomos: the backup's units, each given the vault's entry it logs\n\
             # in, answers or signs with, or its pool's key (Q-454).\n",
        );
        let _ = writeln!(
            table,
            "give\t{ENDPOINT_UNIT}\t{HOST}\t{}",
            host_entry(inputs.machine)
        );
        endpoint(build)?;
        if let Some(sent) = &inputs.sent {
            backed_up(build, &inputs, sent, &mut table)?;
        }
        // A hub's own data never goes to itself (decision 0058): a machine is
        // pulled, or it pulls, and never both.
        if let Some(held) = &inputs.held {
            for source in &held.sources {
                pulled(build, source, &inputs.schedule, held.pool)?;
                let pull = pull_entry(inputs.machine);
                let _ = writeln!(table, "give\t{}\t{KEY}\t{pull}", pull_unit(source.name));
            }
            thinned(build, held.pool, &inputs.schedule)?;
            delegation(
                build,
                &["hub".to_owned(), held.pool.to_owned()],
                &[held.pool],
                &[],
            )?;
        }
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/backup"),
                table.as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))
    }
}

/// What the step says it does: snapshots and their pull, or pulling.
fn said(config: &Config, backup: &atomos_config::schema::backup::Backup) -> String {
    match (&backup.to, &backup.holding) {
        (Some(hub), _) => format!(
            "Snapshot the pools for {} to pull: {}",
            hub.name,
            config
                .pools
                .iter()
                .map(|pool| pool.name.value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (None, Some(holding)) => format!(
            "Pull the site's backups into the pool {}: {}",
            holding.pool,
            holding
                .sources
                .iter()
                .map(|source| source.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (None, None) => "Back nothing up".to_owned(),
    }
}

/// What a step says, read before anything is written.
struct Inputs<'a> {
    /// The machine's name.
    machine: &'a str,
    /// When it is backed up, `every` days apart.
    schedule: Schedule,
    /// Days a hub keeps a backup.
    keep: u64,
    /// What it is as a machine backed up.
    sent: Option<Sent<'a>>,
    /// What it holds as a hub.
    held: Option<Held<'a>>,
}

/// A machine backed up, as its step says it.
struct Sent<'a> {
    /// The hub's address.
    hub: &'a str,
    /// The public half of the hub's pulling key.
    hub_key: &'a str,
    /// The public half of the hub's endpoint's host key.
    hub_host_key: &'a str,
    /// The public half of the key the machine signs its snapshots with.
    signer: &'a str,
    /// The public half of the project's backup key the machine deposits
    /// its pools' keys to.
    deposit: &'a str,
    /// Each pool, with its datasets.
    pools: Vec<Listed<'a>>,
    /// The restore orders the image carries, a pool's at most each.
    orders: Vec<Order>,
}

/// A pool's datasets as its step says them.
struct Listed<'a> {
    /// The pool's name.
    pool: &'a str,
    /// The lines: each dataset's name, where it is mounted, and its key.
    text: &'a str,
    /// The unit that loads the pool's own key, where it has one
    /// ([`Config::pool_key_unit`]).
    key: Option<&'a str>,
}

impl<'a> Listed<'a> {
    /// The pool `pool`'s datasets as `step` says them, `text`, and the unit
    /// that loads its own key where the step gives one: refused where either
    /// is said otherwise than the planner says it, and where the two
    /// disagree -- a dataset of the pool's own key with no unit given, or a
    /// unit given with none -- as storage refuses them: the planner gives
    /// the unit exactly where the pool holds such a dataset
    /// ([`Config::pool_key_unit`]).
    fn read(step: &'a Step, pool: &'a str, text: &'a str) -> Result<Self, Error> {
        let fine = !text.is_empty()
            && text.lines().all(|line| {
                let words: Vec<&str> = line.split(' ').collect();
                words.len() == 3 && is_listable(words[0]) && ["pool", "early"].contains(&words[2])
            });
        if !fine {
            return Err(unplanned(&format!(
                "the pool {pool}'s datasets said as {text:?}"
            )));
        }
        let key = step.inputs.get(&format!("{KEY_UNIT}{pool}"));
        if let Some(key) = key.filter(|key| **key != key_unit(pool)) {
            return Err(unplanned(&format!(
                "the pool {pool}'s key's unit said as {key:?}"
            )));
        }
        let listed = Self {
            pool,
            text,
            key: key.map(String::as_str),
        };
        match (listed.key, listed.marked().is_empty()) {
            (None, false) => Err(unplanned(&format!(
                "the pool {pool}'s datasets of its own key, with no unit that loads it"
            ))),
            (Some(unit), true) => Err(unplanned(&format!(
                "the pool {pool}'s key's unit {unit}, with no dataset of its key"
            ))),
            _ => Ok(listed),
        }
    }

    /// Whether a restore puts anything of the pool back: a dataset of its
    /// own key ([`Config::restored`]), which only a pool with the unit that
    /// loads that key holds -- the one input the backup reads it by.
    fn restorable(&self) -> bool {
        self.key.is_some()
    }

    /// Where each dataset a restore puts back -- those of the pool's key --
    /// is mounted: where its moment marker is.
    fn marked(&self) -> Vec<String> {
        self.text
            .lines()
            .filter_map(|line| {
                let words: Vec<&str> = line.split(' ').collect();
                (words.get(2) == Some(&"pool")).then(|| words[1].to_owned())
            })
            .collect()
    }
}

/// A hub, as its step says it.
struct Held<'a> {
    /// The pool that holds the backups.
    pool: &'a str,
    /// Each machine it pulls.
    sources: Vec<Pulled<'a>>,
}

/// A machine a hub pulls, as its step says it.
struct Pulled<'a> {
    /// Its name.
    name: &'a str,
    /// Its address.
    address: &'a str,
    /// The public half of its endpoint's host key.
    host_key: &'a str,
    /// The public half of the key it fetches its backups back with.
    key: &'a str,
    /// The account the hub receives it as.
    account: &'a str,
    /// Its pools.
    pools: Vec<&'a str>,
    /// Its part of the hub's tree, made once by the import of the hub's
    /// pool ([`atomos_config::schema::backup::Holding::machine_tree`]).
    tree: Vec<&'a str>,
}

impl<'a> Inputs<'a> {
    /// What `step` says: refused where it lacks what the planner gives, or a
    /// key nothing read from beside the project.
    fn read(step: &'a Step) -> Result<Self, Error> {
        let input = |key: &str| {
            step.inputs
                .get(key)
                .map(String::as_str)
                .ok_or_else(|| unplanned(&format!("a step without its {key}")))
        };
        let number = |key: &str| {
            input(key)?
                .parse::<u64>()
                .map_err(|_| unplanned(&format!("a step whose {key} is no number")))
        };
        let sent = match step.inputs.get("hub") {
            None => None,
            Some(hub) => {
                let mut pools = Vec::new();
                for pool in input("pools")?.split(' ') {
                    pools.push(Listed::read(
                        step,
                        pool,
                        input(&format!("{LISTED}{pool}"))?,
                    )?);
                }
                let orders = orders(step, &pools)?;
                Some(Sent {
                    hub,
                    hub_key: public(input("hub_key")?, "the hub's key it pulls with")?,
                    hub_host_key: public(input("hub_host_key")?, "the hub's endpoint's host key")?,
                    signer: public(
                        input("signer")?,
                        "the key the machine signs its snapshots with",
                    )?,
                    deposit: deposited_to(input("deposit")?)?,
                    pools,
                    orders,
                })
            }
        };
        let held = match step.inputs.get("holding") {
            None => None,
            Some(pool) => {
                let mut sources = Vec::new();
                for (key, value) in &step.inputs {
                    let Some(name) = key.strip_prefix(SOURCE) else {
                        continue;
                    };
                    let lines: Vec<&str> = value.split('\n').collect();
                    let [address, host_key, key, account, pools, tree] = lines[..] else {
                        return Err(unplanned(&format!("the machine {name} said as {value:?}")));
                    };
                    if !account.starts_with(atomos_config::schema::backup::RECEIVE_ACCOUNTS) {
                        return Err(unplanned(&format!(
                            "the machine {name} received as {account:?}"
                        )));
                    }
                    sources.push(Pulled {
                        name,
                        address,
                        host_key: public(host_key, "a machine's endpoint's host key")?,
                        key: public(key, "a machine's key it fetches its backups with")?,
                        account,
                        pools: pools.split(' ').collect(),
                        tree: tree.split(' ').collect(),
                    });
                }
                Some(Held { pool, sources })
            }
        };
        Ok(Self {
            machine: input("machine")?,
            schedule: number("every").and_then(scheduled)?,
            keep: number("keep")?,
            sent,
            held,
        })
    }
}

/// The restore orders `step` gives of its `pools`: refused where one is
/// said otherwise than the build reads it, is of a pool the step does not
/// list or of one with no dataset a restore puts back, and where the step
/// gives a key's unit of a pool it does not list.
fn orders(step: &Step, pools: &[Listed<'_>]) -> Result<Vec<Order>, Error> {
    let mut orders = Vec::new();
    for (key, value) in &step.inputs {
        let unlisted = |pool: &str| !pools.iter().any(|listed| listed.pool == pool);
        if key.strip_prefix(KEY_UNIT).is_some_and(unlisted) {
            return Err(unplanned(&format!(
                "{key:?}, a key's unit of a pool the step does not list"
            )));
        }
        let Some(pool) = key.strip_prefix(ORDER) else {
            continue;
        };
        let order = Order::read(value).map_err(|unordered| {
            unplanned(&format!(
                "the restore order of the pool {pool}, {}",
                atomos_error::said(&unordered)
            ))
        })?;
        if order.pool() != pool || unlisted(pool) {
            return Err(unplanned(&format!(
                "a restore order of the pool {pool} said as {value:?}"
            )));
        }
        // A pool with no dataset a restore puts back has no restore to
        // order (REQ-BACKUP-162).
        if pools
            .iter()
            .any(|listed| listed.pool == pool && !listed.restorable())
        {
            return Err(unplanned(&format!(
                "a restore order of the pool {pool}, which holds no dataset a restore puts back"
            )));
        }
        orders.push(order);
    }
    Ok(orders)
}

/// Whether `name` is a dataset a pool's list may name: one dataset right
/// below the pool's root -- never the root, nor one further down, as every
/// power the delegation grants over a listed dataset reaches whatever is
/// below it: what the list names, the pool's snapshots take, its endpoint
/// sends and its restore puts back.
fn is_listable(name: &str) -> bool {
    !name.is_empty() && !name.contains('/')
}

/// The schedule of a backup every `days` days, as a step says it: refused
/// where no backup is made at that interval.
fn scheduled(days: u64) -> Result<Schedule, Error> {
    Schedule::every(days).ok_or_else(|| {
        unplanned(&format!(
            "a step whose every is {days} days, no backup's interval"
        ))
    })
}

/// A step the planner does not make.
fn unplanned(what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("{what}, which the planner does not make"),
    }
}

/// `text`, an OpenSSH public key `what` is: refused where it is none, as a
/// build that did not read it from beside the project leaves it.
fn public<'a>(text: &'a str, what: &str) -> Result<&'a str, Error> {
    let mut words = text.split(' ');
    let fine = words.next() == Some("ssh-ed25519")
        && words.next().is_some_and(|body| {
            body.len() > 60
                && body
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
        })
        && !text.contains('\n');
    if fine {
        return Ok(text);
    }
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "{what} is not one the build read from beside the project ({text:?}): `atomos \
             build` makes it in the vault and writes its public half there"
        ),
    })
}

/// `text`, the public half of the project's backup key: refused where it is
/// no key the machine reads as one (`atomos_vault::deposit::carried`), to
/// which nothing could be deposited.
fn deposited_to(text: &str) -> Result<&str, Error> {
    let what = "the project's backup key the machine deposits its keys to";
    let text = public(text, what)?;
    if atomos_vault::deposit::carried(&format!("{text}\n")).is_some() {
        return Ok(text);
    }
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "{what} is no Ed25519 key in OpenSSH's one spelling of it ({text:?}): put \
             `backup-key.pub` back from the project's repository, where the build that made \
             the pair wrote it"
        ),
    })
}

/// What a machine backed up writes of each of its pools (Q-454): the pool's
/// list of datasets, its snapshots and their timer, its restore's units --
/// and its restore order's, where its image carries one -- each unit's line
/// of the keyring's `table`, and the delegation of its pools.
fn backed_up(
    build: &mut Build<'_>,
    inputs: &Inputs<'_>,
    sent: &Sent<'_>,
    table: &mut String,
) -> Result<(), Error> {
    let mut arguments = vec!["machine".to_owned()];
    for pool in &sent.pools {
        systemfile::install(
            build.image,
            &SystemFile {
                path: format!("{DATASETS}/{}", pool.pool),
                contents: format!("{}\n", pool.text),
                because: format!(
                    "the datasets of the pool {} its backup takes, where each is \
                         mounted and the key that opens it (backup)",
                    pool.pool
                ),
            },
        )?;
        roomed(build, pool.pool)?;
        snapshotted(build, pool, &inputs.schedule)?;
        let _ = writeln!(
            table,
            "give\t{}\t{KEY}\t{}",
            snapshot_unit(pool.pool),
            signer_entry(inputs.machine)
        );
        arguments.push(pool.pool.to_owned());
        // A restore puts back the datasets of the pool's own key alone
        // (REQ-BACKUP-162): a pool with none has no units that fetch, check
        // or carry one out.
        if !pool.restorable() {
            continue;
        }
        let order = sent.orders.iter().find(|order| order.pool() == pool.pool);
        restored(build, pool, order)?;
        let restore = restore_entry(inputs.machine);
        let mut fetching = vec![fetch_unit(pool.pool)];
        let mut opening = vec![check_unit(pool.pool)];
        if matches!(order, Some(Order::Restore { .. })) {
            fetching.push(order_fetch_unit(pool.pool));
            opening.push(order_check_unit(pool.pool));
        }
        for unit in fetching {
            let _ = writeln!(table, "give\t{unit}\t{KEY}\t{restore}");
        }
        for unit in opening {
            let _ = writeln!(table, "pool\t{unit}\t{KEY}\t{}", pool.pool);
        }
    }
    let pools: Vec<&str> = sent.pools.iter().map(|pool| pool.pool).collect();
    let keys: Vec<&str> = sent.pools.iter().filter_map(|pool| pool.key).collect();
    delegation(build, &arguments, &pools, &keys)
}

/// The settings, the host keys this machine accepts, who may log in at its
/// endpoint, whose signature its snapshots carry, and the restore orders
/// the image carries.
fn install_settings(build: &mut Build<'_>, inputs: &Inputs<'_>) -> Result<(), Error> {
    // The days between two snapshots beside the rest, where Files reads
    // them to say how often a dataset's earlier versions are taken
    // (`atomos_backup_moment::keeping`): the timers are written from the same
    // `every`.
    let mut settings = format!(
        "machine={}\nkeep={}\n{EVERY}={}\n",
        inputs.machine,
        inputs.keep,
        inputs.schedule.days()
    );
    let mut known = String::new();
    let mut authorised = String::new();
    if let Some(sent) = &inputs.sent {
        let _ = writeln!(settings, "hub={}", sent.hub);
        let _ = writeln!(known, "[{}]:{PORT} {}", sent.hub, sent.hub_host_key);
        let _ = writeln!(
            authorised,
            "restrict,from=\"{}\",command=\"own\" {}",
            sent.hub, sent.hub_key
        );
        signed_and_ordered(build, inputs.machine, sent)?;
    }
    if let Some(held) = &inputs.held {
        let _ = writeln!(settings, "holding={}", held.pool);
        for source in &held.sources {
            let _ = writeln!(known, "[{}]:{PORT} {}", source.address, source.host_key);
            let _ = writeln!(
                authorised,
                "restrict,from=\"{}\",command=\"returned {}\" {}",
                source.address, source.name, source.key
            );
            systemfile::install(
                build.image,
                &SystemFile {
                    path: format!("{SOURCES}/{}", source.name),
                    contents: format!(
                        "address={}\npools=\"{}\"\ntree=\"{}\"\naccount={}\n",
                        source.address,
                        source.pools.join(" "),
                        source.tree.join(" "),
                        source.account
                    ),
                    because: format!(
                        "where the hub pulls {} from, and as whom (backup)",
                        source.name
                    ),
                },
            )?;
        }
    }
    for (path, contents, because) in [
        (
            SETTINGS,
            settings,
            "the backup's names and addresses (backup)",
        ),
        (
            KNOWN_HOSTS,
            known,
            "the host keys of the backup endpoints this machine reaches (backup)",
        ),
        (
            AUTHORISED,
            authorised,
            "who may log in at the backup endpoint, from where, and to what (backup)",
        ),
        (
            SERVER_SETTINGS,
            server_settings(),
            "the backup endpoint's SSH server, keys alone (backup, Q-454)",
        ),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents: if contents.is_empty() {
                    "# Nothing: no key logs in here.\n".to_owned()
                } else {
                    contents
                },
                because: because.to_owned(),
            },
        )?;
    }
    Ok(())
}

/// The file of a pool's restore order as its image carries it, and as the
/// restore's programs read it: the order's line alone ([`Order::carried`]),
/// nothing above it.
pub(crate) fn order_file(order: &Order) -> String {
    format!("{}\n", order.carried())
}

/// Whose signature a machine's snapshots carry -- its own --, the public
/// half of the project's backup key its pools' keys are to be deposited to
/// (roadmap M10.46 makes the deposit, in the machine's list), and
/// the restore orders its image carries, a file a pool.
fn signed_and_ordered(build: &mut Build<'_>, machine: &str, sent: &Sent<'_>) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: ALLOWED_SIGNERS.to_owned(),
            contents: format!("{machine} namespaces=\"{NAMESPACE}\" {}\n", sent.signer),
            because: "whose signature a snapshot of this machine's carries: its own (backup)"
                .to_owned(),
        },
    )?;
    // A value: the key's line alone, as the one reader of it takes it
    // (`atomos_vault::deposit::carried`).
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: atomos_vault::deposit::CARRIED.to_owned(),
            contents: format!("{}\n", sent.deposit),
            because: "the project's backup key, which this machine's pools' keys are to be \
                      deposited to (backup)"
                .to_owned(),
        },
    )?;
    // A value: the restore's programs read its first line as the order,
    // which a comment of the build's above it would be instead.
    for order in &sent.orders {
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: format!("{ORDERS}/{}", order.pool()),
                contents: order_file(order),
                because: format!(
                    "the restore order of the pool {} this image carries, as `atomos restore` \
                     wrote it (backup)",
                    order.pool()
                ),
            },
        )?;
    }
    Ok(())
}

/// The endpoint's SSH server's settings: keys alone, the account alone, the
/// file of who may log in alone, nothing forwarded, nothing kept, and the
/// cryptography register's algorithms -- its key exchange, cipher and MAC,
/// and the one kind of key a machine makes, for its host key and the keys
/// that log in to it, as the backup's client asks for them.
fn server_settings() -> String {
    let mut out = String::new();
    for (key, value) in [
        ("Port", PORT.to_string()),
        (
            "HostKey",
            format!("/run/credentials/{ENDPOINT_UNIT}/{HOST}"),
        ),
        ("AuthorizedKeysFile", AUTHORISED.to_owned()),
        ("AuthorizedPrincipalsFile", "none".to_owned()),
        ("AllowUsers", ENDPOINT_ACCOUNT.to_owned()),
        ("AuthenticationMethods", "publickey".to_owned()),
        ("PubkeyAuthentication", "yes".to_owned()),
        ("PasswordAuthentication", "no".to_owned()),
        ("KbdInteractiveAuthentication", "no".to_owned()),
        ("HostbasedAuthentication", "no".to_owned()),
        ("UsePAM", "no".to_owned()),
        ("PermitRootLogin", "no".to_owned()),
        ("PermitTTY", "no".to_owned()),
        ("PermitUserRC", "no".to_owned()),
        ("PermitUserEnvironment", "no".to_owned()),
        ("AllowTcpForwarding", "no".to_owned()),
        ("AllowAgentForwarding", "no".to_owned()),
        ("AllowStreamLocalForwarding", "no".to_owned()),
        ("X11Forwarding", "no".to_owned()),
        ("PermitTunnel", "no".to_owned()),
        ("GatewayPorts", "no".to_owned()),
        ("StrictModes", "yes".to_owned()),
        ("PidFile", "none".to_owned()),
        ("KexAlgorithms", SSH.key_exchange.to_owned()),
        ("Ciphers", SSH.ciphers.to_owned()),
        ("MACs", SSH.macs.to_owned()),
        ("HostKeyAlgorithms", SSH.key.to_owned()),
        ("PubkeyAcceptedAlgorithms", SSH.key.to_owned()),
        ("Compression", "no".to_owned()),
        ("MaxAuthTries", "2".to_owned()),
        ("LoginGraceTime", "20".to_owned()),
        ("MaxSessions", "4".to_owned()),
        ("MaxStartups", "4:50:16".to_owned()),
        ("ClientAliveInterval", "30".to_owned()),
        ("LogLevel", "VERBOSE".to_owned()),
    ] {
        let _ = writeln!(out, "{key} {value}");
    }
    out
}

/// The endpoint: its SSH server, as its account, given its host key by the
/// keyring, reaching the network, holding no capability -- what it may do
/// to ZFS is what the account was granted -- and the one device it opens,
/// `/dev/zfs`. A server, waiting for no network: it listens on every
/// address the machine has and will have, and answers whoever reaches it
/// once a network is there, as `ssh.service` does; `multi-user.target`
/// waits for it, and a network that never answered would hold the boot.
fn endpoint(build: &mut Build<'_>) -> Result<(), Error> {
    let mut program = ProgramManifest::new(
        ENDPOINT_UNIT.trim_end_matches(".service"),
        "Answer the backup's hub, or a machine fetching its backups back".to_owned(),
    )
    .running(&["/usr/sbin/sshd", "-D", "-e", "-f", SERVER_SETTINGS])
    .reaching(Network::Internet);
    program.user = User::Fixed(ENDPOINT_ACCOUNT.to_owned());
    program.devices = vec![Device::Zfs];
    // What a remote asks reaches it: it can never mount anything.
    program.refused_calls = vec![SystemCalls::Mount];
    program.credentials = vec![(HOST.to_owned(), GIVE.to_owned())];
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "the hub, or a machine fetching its backups back, connects when its own schedule says",
    );
    service.after = vec![DELEGATION_UNIT.to_owned()];
    service.requires = vec![DELEGATION_UNIT.to_owned()];
    systemd::install(build.image, ID, &service)
}

/// The unit that keeps the room of the backup's snapshots on the pool
/// `pool` beside every dataset ([`room_unit`]): `atomos-pools bound`, which
/// bounds the pool's datasets together by a quota of its root, of all its
/// room less that (`atomos_pools_model::room`), so that no dataset -- one a
/// service fills, or all of them grown since the start -- takes it, at any
/// moment. At every start, once the pool is imported, before the room its
/// kept datasets reserve is set and before the local filesystems are
/// reached, so before any service writes to it: it keeps the quota where it
/// is the one recorded on the root and the pool's size what it was as its
/// room was read, applies it where it is not applied yet -- a disk added
/// too -- and says a quota a person set, never setting it (the
/// coordinator's ruling of 2027-01-01 23:27). As root
/// ([`Root::PoolUpkeep`]), with the right to administer, which `zfs set`
/// asks for, and `/dev/zfs` alone of the devices. A person's quota and a
/// pool with no room for the bound are said, and the unit succeeds: a
/// failed unit would keep every update on trial from being marked good (the
/// coordinator, 2027-01-02 04:32), and the claim `backup:room` and the room
/// watch fail for them. A setting refused or a reading that failed fails
/// it; nothing waits for it.
fn roomed(build: &mut Build<'_>, pool: &str) -> Result<(), Error> {
    let unit = room_unit(pool);
    let mut program = ProgramManifest::new(
        unit.trim_end_matches(".service"),
        format!("Keep room on the pool {pool} for its backup's snapshots"),
    )
    .running(&[atomos_programs::POOLS.path, "bound", pool]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Root(Root::PoolUpkeep);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.limits.time = Some(ROOM_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::LocalFileSystems,
        "the backup's snapshots keep their room on the pool before any service writes to it",
    );
    service.ordering = systemd::Ordering::Early;
    let import = import_unit(pool);
    service.requires = vec![import.clone()];
    service.after = vec![import];
    // Before the room the pool's kept datasets reserve is set, where the
    // storage module sets it: ZFS holds a reservation raised -- a disk
    // added -- to its ancestors' quota, which the bound sets first. A
    // reservation moves room from what the root has free to what it
    // holds, so what the bound reads is the same either side of it.
    service.before = vec![reserve_unit(pool)];
    // Nothing of a pool's in atomos Setup, where it is not imported.
    service.conditions = vec![systemd::outside_setup()];
    systemd::install(build.image, ID, &service)
}

/// How long the unit that keeps the backup's room on a pool may take: two
/// settings of a property and a read, each a transaction group of the
/// pool's at the most, as the reservations' unit's of the storage module.
const ROOM_LIMIT: &str = "1min";

/// The unit of root's that grants the backup's accounts their powers, as the
/// machine starts once each of `pools` is imported and each of `keys` --
/// the units that load their own keys, where they have them
/// ([`Config::pool_key_unit`]) -- has loaded it: no network, the power to
/// administer the system, which `zfs allow` takes, and `/dev/zfs`.
fn delegation(
    build: &mut Build<'_>,
    arguments: &[String],
    pools: &[&str],
    keys: &[&str],
) -> Result<(), Error> {
    let mut argv = vec![DELEGATION_PROGRAM];
    argv.extend(arguments.iter().map(String::as_str));
    let mut program = ProgramManifest::new(
        DELEGATION_UNIT.trim_end_matches(".service"),
        "Grant the backup's accounts their powers over ZFS, and nothing more".to_owned(),
    )
    .running(&argv);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    // It makes the datasets the backup needs, whose roots are root's.
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "the datasets the backup needs and its accounts' powers over each pool stand once the \
             pool is imported",
    );
    // After the datasets are there, which the units that load the pools'
    // keys make at the machine's first start: a pool's own, which a pool of
    // the early key's datasets alone has none of -- and, on a machine, the
    // early key's, where the pool holds the journal and the device vault.
    service.requires = pools
        .iter()
        .map(|pool| import_unit(pool))
        .chain(keys.iter().map(|&key| key.to_owned()))
        .collect();
    service.after.clone_from(&service.requires);
    if arguments.first().map(String::as_str) == Some("machine") {
        service.after.push(EARLY_KEY_UNIT.to_owned());
    }
    systemd::install(build.image, ID, &service)
}

/// The units that snapshot one pool: the one its timer starts, as the
/// snapshots' account, with no network, given the key it signs with,
/// writing the moment markers' directories alone -- and the one it starts
/// first, which makes those directories its own.
fn snapshotted(
    build: &mut Build<'_>,
    listed: &Listed<'_>,
    schedule: &Schedule,
) -> Result<(), Error> {
    let pool = listed.pool;
    let marked = listed.marked();
    marking(build, pool, &marked)?;
    let unit = snapshot_unit(pool);
    let name = unit.trim_end_matches(".service");
    let mut program =
        ProgramManifest::new(name, format!("Snapshot the pool {pool} for its backup"))
            .running(&[SNAPSHOT_PROGRAM, pool]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Fixed(SNAPSHOT_ACCOUNT.to_owned());
    program.devices = vec![Device::Zfs];
    program.credentials = vec![(KEY.to_owned(), GIVE.to_owned())];
    // Each with systemd's `-`: a directory the mark could not make -- its
    // dataset full -- leaves the unit to start and that dataset alone
    // unmarked, never the pool unsnapshotted.
    program.writable = marked
        .iter()
        .map(|path| format!("-{}", marker_directory(path)))
        .collect();
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.mounts = marked;
    service.requires = vec![DELEGATION_UNIT.to_owned(), mark_unit(pool)];
    service.after = vec![DELEGATION_UNIT.to_owned(), mark_unit(pool)];
    systemd::timer(
        build.image,
        ID,
        &Timer {
            service: &service,
            description: &format!("Snapshot the pool {pool} every {} d", schedule.days()),
            calendar: &schedule.snapshot().on_calendar(),
            spread: "1h",
            first: First::AtItsDate,
        },
    )
}

/// The unit that makes the directories of a pool's moment markers, where
/// each of `marked` is mounted, as its snapshot unit starts
/// (`atomos-backup mark`): as the snapshots' account, so that the marker
/// in each is that account's, with no network and no device, writing where
/// those datasets are mounted alone -- past their roots' permissions, which
/// are their services' (`CAP_DAC_OVERRIDE`), and making each directory
/// immutable (`CAP_LINUX_IMMUTABLE`), so that the service whose dataset it
/// is can neither rename, replace nor fill it; never root's: no owner to
/// change, and nothing of ZFS's.
fn marking(build: &mut Build<'_>, pool: &str, marked: &[String]) -> Result<(), Error> {
    let unit = mark_unit(pool);
    let mut program = ProgramManifest::new(
        unit.trim_end_matches(".service"),
        format!("Make the directories of the pool {pool}'s moment markers the snapshots' own"),
    )
    .program(&atomos_programs::BACKUP, &["mark", pool]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Fixed(SNAPSHOT_ACCOUNT.to_owned());
    program.capabilities = vec![Capability::OverridePermissions, Capability::SetImmutable];
    program.writable = marked.to_vec();
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.mounts = marked.to_vec();
    systemd::install(build.image, ID, &service)
}

/// A fetch of one pool's backups (Q-454): as the restore's account, reaching
/// the network with the key it logs in at the hub with, refused every call
/// that mounts -- a receive takes ZFS's delegated power to mount, which it
/// can never use.
fn fetching(name: &str, description: String, argv: &[&str]) -> Service {
    let mut program = ProgramManifest::new(name, description)
        .running(argv)
        .reaching(Network::Internet);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Fixed(RESTORE_ACCOUNT.to_owned());
    program.devices = vec![Device::Zfs];
    program.refused_calls = vec![SystemCalls::Mount];
    program.credentials = vec![(KEY.to_owned(), GIVE.to_owned())];
    // The socket of its one connection, which no other account enters.
    program.directories.runtime = vec![name.to_owned()];
    program.directories.alone.runtime = true;
    let mut service = Service::declared(program).in_layer(Layer::Storage);
    service.requires = vec![DELEGATION_UNIT.to_owned()];
    service.after = vec![
        DELEGATION_UNIT.to_owned(),
        "network-online.target".to_owned(),
    ];
    service.wants = vec!["network-online.target".to_owned()];
    service
}

/// A check of what a fetch received (Q-454, `atomos-backup check`): as
/// root -- it loads the pool's key, which the keyring gives it, and mounts
/// what it reads, in a mount namespace of its own -- with no network. The
/// program alone: what runs after what is its unit's, said where it is
/// declared.
fn checking(name: &str, description: String, arguments: &[&str]) -> ProgramManifest {
    let mut program =
        ProgramManifest::new(name, description).program(&atomos_programs::BACKUP, arguments);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Storage);
    // To mount a snapshot, and to read every file of it whatever its
    // permissions say: a service's own directory is its account's alone.
    program.capabilities = vec![Capability::Administer, Capability::ReadEverything];
    program.devices = vec![Device::Zfs];
    // The snapshot at a directory `mktemp -d` makes in its own /tmp.
    program.mounting = Mounting::OwnNamespace { beneath: "/tmp" };
    program.credentials = vec![(KEY.to_owned(), GIVE.to_owned())];
    program
}

/// The units that carry out the pool `pool`'s restore order as the machine
/// starts, after `release` took away what a fetch cut short left: the
/// fetch of what it asks for, its check, and the start of the machine
/// again that puts it in place -- started by a target the check's word
/// reaches, the file it writes last ([`MARKED`]), as it is there.
fn ordered(build: &mut Build<'_>, pool: &str, release: String) -> Result<(), Error> {
    let ordered = order_fetch_unit(pool);
    // The order's fetch, check and restart are waited for by no target:
    // the fetch waits for the network, and a hub that cannot be reached
    // would hold the boot with them -- the order is carried out once it
    // can be, the machine's start assessed as every start is.
    let mut service = fetching(
        ordered.trim_end_matches(".service"),
        format!("Fetch what the pool {pool}'s restore order asks for from the hub"),
        &[FETCH_PROGRAM, pool, "ordered"],
    )
    .at_boot(
        Stage::MultiUser,
        "the image carries the pool's restore order, carried out as the machine starts",
    );
    service.after.push(release);
    systemd::install(build.image, ID, &service.waited_for_by_no_target())?;

    let checked = order_check_unit(pool);
    let mut program = checking(
        checked.trim_end_matches(".service"),
        format!("Check what the pool {pool}'s restore order fetched, and mark it for it"),
        &["check", pool, "ordered"],
    );
    // Standing, so that its word to the restart lasts while it does.
    program.kind = Kind::Standing;
    program.directories.runtime = vec![MARKED.trim_start_matches("/run/").to_owned()];
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::MultiUser,
        "the image carries the pool's restore order, carried out as the machine starts",
    );
    service.requires = vec![ordered.clone()];
    service.after = vec![ordered];
    systemd::install(build.image, ID, &service.waited_for_by_no_target())?;

    // Started by the check's word itself, the file it writes last, never by
    // systemd's word that the check ended: systemd 257 may count the check
    // done while it still runs (the earlydone study, row S3), and a
    // condition read then finds no word yet, and nothing restarts.
    let word = format!("{MARKED}/{pool}");
    let reached = order_checked_target(pool);
    systemd::marked(
        build.image,
        ID,
        &systemd::Marked {
            target: &reached,
            description: &format!(
                "The pool {pool}'s backups fetched and checked for its restore order"
            ),
            file: &word,
        },
    )?;
    let restart = order_restart_unit(pool);
    let mut program = ProgramManifest::new(
        restart.trim_end_matches(".service"),
        format!("Start the machine again to put the pool {pool}'s checked backups in place"),
    );
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.succeeding = Succeeding::Restarts;
    let mut service = Service::declared(program).in_layer(Layer::Storage).with(
        &reached,
        "the restore order's backups are checked, and are put in place in a start of their own",
    );
    service.conditions = vec![("ConditionPathExists".to_owned(), word)];
    service.after = vec![checked];
    systemd::install(build.image, ID, &service.waited_for_by_no_target())?;
    Ok(())
}

/// The units that restore one pool (Q-300, Q-454): the fetch of its newest
/// backups, the check of them, and the release of what both leave, which a
/// person or a claim starts; and where the image carries the pool's restore
/// order, `order`, what carries it out: for a restore, its fetch and check as
/// the machine starts, the restart once they marked what they checked, and
/// the restore itself early in the next start; for a confirmation, the last
/// alone.
fn restored(
    build: &mut Build<'_>,
    listed: &Listed<'_>,
    order: Option<&Order>,
) -> Result<(), Error> {
    let pool = listed.pool;
    let release = release_unit(pool);
    let mut program = ProgramManifest::new(
        release.trim_end_matches(".service"),
        format!("Take away what a fetch of the pool {pool}'s backups left"),
    )
    .running(&[RELEASE_PROGRAM, pool]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Fixed(RESTORE_ACCOUNT.to_owned());
    program.devices = vec![Device::Zfs];
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::MultiUser,
        "what a fetch a stop of the machine cut short left is taken away at the next start",
    );
    service.requires = vec![DELEGATION_UNIT.to_owned()];
    service.after = vec![DELEGATION_UNIT.to_owned()];
    systemd::install(build.image, ID, &service)?;

    let fetch = fetch_unit(pool);
    systemd::install(
        build.image,
        ID,
        &fetching(
            fetch.trim_end_matches(".service"),
            format!("Fetch the pool {pool}'s newest backups back from the hub"),
            &[FETCH_PROGRAM, pool, "newest"],
        ),
    )?;
    let check = check_unit(pool);
    let mut service = Service::declared(checking(
        check.trim_end_matches(".service"),
        format!("Check that the pool {pool}'s backups fetched are its own, and read them whole"),
        &["check", pool, "asked"],
    ))
    .in_layer(Layer::Storage);
    service.after = vec![fetch];
    systemd::install(build.image, ID, &service)?;

    let Some(order) = order else {
        return Ok(());
    };
    if matches!(order, Order::Restore { .. }) {
        ordered(build, pool, release)?;
    }

    let restore = restore_unit(pool);
    let mut program = ProgramManifest::new(
        restore.trim_end_matches(".service"),
        format!("Carry out the pool {pool}'s restore order before its datasets are mounted"),
    )
    .running(&[RESTORE_PROGRAM, pool]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    // It renames into the pool what the fetch received, and destroys what a
    // confirmed restore replaced: root's, as every dataset atomos makes is.
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the restore order is carried out before the pool's datasets are mounted",
    );
    service.ordering = systemd::Ordering::Early;
    service.requires = vec![import_unit(pool)];
    service.after = vec![import_unit(pool)];
    // Before the pool's own key is loaded into what it put back: it puts
    // back the datasets of that key alone (REQ-BACKUP-162), and only a pool
    // that holds one has a restore.
    service.before = listed.key.map(str::to_owned).into_iter().collect();
    systemd::install(build.image, ID, &service)
}

/// The argument by which the pull says the machine's undecided breaks
/// alone.
const UNDECIDED: &str = "undecided";

/// The unit by which a hub pulls the machine `source`, and its timer: as the
/// account the hub receives that machine as, reaching the network with the
/// key it pulls with; and the machine's unit of its own that says each
/// break of its backups no person has decided, failed while one stands,
/// wanted by the pull and started after it, as the same account, reaching
/// nothing (the coordinator's decision 6 of 2026-12-30 on madeonce).
fn pulled(
    build: &mut Build<'_>,
    source: &Pulled<'_>,
    schedule: &Schedule,
    pool: &str,
) -> Result<(), Error> {
    let machine = source.name;
    let unit = pull_unit(machine);
    let undecided = undecided_unit(machine);
    let mut watch = ProgramManifest::new(
        undecided.trim_end_matches(".service"),
        format!("Say each break of the backups of {machine} no person decided"),
    )
    .running(&[PULL_PROGRAM, machine, UNDECIDED]);
    watch.kind = Kind::Oneshot;
    watch.restart = Restart::Never;
    watch.user = User::Fixed(source.account.to_owned());
    watch.devices = vec![Device::Zfs];
    let mut watching = Service::declared(watch).in_layer(Layer::Agent);
    watching.requires = vec![DELEGATION_UNIT.to_owned()];
    watching.after = vec![DELEGATION_UNIT.to_owned(), unit.clone()];
    systemd::install(build.image, ID, &watching)?;
    let name = unit.trim_end_matches(".service");
    let mut program = ProgramManifest::new(name, format!("Pull the backups of {machine}"))
        .running(&[PULL_PROGRAM, machine])
        .reaching(Network::Internet);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Fixed(source.account.to_owned());
    program.devices = vec![Device::Zfs];
    // It receives what a machine sends, holding ZFS's power to mount, which
    // a receive takes: it can never use it.
    program.refused_calls = vec![SystemCalls::Mount];
    program.credentials = vec![(KEY.to_owned(), GIVE.to_owned())];
    // The socket of its one connection, which no other account enters.
    program.directories.runtime = vec![name.to_owned()];
    program.directories.alone.runtime = true;
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.requires = vec![DELEGATION_UNIT.to_owned()];
    service.after = vec![
        DELEGATION_UNIT.to_owned(),
        import_unit(pool),
        "network-online.target".to_owned(),
    ];
    service.wants = vec!["network-online.target".to_owned(), undecided];
    systemd::timer(
        build.image,
        ID,
        &Timer {
            service: &service,
            description: &format!("Pull the backups of {machine} every {} d", schedule.days()),
            calendar: &schedule.pull().on_calendar(),
            spread: "1h",
            first: First::AtItsDate,
        },
    )
}

/// The unit that thins what a hub received, and its timer: daily, as the
/// thinning account, with no network.
fn thinned(build: &mut Build<'_>, pool: &str, schedule: &Schedule) -> Result<(), Error> {
    let name = THIN_UNIT.trim_end_matches(".service");
    let mut program = ProgramManifest::new(name, format!("Thin the backups the pool {pool} holds"))
        .running(&[THIN_PROGRAM]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Fixed(THIN_ACCOUNT.to_owned());
    program.devices = vec![Device::Zfs];
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.requires = vec![DELEGATION_UNIT.to_owned()];
    service.after = vec![DELEGATION_UNIT.to_owned()];
    systemd::timer(
        build.image,
        ID,
        &Timer {
            service: &service,
            description: &format!("Thin the backups the pool {pool} holds, daily"),
            calendar: &schedule.thinning().on_calendar(),
            spread: "1h",
            first: First::AtItsDate,
        },
    )
}

#[cfg(test)]
mod tests {
    use atomos_config::error::Location;
    use atomos_config::schema::backup::Backup;
    use atomos_config::schema::backup::schedule::Schedule;
    use atomos_modulekit::step::Step;

    use super::Inputs;

    #[test]
    fn a_backup_that_neither_pulls_nor_is_pulled_says_it_backs_nothing_up() {
        let config =
            atomos_config::recommended::alone("lone.atomos.yaml", "lone", "").expect("read");
        let backup = Backup {
            schedule: Schedule::every(1).expect("a backup's interval"),
            keep: 90,
            every_at: Location { line: 1, column: 1 },
            keep_at: Location { line: 1, column: 1 },
            to: None,
            holding: None,
            entered: Location { line: 1, column: 1 },
            signer: None,
            deposit: None,
            orders: Vec::new(),
        };
        assert_eq!(super::said(&config, &backup), "Back nothing up");
    }

    /// A key as the build reads one from beside the project.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// A step of a hub's, as the planner writes one, the machine it pulls
    /// said as `source`, and its interval as `every`.
    fn a_hub_s_step(every: &str, source: &str) -> Step {
        Step::new(
            super::ID,
            "pull the site's backups",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("machine", "keeper")
        .with("every", every)
        .with("keep", "90")
        .with("holding", "backups")
        .with("source:files", source)
    }

    #[test]
    fn a_hub_s_step_said_otherwise_than_the_planner_says_it_is_refused() {
        let fine = format!(
            "10.9.0.20\n{KEY}\n{KEY}\natomos-receive-1\ndata\nbackups/atomos-backups/files \
             backups/atomos-backups/files/data backups/atomos-backups/files/data/srv"
        );
        assert!(Inputs::read(&a_hub_s_step("1", &fine)).is_ok());
        for (step, said) in [
            (
                a_hub_s_step("daily", &fine),
                "a step whose every is no number",
            ),
            (
                a_hub_s_step("31", &fine),
                "a step whose every is 31 days, no backup's interval",
            ),
            (
                a_hub_s_step("1", "10.9.0.20\ndata"),
                "the machine files said as",
            ),
            (
                a_hub_s_step("1", &format!("10.9.0.20\n{KEY}\n{KEY}\nroot\ndata\n")),
                "the machine files received as \"root\"",
            ),
        ] {
            let error = Inputs::read(&step).map(drop).expect_err(said);
            let told = atomos_error::said(&error);
            assert!(told.contains(said), "{told}");
        }
    }

    /// A step of a machine's its hub pulls, its pool `data` and a restore
    /// order said as `order`.
    fn a_machine_s_step(order: Option<(&str, &str)>) -> Step {
        let step = Step::new(
            super::ID,
            "snapshot the pools",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("machine", "files")
        .with("every", "1")
        .with("keep", "90")
        .with("hub", "10.9.0.2")
        .with("hub_key", KEY)
        .with("hub_host_key", KEY)
        .with("signer", KEY)
        .with("deposit", KEY)
        .with("pools", "data")
        .with("datasets:data", "srv /srv pool")
        .with("key:data", "atomos-pool-key-data.service");
        match order {
            Some((pool, line)) => step.with(format!("order:{pool}"), line),
            None => step,
        }
    }

    #[test]
    fn a_list_that_names_the_pool_s_root_or_a_dataset_further_down_is_refused() {
        // What a pool's list names, its snapshots take and its delegation
        // reaches, with whatever is below it.
        let listed = |text: &str| a_machine_s_step(None).with("datasets:data", text);
        let both = listed("srv /srv pool\natomos-journal /var/log/journal early");
        let fine = Inputs::read(&both).expect("read");
        assert_eq!(fine.sent.expect("sent").pools[0].text.lines().count(), 2);
        for text in [" /data pool", "srv/below /srv/below pool"] {
            let error = Inputs::read(&listed(text)).map(drop).expect_err(text);
            let told = atomos_error::said(&error);
            assert!(
                told.contains("the pool data's datasets said as"),
                "{text}: {told}"
            );
        }
    }

    /// The step of [`a_machine_s_step`] with its pool's list said as
    /// `text` and the unit that loads its own key as `key`.
    fn listed_and_keyed(order: Option<(&str, &str)>, text: &str, key: Option<&str>) -> Step {
        let mut step = a_machine_s_step(order).with("datasets:data", text);
        step.inputs.remove("key:data");
        match key {
            Some(key) => step.with("key:data", key),
            None => step,
        }
    }

    /// Verifies: REQ-BACKUP-214. Requirement: a pool's key unit is read as
    /// the planner says it -- by its name, exactly where the pool's list
    /// holds a dataset of its own key -- and a step whose list and unit
    /// disagree is refused, as storage refuses one. Technique: partition --
    /// the list with and without such a dataset, crossed with the unit
    /// given and not; the unit another pool's; one of a pool the step does
    /// not list. Oracle: specification (`Config::pool_key_unit`,
    /// `key_unit`).
    #[test]
    fn a_pool_s_key_unit_is_read_by_its_name_alone() {
        const OWN: &str = "srv /srv pool\natomos-journal /var/log/journal early";
        const EARLY: &str = "atomos-journal /var/log/journal early";
        let keyed = |text: &str, key: Option<&str>| {
            Inputs::read(&listed_and_keyed(None, text, key)).map(|inputs| {
                let pool = &inputs.sent.expect("sent").pools[0];
                (pool.key.map(str::to_owned), pool.restorable())
            })
        };
        assert_eq!(
            keyed(OWN, Some("atomos-pool-key-data.service")).expect("read"),
            (Some("atomos-pool-key-data.service".to_owned()), true)
        );
        assert_eq!(keyed(EARLY, None).expect("read"), (None, false));
        for (text, key, said) in [
            (
                OWN,
                Some("atomos-pool-key-tank.service"),
                "the pool data's key's unit said as \"atomos-pool-key-tank.service\"",
            ),
            (
                OWN,
                None,
                "the pool data's datasets of its own key, with no unit that loads it",
            ),
            (
                EARLY,
                Some("atomos-pool-key-data.service"),
                "the pool data's key's unit atomos-pool-key-data.service, with no dataset of its \
                 key",
            ),
        ] {
            let error = keyed(text, key).expect_err(said);
            let told = atomos_error::said(&error);
            assert!(told.contains(said), "{told}");
        }
        let stray = a_machine_s_step(None).with("key:tank", "atomos-pool-key-tank.service");
        let error = Inputs::read(&stray)
            .map(drop)
            .expect_err("a pool it does not list");
        let told = atomos_error::said(&error);
        assert!(
            told.contains("\"key:tank\", a key's unit of a pool the step does not list"),
            "{told}"
        );
    }

    /// Verifies: REQ-BACKUP-215. Requirement: a restore order of a pool
    /// that holds no dataset a restore puts back -- its datasets the early
    /// key's alone -- is refused, and one of a pool that holds one is
    /// read. Technique: partition -- the pool's list with and without a
    /// dataset of its own key. Oracle: specification (REQ-BACKUP-162: a
    /// restore puts back the datasets of the pool's own key alone).
    #[test]
    fn a_restore_order_of_a_pool_with_nothing_a_restore_puts_back_is_refused() {
        let order = Some(("data", "restore data 20261215T103000Z newest"));
        let both = listed_and_keyed(
            order,
            "srv /srv pool\natomos-journal /var/log/journal early",
            Some("atomos-pool-key-data.service"),
        );
        let fine = Inputs::read(&both).expect("read");
        assert_eq!(fine.sent.expect("sent").orders.len(), 1);
        let early = listed_and_keyed(order, "atomos-journal /var/log/journal early", None);
        let error = Inputs::read(&early)
            .map(drop)
            .expect_err("nothing to restore");
        let told = atomos_error::said(&error);
        assert!(
            told.contains(
                "a restore order of the pool data, which holds no dataset a restore puts back"
            ),
            "{told}"
        );
    }

    #[test]
    fn a_restore_order_said_otherwise_than_the_build_reads_one_is_refused() {
        let step = a_machine_s_step(Some(("data", "restore data 20261215T103000Z newest")));
        let fine = Inputs::read(&step).expect("read");
        assert_eq!(fine.sent.expect("sent").orders.len(), 1);
        for (pool, line, said) in [
            ("data", "restore data yesterday newest", "is not a moment"),
            (
                "data",
                "restore tank 20261215T103000Z newest",
                "a restore order of the pool data said as",
            ),
            (
                "tank",
                "restore tank 20261215T103000Z newest",
                "a restore order of the pool tank said as",
            ),
        ] {
            let step = a_machine_s_step(Some((pool, line)));
            let error = Inputs::read(&step).map(drop).expect_err(line);
            let told = atomos_error::said(&error);
            assert!(told.contains(said), "{told}");
        }
        let unsigned = a_machine_s_step(None).with("signer", "");
        let error = Inputs::read(&unsigned)
            .map(drop)
            .expect_err("a machine without its signing key");
        let told = atomos_error::said(&error);
        assert!(
            told.contains("the key the machine signs its snapshots with"),
            "{told}"
        );
        let undeposited = a_machine_s_step(None).with("deposit", "");
        let error = Inputs::read(&undeposited)
            .map(drop)
            .expect_err("a machine without the project's backup key");
        let told = atomos_error::said(&error);
        assert!(
            told.contains("the project's backup key the machine deposits its keys to"),
            "{told}"
        );
        // A key's text one character short -- a key of a byte too few --
        // is no key anything could be deposited to, so the build refuses it.
        let damaged = &KEY[..KEY.len() - 1];
        let error = Inputs::read(&a_machine_s_step(None).with("deposit", damaged))
            .map(drop)
            .expect_err("a damaged backup key");
        let told = atomos_error::said(&error);
        assert!(
            told.contains("is no Ed25519 key in OpenSSH's one spelling of it"),
            "{told}"
        );
    }

    /// Verifies: REQ-ZFS-21. Technique: example. Oracle: atomos-config's
    /// names and its `Order`, which the build writes the file from
    /// ([`order_file`]).
    ///
    /// The pool's key reads the image's restore order and the pool's marks
    /// of its restore by the backup's own names and form (earlydone D8):
    /// each kind of order, the moment named and the newest.
    #[test]
    fn the_key_reads_the_restore_order_by_the_backup_s_names_and_form() {
        use atomos_config::schema::backup::{Order, REPLACED};
        use atomos_pools_model::restoring::{self, Carried};
        assert_eq!(restoring::REPLACED, REPLACED);
        for (line, read) in [
            (
                "restore data 20261215T103000Z newest",
                Carried::Restore("20261215T103000Z".to_owned()),
            ),
            (
                "restore data 20261216T100000Z 20261215T020000Z",
                Carried::Restore("20261216T100000Z".to_owned()),
            ),
            ("confirm data 20261215T103000Z", Carried::Confirm),
        ] {
            let order = Order::read(line).expect(line);
            assert_eq!(
                Carried::read(order.pool(), &super::order_file(&order)),
                Ok(read),
                "{line}"
            );
        }
    }
}
