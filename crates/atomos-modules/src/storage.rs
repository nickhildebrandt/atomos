// SPDX-License-Identifier: Apache-2.0

//! `storage` — the image's half of the pools (Q-061), on ZFS ([decision
//! 0054]).
//!
//! A pool is made on the machine -- at its first start (Q-370) -- and found
//! by its name. What the image holds is the units that make it and keep it:
//! the one that creates each pool, the one that imports it, the one that
//! loads an encrypted pool's key, one mount unit per dataset, at its own
//! `path` or where the service that keeps its state on it keeps it (Q-093),
//! and what looks after the pools. ZFS itself, its module and its programs,
//! is the [`zfs`](crate::zfs) module's.
//!
//! ## What this module decides, and no configuration can
//!
//! - **Each pool is created at the machine's first start, by a unit of its
//!   own** (Q-370, §15's twelfth exception): on the partitions the build or
//!   the installer marked as its members, and only once `atomos-pools` found
//!   every one of them there and empty -- never with `-f`, never without a
//!   disk, laid out to survive what `survives` says, with the properties
//!   every pool has.
//!   A creation a crash cut short leaves nothing the next start cannot
//!   finish: labels that never committed are cleared and the pool created
//!   again; a pool committed without the rest is completed by the units
//!   after, which make at every start what is missing -- the root's
//!   properties and each dataset, an encrypted one with its key.
//! - **Each pool is imported by a unit of its own, with a time limit**: the
//!   pool waited for until its every disk is there, or for ten seconds once
//!   one is, then imported once -- never with `-f`, which would take a pool
//!   another machine has in use, and never quietly degraded: a pool that
//!   comes up without a disk says so in the journal at its error level. A
//!   pool that is not there, or not this machine's, fails the unit, within
//!   the limit and visibly, and nothing that needs it starts (Q-061). The
//!   machine's host ID, which the pool is held to, is `atomos-init`'s, of
//!   its machine ID.
//! - **Imported, nothing is mounted by ZFS**: every dataset is
//!   `mountpoint=legacy`, mounted by a unit of atomos's once its pool is
//!   imported -- `nodev` and `nosuid`, through [`systemd::dataset`] -- and no
//!   cache file is written: the root is in memory, and the pool is found by
//!   looking at the disks.
//! - **An encrypted pool's key is loaded as a credential** (Q-131, Q-369):
//!   derived from the vault by the keyring, given to the unit that loads it
//!   in memory of its own, and written nowhere; its datasets are mounted
//!   once it is loaded.
//! - **An encrypted state pool's early key too** (Q-399): the key of the
//!   runtime vault's and the journal's datasets, which are needed before
//!   the vault is open -- opened by the early unit the way the vault opens,
//!   given to a unit of this module's before the local filesystems are
//!   mounted, and written nowhere either. A key that does not load stops the
//!   machine, as a vault that does not open does.
//! - **No `/etc/fstab`** (master prompt D-30): mount units, named as systemd
//!   names them after their paths.
//! - **The ARC's share of the memory is what `file_cache` says**
//!   ([`atomos_config::schema::Config::file_cache_percent`]): carried at
//!   [`ARC_SHARE`], and worked out in bytes by `atomos-init`
//!   from the memory the machine has, before anything loads the module.
//!   Nothing of a shell's is in a `modprobe.d` file: kmod reads a backslash
//!   there as an escape, and drops it.
//! - **Every pool is looked after**: scrubbed every month, trimmed every
//!   week, its devices' health checked and its room watched every day, each
//!   by a service of atomos's own under the baseline, started by a timer --
//!   and what ZFS meets meanwhile is said by `zed`, confined, in the journal.
//!
//! **And `mounts`** (Q-114): a filesystem that exists already, found by its
//! UUID or its label -- a subvolume of it, for btrfs -- mounted the same way, on
//! every target. It is the one storage a machine without pools has, and it
//! needs nothing installed: the kernel finds the filesystem's type itself.
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md

use std::fmt::Write as _;

use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_config::schema::mounts::{HOMES_OWNED, escaped_path};
use atomos_config::schema::storage::{
    CHECKER, EARLY_KEY_PROPERTY, EARLY_KEY_UNIT, ENCRYPTION, JOURNAL_RESERVATION_MOST, Key,
    POOL_PROPERTIES, Pool, RECORD, ROOT_PROPERTIES, ZED, create_unit, dataset, import_unit,
    key_unit, reserve_unit,
};
use atomos_config::schema::vault::{
    CREDENTIAL_TABLES, EARLY_GIVE, EARLY_UNIT, GIVE, RUNTIME_DATASET, RUNTIME_DIRECTORY,
    RUNTIME_MOUNT,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::systemd::{
    self, Capability, Changed, Daemon, Device, Kind, Mount, Restart, Root, Service, Timer, User,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "storage";

/// The input a pool is under: `pool:data`, saying `encrypted` or `plain`,
/// how many disks it has, how many of them it survives, and `internal` or
/// `external` -- the disks its members may be on ([`carried`]) -- apart by
/// spaces.
const POOL: &str = "pool:";

/// The input the runtime vault's dataset is under, where a plain pool keeps
/// it: `kept:<pool>`, saying the dataset as ZFS names it.
const KEPT: &str = "kept:";

/// The input a dataset's mount is under: `mount:/srv`, saying
/// `<pool>\n<dataset>\n<noexec>\n<key>\n<why>`, `noexec` `0` or `1` and
/// `key` the word of its [`Key`] -- or `plain`.
const MOUNT: &str = "mount:";

/// The input a kept place's owner is under (decision 0094): `owned:<path>`,
/// saying `<user> <group> <mode>`, the mode in octal -- what its unit's
/// `StateDirectory=` gives it as it starts, and the rule of [`OWNERS`] at
/// every start of the machine.
const OWNED: &str = "owned:";

/// Where the owner and mode of each place the services keep state in are
/// given at every start, by `systemd-tmpfiles-setup.service`, once the
/// local filesystems -- the places' datasets among them -- are mounted:
/// so that a place is its service's though the service has not started, as
/// systemd's own rule gives the journal's dataset its owner.
pub const OWNERS: &str = "/etc/tmpfiles.d/atomos-state.conf";

/// The input the early key is under (Q-399), where the state pool is
/// encrypted: `early:<pool>`, saying the datasets it opens, apart by spaces.
const EARLY: &str = "early:";

/// The input the runtime vault's mount is under (Q-128): the pool it is
/// kept on, and `early` where its dataset is opened by the early key
/// (Q-399) or `plain`, apart by a space.
const RUNTIME_VAULT: &str = "runtime vault";

/// What the runtime vault's dataset is opened by where the first pool is
/// encrypted: the early key (Q-399).
const EARLY_KEYED: &str = "early";

/// `step`, carrying where the machine keeps its runtime vault (Q-128), if
/// it keeps one, and writing its place and its mount.
fn with_the_runtime_vault(step: Step, config: &Config) -> Step {
    let Some(pool) = config.runtime_vault_pool() else {
        return step;
    };
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    let mount = format!("{}.mount", escaped_path(RUNTIME_MOUNT));
    let keyed = if config.early_key_pool().is_some() {
        EARLY_KEYED
    } else {
        PLAIN
    };
    step.with(RUNTIME_VAULT, format!("{} {keyed}", pool.name.value))
        .writes(Place::path(RUNTIME_DIRECTORY))
        .writes(Place::path(RUNTIME_MOUNT))
        .writes(unit(&mount))
        .writes(unit(&format!("local-fs.target.wants/{mount}")))
}

/// The runtime vault's place (Q-128), `kept` as [`RUNTIME_VAULT`] says it: a
/// directory root's alone, and in it the mount of its dataset, at boot, once
/// the pool is imported -- by its unit, which has a time limit of its own
/// (decision 0054) -- and, where it is opened by the early key, once that is
/// loaded (Q-399): never a key the vault derives, which the keyring the
/// mount is for gives. Among the local filesystems, and nothing on it run.
fn runtime_vault_mounted(image: &mut Rootfs, kept: &str) -> Result<(), Error> {
    let Some((pool, keyed)) = kept.split_once(' ') else {
        return Err(unplanned("a runtime vault said without its pool"));
    };
    for directory in [RUNTIME_DIRECTORY, RUNTIME_MOUNT] {
        image
            .directory(directory, 0o700, atomos_modulekit::rootfs::Owner::ROOT)
            .map_err(|error| Error::tree(ID, format!("making {directory}"), error))?;
    }
    let mut needs = vec![import_unit(pool)];
    if keyed == EARLY_KEYED {
        needs.push(EARLY_KEY_UNIT.to_owned());
    }
    systemd::dataset(
        image,
        &systemd::Dataset {
            name: dataset(pool, RUNTIME_DATASET),
            path: RUNTIME_MOUNT.to_owned(),
            options: vec!["noexec".to_owned()],
            needs,
            keyed: false,
            because: "This machine's runtime vault, on its first pool (Q-128)".to_owned(),
        },
    )
}

/// What a dataset of a pool that is not encrypted is keyed with.
const PLAIN: &str = "plain";

/// The input the state pool's reservations are under (Q-287):
/// `reserve:<pool>`, a line per dataset, `<dataset> <bytes>` -- or
/// [`SIZED_BY_THE_POOL`] for the bytes.
const RESERVE: &str = "reserve:";

/// The bytes a reservation the machine sizes from its pool is said as: a
/// tenth of the pool, at most [`JOURNAL_RESERVATION_MOST`].
const SIZED_BY_THE_POOL: &str = "tenth";

/// How long setting the reservations may take: two properties written.
const RESERVE_LIMIT: &str = "1min";

/// The input the ARC's share of the memory is under, in per cent.
const ARC: &str = "arc";

/// Where the kernel is told to load ZFS as the machine starts: before any
/// pool is imported, by `systemd-modules-load`.
pub const LOADED: &str = "/etc/modules-load.d/atomos-zfs.conf";

/// Where the image carries the ARC's share of the memory, in per cent: what
/// `atomos-init` reads to tell the module how much the ARC may hold, as
/// `atomos_init::arc::SHARE` names it.
pub const ARC_SHARE: &str = "/etc/atomos/zfs-arc-share";

/// How long a pool's import may take: its disks waited for, and the import
/// itself, which replays what the pool had not yet written when it was last
/// let go -- seconds, on any pool measured; three minutes leave a large
/// pool's room without a machine that waits a quarter of an hour to say its
/// data is not there.
const IMPORT_LIMIT: &str = "3min";

/// How long loading a pool's key may take once the keyring has given it --
/// or, at the machine's first start, making the datasets it opens with it.
const KEY_LIMIT: &str = "1min";

/// How long creating a pool may take: its disks waited for, by
/// `atomos-pools`, at most a minute, and the creation itself, seconds on any
/// disk measured; three minutes leave a slow disk its room, as the import's
/// do.
const CREATE_LIMIT: &str = "3min";

/// The runtime directory systemd makes for `zed`: its process ID and its
/// state, which the baseline holds `/run` read-only around.
const ZED_RUNTIME: &str = "zfs-zed";

/// The module.
#[derive(Debug)]
pub struct Storage;

impl Module for Storage {
    fn id(&self) -> &'static str {
        ID
    }

    /// OpenZFS's event daemon, which this module enables and confines
    /// itself. OpenZFS's own import, mount and share units are not this
    /// module's: atomos imports each pool by a unit of its own, so a
    /// package that enabled them would see them taken back (Q-398).
    fn package_units(&self) -> &'static [&'static str] {
        &["zfs-zed.service"]
    }

    fn after(&self) -> &'static [&'static str] {
        // ZFS's programs and its unit for `zed` are the `zfs` module's.
        &[systemfile::ID, systemd::ID, crate::zfs::ID]
    }

    /// `atomos-pools`, anybody's to run, as `zpool` is: what it may do is
    /// its caller's -- the right to administer and `/dev/zfs` each unit
    /// hands it -- and the units that scrub, trim and watch a pool run it as
    /// users of the moment, which a program of root's alone would refuse.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::POOLS,
            mode: 0o755,
        }]
    }

    /// For a machine with a pool, which the unit that creates a pool asks
    /// whether every member is there and empty (Q-370).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.is_persistent()
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(pools(config).into_iter().chain(found(config)).collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.keys().any(|key| key.starts_with(FOUND)) {
            return mount_what_is_found(step, build);
        }
        set_up_the_pools(step, build)
    }
}

/// The input a mount by identity is under: `found:/srv/cache`, saying
/// `<device>\n<subvolume, or nothing>`.
const FOUND: &str = "found:";

/// The step that sets the pools up, on a machine whose pools are made for
/// it: each created at its first start, imported, its key loaded, its
/// datasets made and mounted, and looked after.
fn pools(config: &Config) -> Option<Step> {
    // An installation's pools and a virtual machine's alike are made on the
    // machine (Q-370); a machine with a pool writes its file cache's share
    // (decision 0100).
    let (first, share) = config.pools.first().zip(config.file_cache_percent())?;
    let datasets = config.datasets();
    let paths: Vec<&str> = datasets.iter().map(|one| one.path).collect();
    let names: Vec<&str> = config
        .pools
        .iter()
        .map(|pool| pool.name.value.as_str())
        .collect();
    let mut step = Step::new(
        ID,
        format!(
            "Create and import the pools {} and mount {}",
            names.join(", "),
            if paths.is_empty() {
                "nothing".to_owned()
            } else {
                paths.join(", ")
            }
        ),
        crate::limits::WRITES,
    )
    .declared("pools.name", at(&first.name))
    .reads_nothing()
    .with(ARC, share.to_string());
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    for path in [LOADED, ARC_SHARE] {
        step = step.writes(Place::path(path));
    }
    for written in [
        format!("{ZED}.d/20-atomos.conf"),
        format!("{ZED}.d/{HARDENING_DROP_IN}"),
        format!("multi-user.target.wants/{ZED}"),
    ] {
        step = step.writes(unit(&written));
    }
    for pool in &config.pools {
        step = with_pool(step, pool);
    }
    if let Some(pool) = config
        .runtime_vault_pool()
        .filter(|pool| !pool.is_encrypted())
    {
        step = step.with(
            format!("{KEPT}{}", pool.name.value),
            dataset(&pool.name.value, RUNTIME_DATASET),
        );
    }
    step = with_the_runtime_vault(step, config);
    if let Some(pool) = config.early_key_pool() {
        step = step
            .with(
                format!("{EARLY}{}", pool.name.value),
                config.early_datasets().join(" "),
            )
            .writes(unit(EARLY_KEY_UNIT));
    }
    step = with_room(step, config, first);
    for one in &datasets {
        let mount = format!("{}.mount", escaped_path(one.path));
        step = step
            .writes(unit(&mount))
            .writes(unit(&format!("local-fs.target.wants/{mount}")));
    }
    // A machine with a pool keeps its state on one of them, and every
    // machine keeps at least its clock's place.
    step = step.writes(Place::path(OWNERS));
    for place in config.state_places() {
        step = step.with(
            format!("{OWNED}{}", place.path),
            format!("{} {} {:o}", place.user, place.group, place.mode),
        );
    }
    for one in &datasets {
        step = step.with(
            format!("{MOUNT}{}", one.path),
            format!(
                "{}\n{}\n{}\n{}\n{}",
                one.pool.name.value,
                one.name,
                u8::from(one.noexec),
                one.encrypted.map_or(PLAIN, Key::word),
                one.because
            ),
        );
    }
    Some(step)
}

/// `step`, with what it writes for `pool` and how the pool is said: its
/// creation, its import, what looks after it, and its key's unit where it
/// is encrypted.
fn with_pool(mut step: Step, pool: &Pool) -> Step {
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    let name = &pool.name.value;
    let (import, create) = (import_unit(name), create_unit(name));
    step = step
        .with(
            format!("{POOL}{name}"),
            format!(
                "{} {} {} {}",
                if pool.is_encrypted() {
                    "encrypted"
                } else {
                    "plain"
                },
                pool.disks.value,
                pool.layout().survives(),
                carried(pool.is_external())
            ),
        )
        .writes(unit(&format!("local-fs.target.wants/{import}")))
        .writes(unit(&import))
        .writes(unit(&format!("local-fs.target.wants/{create}")))
        .writes(unit(&create));
    for what in LOOKED_AFTER {
        let service = format!("atomos-{what}-{name}");
        step = step
            .writes(unit(&format!("{service}.service")))
            .writes(unit(&format!("{service}.timer")))
            .writes(unit(&format!("timers.target.wants/{service}.timer")));
    }
    if pool.is_encrypted() {
        step = step
            .writes(unit(&key_unit(name)))
            .writes(Place::path(format!("{CREDENTIAL_TABLES}/{ID}")));
    }
    step
}

/// `step`, with the room the state pool keeps for the journal's and the
/// runtime vault's datasets (Q-287), `first` the pool they are on, and the
/// unit that keeps it.
fn with_room(step: Step, config: &Config, first: &Pool) -> Step {
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    let reserving = reserve_unit(&first.name.value);
    let room = config
        .reserved()
        .iter()
        .map(|(one, size)| {
            format!(
                "{one} {}",
                size.map_or_else(|| SIZED_BY_THE_POOL.to_owned(), |size| size.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    step.with(format!("{RESERVE}{}", first.name.value), room)
        .writes(unit(&reserving))
        .writes(unit(&format!("local-fs.target.wants/{reserving}")))
}

/// The step that mounts what `mounts` names, found by its UUID or label: no
/// program runs, and what it writes is the units, their links and the devices'
/// patience.
fn found(config: &Config) -> Option<Step> {
    let first = config.mounts.first()?;
    let paths: Vec<&str> = config
        .mounts
        .iter()
        .map(|mount| mount.path.value.as_str())
        .collect();
    let mut step = Step::new(
        ID,
        format!("Configure mounts by UUID and label: {}", paths.join(", ")),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("mounts.path", at(&first.path));
    for mount in &config.mounts {
        let Some(device) = mount.device() else {
            continue;
        };
        let unit = format!("{}.mount", escaped_path(&mount.path.value));
        step = step
            .writes(Place::path(format!("{}/{unit}", systemd::DIRECTORY)))
            .writes(Place::path(format!(
                "{}/local-fs.target.wants/{unit}",
                systemd::DIRECTORY
            )))
            .writes(Place::path(format!(
                "{}/{}.device.d/10-atomos-patience.conf",
                systemd::DIRECTORY,
                escaped_path(&device)
            )))
            .with(
                format!("{FOUND}{}", mount.path.value),
                format!(
                    "{device}\n{}",
                    mount
                        .subvolume
                        .as_ref()
                        .map_or("", |subvolume| subvolume.value.as_str())
                ),
            );
    }
    // A person's home a mount holds is theirs at every start.
    let homes = config.mounted_homes();
    if !homes.is_empty() {
        step = step.writes(Place::path(HOMES_OWNED));
    }
    for (mount, user) in homes {
        step = step.with(
            format!("{OWNED}{}", mount.path.value),
            format!("{0} {0} 700", user.name.value),
        );
    }
    Some(step)
}

/// Write a mount unit for each filesystem `mounts` names, and the rules that
/// give a home one holds to its person ([`HOMES_OWNED`]).
fn mount_what_is_found(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    owned(
        step,
        build.image,
        HOMES_OWNED,
        "each person's home that a mount holds the person's, whoever made the filesystem \
         (mounts)",
    )?;
    for (key, value) in &step.inputs {
        let Some(path) = key.strip_prefix(FOUND) else {
            continue;
        };
        let (device, subvolume) = value.split_once('\n').unwrap_or((value, ""));
        let (kind, options) = if subvolume.is_empty() {
            (String::new(), Vec::new())
        } else {
            ("btrfs".to_owned(), vec![format!("subvol=/{subvolume}")])
        };
        systemd::mount(
            build.image,
            &Mount {
                what: device.to_owned(),
                path: path.to_owned(),
                kind,
                options,
                because: if subvolume.is_empty() {
                    format!("The filesystem {device}")
                } else {
                    format!("The subvolume {subvolume} of {device}")
                },
            },
        )?;
    }
    Ok(())
}

/// A dataset to mount, as the step carries it.
struct Mounted<'a> {
    /// Where.
    path: &'a str,
    /// Its pool.
    pool: &'a str,
    /// Its name inside the pool.
    name: &'a str,
    /// Whether nothing on it runs.
    noexec: bool,
    /// The key ZFS encrypts it with, where it does.
    encrypted: Option<Key>,
    /// Why.
    because: &'a str,
}

/// The datasets the step carries, or what is wrong with one.
fn mounted(step: &Step) -> Result<Vec<Mounted<'_>>, Error> {
    step.inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(MOUNT)?, value)))
        .map(|(path, value)| {
            let parts: Vec<&str> = value.splitn(5, '\n').collect();
            match parts[..] {
                [pool, name, noexec @ ("0" | "1"), key, because] => {
                    let encrypted = match key {
                        PLAIN => None,
                        "pool" => Some(Key::Pool),
                        "early" => Some(Key::Early),
                        _ => return Err(unplanned(&format!("the mount at {path} says {value:?}"))),
                    };
                    Ok(Mounted {
                        path,
                        pool,
                        name,
                        noexec: noexec == "1",
                        encrypted,
                        because,
                    })
                }
                _ => Err(unplanned(&format!("the mount at {path} says {value:?}"))),
            }
        })
        .collect()
}

/// An error for a step the planner does not produce.
fn unplanned(what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("{what}, which the planner does not produce"),
    }
}

/// A pool, as the step carries it.
struct Declared<'a> {
    /// Its name.
    name: &'a str,
    /// Whether its datasets are encrypted.
    encrypted: bool,
    /// How many disks it has.
    disks: &'a str,
    /// How many of its disks it survives, as `atomos-pools` is told.
    survives: &'a str,
    /// Whether its members may be on disks anybody can take out.
    external: bool,
}

/// The disks a pool's members may be on, as the input and `atomos-pools`
/// say it (Q-370): `external`, any, or `internal`, the machine's own alone.
fn carried(external: bool) -> &'static str {
    if external { "external" } else { "internal" }
}

/// The pools the step carries, or what is wrong with one.
fn declared(step: &Step) -> Result<Vec<Declared<'_>>, Error> {
    step.inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(POOL)?, value)))
        .map(|(name, value)| {
            let parts: Vec<&str> = value.split(' ').collect();
            match parts[..] {
                [
                    kind @ ("encrypted" | "plain"),
                    disks,
                    survives,
                    on @ ("internal" | "external"),
                ] if disks.parse::<u32>().is_ok() && survives.parse::<u8>().is_ok() => {
                    Ok(Declared {
                        name,
                        encrypted: kind == "encrypted",
                        disks,
                        survives,
                        external: on == "external",
                    })
                }
                _ => Err(unplanned(&format!("the pool {name} said as {value:?}"))),
            }
        })
        .collect()
}

/// Each of `datasets` mounted at boot, once its pool is imported and its key
/// loaded -- the pool's, or the early key (Q-399).
fn each_mounted(image: &mut Rootfs, datasets: &[Mounted<'_>]) -> Result<(), Error> {
    for one in datasets {
        let mut needs = vec![import_unit(one.pool)];
        match one.encrypted {
            Some(Key::Pool) => needs.push(key_unit(one.pool)),
            Some(Key::Early) => needs.push(EARLY_KEY_UNIT.to_owned()),
            None => {}
        }
        systemd::dataset(
            image,
            &systemd::Dataset {
                name: dataset(one.pool, one.name),
                path: one.path.to_owned(),
                options: if one.noexec {
                    vec!["noexec".to_owned()]
                } else {
                    Vec::new()
                },
                needs,
                // The early key's are among the local filesystems: what
                // gives it waits for nothing that waits for them.
                keyed: one.encrypted == Some(Key::Pool),
                because: one.because.to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Load ZFS at boot with the ARC's share, and set up each pool: created at
/// the machine's first start, imported, its key loaded where it has one,
/// its datasets made where they are not and mounted, and looked after --
/// and `zed` started, confined, to say what the pools go through.
fn set_up_the_pools(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let pools = declared(step)?;
    let share = step
        .inputs
        .get(ARC)
        .and_then(|share| share.parse::<u8>().ok())
        .filter(|share| (1..=100).contains(share));
    let (Some(share), false) = (share, pools.is_empty()) else {
        return Err(unplanned(
            "a step with no pool, or no share of the memory for the ARC",
        ));
    };
    let datasets = mounted(step)?;
    loaded(build.image, share)?;

    let mut table = String::from(
        "# Generated by atomos. Do not edit.\n\
         # Each encrypted pool's key, derived from the vault, given to the unit\n\
         # that loads it (decision 0054).\n",
    );
    for declared in &pools {
        let pool = declared.name;
        created(build.image, declared)?;
        // What has no key of its own: made by the import, where it is not
        // there yet.
        let plain: Vec<String> = datasets
            .iter()
            .filter(|one| one.pool == pool && one.encrypted.is_none())
            .map(|one| dataset(pool, one.name))
            .chain(step.inputs.get(&format!("{KEPT}{pool}")).cloned())
            .collect();
        imported(build.image, (pool, declared.external), &plain)?;
        let keyed: Vec<String> = datasets
            .iter()
            .filter(|one| one.pool == pool && one.encrypted == Some(Key::Pool))
            .map(|one| dataset(pool, one.name))
            .collect();
        if declared.encrypted && !keyed.is_empty() {
            key_loaded(
                build.image,
                &Loading {
                    unit: &key_unit(pool),
                    pool,
                    what: format!("Load the pool {pool}'s key"),
                    datasets: &keyed,
                    from: (atomos_config::schema::vault::KEYRING_UNIT, GIVE),
                    early: false,
                },
            )?;
            let _ = writeln!(table, "pool\t{}\t{KEY}\t{pool}", key_unit(pool));
        }
        looked_after(build.image, pool)?;
    }
    for (key, value) in &step.inputs {
        if let Some(pool) = key.strip_prefix(EARLY) {
            early_loaded(build.image, pool, value)?;
        } else if let Some(pool) = key.strip_prefix(RESERVE) {
            let early = step.inputs.contains_key(&format!("{EARLY}{pool}"));
            reserving(build.image, pool, &room_of(pool, value)?, early)?;
        }
    }
    each_mounted(build.image, &datasets)?;
    step.inputs
        .get(RUNTIME_VAULT)
        .map_or(Ok(()), |kept| runtime_vault_mounted(build.image, kept))?;
    owned(
        step,
        build.image,
        OWNERS,
        "each place a service keeps state in its owner's, though the service has not started \
         (decision 0094)",
    )?;
    if pools.iter().any(|declared| declared.encrypted) {
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/{ID}"),
                table.as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
    }
    zed(build.image)
}

/// The rules of `file`, [`OWNERS`] or [`HOMES_OWNED`]: each place the
/// step says is owned, a directory of its owner, group and mode -- made
/// where it is not there, and given them where it is, as `tmpfiles.d(5)`
/// reads `d` -- or nothing where the step says none.
fn owned(step: &Step, image: &mut Rootfs, file: &str, because: &str) -> Result<(), Error> {
    let mut rules = String::new();
    for (key, value) in &step.inputs {
        let Some(path) = key.strip_prefix(OWNED) else {
            continue;
        };
        let parts: Vec<&str> = value.split(' ').collect();
        let [user, group, mode] = parts[..] else {
            return Err(unplanned(&format!("the place {path} owned as {value:?}")));
        };
        let Some(mode) = u32::from_str_radix(mode, 8)
            .ok()
            .filter(|mode| *mode <= 0o7777)
        else {
            return Err(unplanned(&format!("the place {path} owned as {value:?}")));
        };
        let _ = writeln!(rules, "d {path} {mode:04o} {user} {group} -");
    }
    if rules.is_empty() {
        return Ok(());
    }
    systemfile::install(
        image,
        &SystemFile {
            path: file.to_owned(),
            contents: rules,
            because: because.to_owned(),
        },
    )
}

/// The credential a pool's key is given to its unit under.
const KEY: &str = "key";

/// ZFS loaded as the machine starts, and its ARC held to `share` per cent of
/// the memory the machine has: worked out by `atomos-init` before systemd
/// starts, as the image cannot know the memory, and given to the module as
/// a number ([`ARC_SHARE`]).
fn loaded(image: &mut Rootfs, share: u8) -> Result<(), Error> {
    systemfile::install(
        image,
        &SystemFile {
            path: LOADED.to_owned(),
            contents: "# Generated by atomos. Do not edit.\n\
                       # ZFS, loaded before any pool is imported (decision 0054).\n\
                       zfs\n"
                .to_owned(),
            because: "ZFS, loaded as the machine starts".to_owned(),
        },
    )?;
    systemfile::install(
        image,
        &SystemFile {
            path: ARC_SHARE.to_owned(),
            contents: format!(
                "# Generated by atomos. Do not edit.\n\
                 # The share of the memory, in per cent, the ZFS ARC holds at most: atomos\n\
                 # derives it from what else the machine runs (decision 0054), and\n\
                 # atomos-init writes /etc/modprobe.d/atomos-zfs.conf of it at every start.\n\
                 {share}\n"
            ),
            because: format!("the ARC's share of the memory, {share} %"),
        },
    )
}

/// The pool `declared` created by a unit of its own at the machine's first
/// start (Q-370), before its import: `atomos-pools create`, which asks ZFS's
/// libraries (`atomos-zfs`) and runs no other program, one argument vector
/// and no shell (the owner's of 2026-12-22, evening item 6.1). It does
/// nothing where the pool's GUID is kept on the ESP, whether or not its
/// disks are there: a pool whose GUID is kept is never created again.
/// Otherwise it waits a minute at most for every member to be there and
/// empty, creates the pool on them with every pool's properties and its
/// layout, and keeps its GUID before it is imported; the root dataset's
/// properties are the import's, set at every start before a dataset of it
/// is made. Never forced: a member that holds anything but this machine's
/// own pool is never written over, and `atomos-pools` refuses it. A pool
/// that is not created fails the unit, said at the journal's error level,
/// and its import with it; one created whose GUID is not kept is let go
/// again, and fails it too -- the next start keeps it, as this machine's.
///
/// A shutdown that comes while it runs stops it, as it stops every early
/// service ([`systemd::Service::early`]): `atomos-pools` holds the stop off
/// where the act may not end -- while labels are cleared, the pool is
/// created and its GUID kept -- and ends at once while a member is waited
/// for, writing nothing; the ESP is unmounted only once it has ended. A
/// power cut instead leaves the pool as the marked writing lets the next
/// start tell it -- labels of a creation that never committed, which
/// `atomos-pools` clears and creates again, or a pool of this machine's
/// whose GUID was not kept, which it keeps (`made`) -- or its GUID kept
/// whole.
///
/// Run as root ([`Root::Storage`]): the pool's root dataset is root's, never
/// a uid the next service is given. Holding the right to administer alone,
/// which every ZFS ioctl asks for whoever asks, with `/dev/zfs` and the disks
/// alone of the devices, and the directory on the ESP the GUIDs are kept in
/// to write: `atomos-pools` reads each disk's table, clears what a creation
/// cut short left on a member, and keeps the GUID. Not the right to override
/// permissions: root owns every disk's node and, with `umask=0077`, every
/// file of the ESP.
fn created(image: &mut Rootfs, declared: &Declared<'_>) -> Result<(), Error> {
    let pool = declared.name;
    let start = create(declared);
    let mut service = Service::new(
        create_unit(pool).trim_end_matches(".service"),
        format!("Create the pool {pool} at the machine's first start"),
    )
    .running(&start.iter().map(String::as_str).collect::<Vec<_>>())
    .wanted_by("local-fs.target");
    service.kind = Kind::Standing;
    service.restart = Restart::Never;
    service.early = true;
    service.user = User::Root(Root::Storage);
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs, Device::Disks];
    // Where `atomos-init` mounted the ESP; `-`: a machine without it starts
    // the unit, and `atomos-pools` says why it creates nothing.
    service.writable = vec![format!("-{}", recorded_in())];
    // And unmounted only once the unit has ended, at a shutdown that comes
    // while it runs: the GUID it keeps is written whole or not at all.
    service.mounts = vec![recorded_in().to_owned()];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
    ];
    service.limits.time = Some(CREATE_LIMIT.to_owned());
    systemd::install(image, &service)
}

/// The directory on the ESP the GUIDs of the pools a machine created are
/// kept in ([`RECORD`]).
fn recorded_in() -> &'static str {
    RECORD
        .rsplit_once('/')
        .map_or(RECORD, |(directory, _)| directory)
}

/// What creates the pool `declared`, the unit's one argument vector: see
/// [`created`].
fn create(declared: &Declared<'_>) -> Vec<String> {
    [
        CHECKER,
        "create",
        declared.name,
        declared.disks,
        declared.survives,
        carried(declared.external),
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(
        POOL_PROPERTIES
            .iter()
            .map(|(property, value)| format!("{property}={value}")),
    )
    .collect()
}

/// A pool imported by a unit of its own, before the local filesystems are
/// mounted, by the GUID the machine created it with (Q-370) and by nothing
/// else, from its members alone: `atomos-pools import`, which asks ZFS's
/// libraries (`atomos-zfs`) and runs no other program. Its disks waited for
/// as the kernel makes or removes each one's node in `/dev`, told by
/// inotify -- no socket, which root's units never open -- the pool imported
/// once it is seen whole, or once one has been missing for ten seconds,
/// said at the journal's error level; not at all, failing the unit, where
/// it is not seen within a minute or another machine has it. A pool there of its name with another
/// GUID is never imported, and said; one imported already with another
/// fails the unit. A pool whose GUID is kept is never created again: one
/// that is not there stays not there, loudly. A shutdown that comes before
/// it has started cancels it, rather than starting it once the ESP it reads
/// the GUID from is unmounted.
///
/// Never forced: a pool another host ID imported last is another
/// machine's until somebody says otherwise. Nothing of it mounted by ZFS,
/// which the mount units do; and no cache file, which a root in memory
/// would not keep. Then, imported, what a creation a crash cut short may
/// have left undone, and what a configuration added since: the root's
/// properties set again, and each of `plain` -- the datasets of the pool
/// that have no key -- made where it is not there yet, never mounted. Run
/// as root ([`Root::Storage`]), so that each dataset's root is root's,
/// holding the right to administer alone, with `/dev/zfs` and the disks
/// alone of the devices: root owns every disk's node, and every file of the
/// ESP it reads.
fn imported(
    image: &mut Rootfs,
    (pool, external): (&str, bool),
    plain: &[String],
) -> Result<(), Error> {
    let properties: Vec<String> = ROOT_PROPERTIES
        .iter()
        .map(|(property, value)| format!("{property}={value}"))
        .collect();
    let mut start = vec![CHECKER, "import", pool, carried(external)];
    start.extend(properties.iter().map(String::as_str));
    start.extend(plain.iter().map(String::as_str));
    let mut service = Service::new(
        import_unit(pool).trim_end_matches(".service"),
        format!("Import the pool {pool}"),
    )
    .running(&start)
    .wanted_by("local-fs.target");
    service.kind = Kind::Standing;
    service.restart = Restart::Never;
    service.early = true;
    service.user = User::Root(Root::Storage);
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs, Device::Disks];
    let create = create_unit(pool);
    service.requires = vec![create.clone()];
    // The GUID it imports by is read off the ESP.
    service.mounts = vec![recorded_in().to_owned()];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
        create,
    ];
    service.limits.time = Some(IMPORT_LIMIT.to_owned());
    systemd::install(image, &service)
}

/// The room `value` says the datasets of `pool` keep, as [`with_room`]
/// writes it: a line each, the dataset and its bytes.
fn room_of<'a>(pool: &str, value: &'a str) -> Result<Vec<(&'a str, Option<u64>)>, Error> {
    value
        .lines()
        .map(|line| match line.split_once(' ') {
            Some((one, SIZED_BY_THE_POOL)) => Ok((one, None)),
            Some((one, size)) => size
                .parse::<u64>()
                .map(|size| (one, Some(size)))
                .map_err(|_| unplanned(&format!("the room of {one} said as {size:?}"))),
            None => Err(unplanned(&format!("the room of {pool} said as {line:?}"))),
        })
        .collect()
}

/// The room the journal's, the runtime vault's and the services' kept
/// state's datasets keep on the state pool `pool`
/// (Q-287, decision 0094): set as each one's `reservation` at every boot,
/// once the pool is imported -- and where they are encrypted, `early`, once
/// the early key's unit made them -- by a unit of its own -- `room` the datasets
/// and their bytes, none for a tenth of the pool, at most
/// [`JOURNAL_RESERVATION_MOST`], as journald sizes a journal it is told
/// nothing about. The rest of the pool filled, they still have theirs:
/// journald keeps writing, and the keyring keeps what it is handed. A
/// reservation the pool has no room for is said at the error level, and
/// the unit fails; nothing waits for it.
fn reserving(
    image: &mut Rootfs,
    pool: &str,
    room: &[(&str, Option<u64>)],
    early: bool,
) -> Result<(), Error> {
    let start = reserve(pool, room);
    let start: Vec<&str> = start.iter().map(String::as_str).collect();
    let mut service = Service::new(
        reserve_unit(pool).trim_end_matches(".service"),
        format!("Keep room on the pool {pool} for what atomos keeps on it"),
    )
    .running(&start)
    .wanted_by("local-fs.target");
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.early = true;
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs];
    service.leaves_nothing = Some("it sets the room datasets keep, and makes nothing".to_owned());
    let import = import_unit(pool);
    service.requires = vec![import.clone()];
    service.after = vec![import];
    if early {
        service.requires.push(EARLY_KEY_UNIT.to_owned());
        service.after.push(EARLY_KEY_UNIT.to_owned());
    }
    service.limits.time = Some(RESERVE_LIMIT.to_owned());
    systemd::install(image, &service)
}

/// What sets the reservations of [`reserving`]: `atomos-pools reserve`,
/// the most a tenth comes to, and each dataset and its bytes or `tenth`.
fn reserve(pool: &str, room: &[(&str, Option<u64>)]) -> Vec<String> {
    let mut start = vec![
        CHECKER.to_owned(),
        "reserve".to_owned(),
        pool.to_owned(),
        JOURNAL_RESERVATION_MOST.to_string(),
    ];
    for (one, size) in room {
        start.push((*one).to_owned());
        start.push(size.map_or_else(|| SIZED_BY_THE_POOL.to_owned(), |size| size.to_string()));
    }
    start
}

/// The early key's unit (Q-399), for the datasets of `pool` that `early`
/// names, apart by spaces: before the local filesystems, given the key by
/// the early unit -- and the key sealed, which it keeps on the pool where
/// the pool keeps none yet, at its first start (Q-370).
fn early_loaded(image: &mut Rootfs, pool: &str, early: &str) -> Result<(), Error> {
    let early: Vec<String> = early.split(' ').map(str::to_owned).collect();
    key_loaded(
        image,
        &Loading {
            unit: EARLY_KEY_UNIT,
            pool,
            what: format!("Load the pool {pool}'s early key"),
            datasets: &early,
            from: (EARLY_UNIT, EARLY_GIVE),
            early: true,
        },
    )
}

/// A key to load, and where from.
struct Loading<'a> {
    /// The unit that loads it.
    unit: &'a str,
    /// The pool its datasets are of.
    pool: &'a str,
    /// What the unit says it does.
    what: String,
    /// The datasets, as ZFS names them.
    datasets: &'a [String],
    /// The unit that gives it, and the socket it gives it on.
    from: (&'a str, &'a str),
    /// Whether it is the early key (Q-399): loaded before the local
    /// filesystems are mounted -- two of them need it -- and stopping the
    /// machine where it does not load, as a vault that does not open does.
    early: bool,
}

/// The credential the early key's unit is given the key sealed as, which it
/// keeps on a pool that keeps none yet (Q-370).
const SEALED: &str = "sealed";

/// A key loaded into each of the `datasets` that does not have it yet:
/// given as a credential -- by the keyring, an encrypted pool's, or by the
/// early unit, the early key (Q-399) -- in memory of the unit's own that
/// systemd takes away as the unit ends, read by `atomos-pools key` into
/// memory it wipes, handed to ZFS's library from there, and written
/// nowhere. A oneshot, so that it does end.
///
/// A dataset not there yet -- the machine's first start, or one the
/// configuration added since (Q-370) -- is made with that key, its own
/// encryption root, never mounted -- as root ([`Root::Storage`]), so that
/// its root is root's. The early key's unit, `atomos-pools early-key`,
/// first keeps the early key sealed on the pool where the pool keeps none:
/// before any dataset is made with it, so that a start cut short between
/// the two opens the same key at the next.
fn key_loaded(image: &mut Rootfs, loading: &Loading<'_>) -> Result<(), Error> {
    let start = load(loading);
    let import = import_unit(loading.pool);
    let (giver, socket) = loading.from;
    let mut service = Service::new(
        loading.unit.trim_end_matches(".service"),
        loading.what.clone(),
    )
    .running(&start);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    // It makes a dataset where one is not there yet, whose root is root's.
    service.user = User::Root(Root::Storage);
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs];
    service.credentials = vec![(KEY.to_owned(), socket.to_owned())];
    if loading.early {
        service
            .credentials
            .push((SEALED.to_owned(), socket.to_owned()));
    }
    service.requires = vec![import.clone(), giver.to_owned()];
    service.after = vec![import, giver.to_owned()];
    service.early = loading.early;
    // A key that does not open stops the machine, the reason on its console,
    // as the keyring does (decision 0031); interim, until the image runs
    // without secrets instead (Q-499, roadmap M7.34).
    if loading.early {
        service.failing = systemd::Failing::Halts;
    }
    service.limits.time = Some(KEY_LIMIT.to_owned());
    systemd::install(image, &service)
}

/// What loads the key of [`key_loaded`], or makes a dataset with it:
/// `atomos-pools key`, or `early-key` and the property the early key is
/// kept on, sealed.
fn load<'a>(loading: &Loading<'a>) -> Vec<&'a str> {
    let mut start = if loading.early {
        vec![
            CHECKER,
            "early-key",
            loading.pool,
            ENCRYPTION,
            EARLY_KEY_PROPERTY,
        ]
    } else {
        vec![CHECKER, "key", loading.pool, ENCRYPTION]
    };
    start.extend(loading.datasets.iter().map(String::as_str));
    start
}

/// What looks after each pool, each a service of atomos's and its timer,
/// `atomos-<what>-<pool>`: its scrub, its trim, the check of its devices'
/// health and of its room.
const LOOKED_AFTER: [&str; 4] = ["scrub", "trim", "device-errors", "pool-room"];

/// How full a pool may get before it is said: nine tenths of the room its
/// datasets may fill (Q-296), as the room watch reads it.
pub const FULL: u32 = 90;

/// A pool looked after: scrubbed every month and trimmed every week, its
/// devices' health checked and its room watched every day (Q-296) -- each a
/// service of atomos's own, `atomos-pools` and the act, as a user of the
/// moment with `/dev/zfs` alone of the devices, started by a timer. A scrub
/// and a trim are ZFS's to run, in the kernel, and each service waits for
/// its end; the two that look hold nothing of root's.
///
/// - The trim names the disks ZFS can write to, `ONLINE` or `DEGRADED`, one
///   by one, and waits for each: OpenZFS refuses a whole trim for one disk
///   it cannot write to -- one it did not find as it imported the pool,
///   `UNAVAIL`, and one `OFFLINE`, `FAULTED` or `REMOVED` -- which is said
///   at the warning level and left to the health check. A disk that takes
///   no discard is said, and fails nothing; a pool none of whose disks
///   takes one is said as that; a pool with no disk ZFS can write to fails
///   the unit.
/// - The health check reads the pool's state, the one reading of it, and
///   its status as `zpool status -x` counts a pool healthy: said at the
///   info level, or whole -- the pool's health, each device that is not
///   online or met an error, the data it lost and ZFS's status with the
///   message of its knowledge base -- at the error level, the unit failing.
/// - The room watch reads the root dataset's `used`, each reservation
///   within it counted whole, against `used` and `available` together,
///   ZFS's own reserve (its slop space) left out -- not `zpool list`'s
///   `capacity`, the share of the pool's blocks written: a pool nothing
///   more can be written to still has that reserve and every reservation
///   not yet written to unwritten, on a pool of a few gibibytes more than a
///   tenth of it, so that a full one never reached nine tenths (a mirror
///   filled on a running machine, 2026-12-22). From [`FULL`] per cent on it
///   is said at the warning level, the unit failing.
fn looked_after(image: &mut Rootfs, pool: &str) -> Result<(), Error> {
    let full = FULL.to_string();
    let [scrubbed, trimmed, checked, watched] = LOOKED_AFTER;
    for (what, description, start, administers, calendar, spread) in [
        (
            scrubbed,
            format!("Scrub the pool {pool}"),
            vec![CHECKER, "scrub", pool],
            true,
            "monthly",
            "1d",
        ),
        (
            trimmed,
            format!("Trim the pool {pool}'s disks"),
            vec![CHECKER, "trim", pool],
            true,
            // A week from the scrub's first, which reads every disk too.
            "Sun *-*-* 03:00:00",
            "1d",
        ),
        (
            checked,
            format!("Check the health of the pool {pool}'s devices"),
            vec![CHECKER, "health", pool],
            false,
            "daily",
            "1h",
        ),
        (
            watched,
            format!("Check how full the pool {pool} is"),
            vec![CHECKER, "room", pool, &full],
            false,
            "daily",
            "1h",
        ),
    ] {
        let name = format!("atomos-{what}-{pool}");
        let mut service = Service::new(&name, description.clone()).running(&start);
        service.kind = Kind::Oneshot;
        service.restart = Restart::Never;
        if administers {
            service.capabilities = vec![Capability::Administer];
        }
        service.devices = vec![Device::Zfs];
        service.leaves_nothing =
            Some("it scrubs, trims or reads the state of a pool, and makes nothing".to_owned());
        service.after = vec![import_unit(pool)];
        systemd::install(image, &service)?;
        systemd::timer(
            image,
            &Timer {
                service: &name,
                description: &format!("{description}, now and then"),
                calendar,
                spread,
            },
        )?;
    }
    Ok(())
}

/// `zed`, ZFS's event daemon, started with the machine and confined: what
/// the pools go through -- a disk lost, a scrub's end, a checksum error --
/// said in the journal, under its own name, by the scripts OpenZFS ships.
fn zed(image: &mut Rootfs) -> Result<(), Error> {
    let pid = format!("/run/{ZED_RUNTIME}/zed.pid");
    let state = format!("/run/{ZED_RUNTIME}/zed.state");
    systemd::change(
        image,
        &Changed {
            unit: ZED,
            name: "20-atomos",
            because: &[
                "zed keeps its process ID and its state in a directory systemd makes for",
                "it: the rest of /run is not its to write.",
            ],
            description: None,
            requires: &[],
            after: &["systemd-modules-load.service"],
            start: &["/usr/sbin/zed", "-F", "-p", &pid, "-s", &state],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
        },
    )?;
    systemd::harden(
        image,
        &Daemon {
            unit: ZED,
            because: &[
                "zed reads the events of the pools from ZFS and runs a script for each, which",
                "says it in the journal. It keeps CAP_SYS_ADMIN, which reading the events takes;",
                "it opens /dev/zfs and the disks, which a script that replaces one acts on,",
                "and listens on netlink to udev for a disk that comes or goes.",
            ],
            families: &["AF_UNIX", "AF_NETLINK"],
            capabilities: &[Capability::Administer],
            writes: &[],
            runtime: Some(ZED_RUNTIME),
            state: None,
            configuration_mode: None,
            devices: &[
                "/dev/zfs rw",
                "block-sd rw",
                "block-virtblk rw",
                "block-blkext rw",
            ],
            system_calls: &[],
            lifted: &[],
        },
    )?;
    systemd::enable(image, ZED, "multi-user.target")
}

#[cfg(test)]
mod tests {
    /// Requirement: the owner's of 2026-12-22, evening item 6.1 -- no unit
    /// of a pool's runs a shell or `zpool` or `zfs`: each asks
    /// `atomos-pools` for its act, the creation among them. Technique:
    /// equivalence partitioning of the units. Oracle: specification.
    #[test]
    fn each_unit_of_a_pool_asks_atomos_pools_for_its_act_and_runs_no_shell() {
        let declared = |disks, survives, external| super::Declared {
            name: "data",
            encrypted: false,
            disks,
            survives,
            external,
        };
        assert_eq!(
            super::create(&declared("1", "0", false)),
            [
                super::CHECKER,
                "create",
                "data",
                "1",
                "0",
                "internal",
                "ashift=12",
                "cachefile=none"
            ]
        );
        assert_eq!(
            super::create(&declared("2", "1", true))[2..6],
            ["data", "2", "1", "external"]
        );
        let loading = |datasets: &[String], early: bool| {
            super::load(&super::Loading {
                unit: "",
                pool: "data",
                what: String::new(),
                datasets,
                from: ("", ""),
                early,
            })
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
        };
        let journal = vec!["data/atomos-journal".to_owned()];
        assert_eq!(
            loading(&journal, true),
            [
                super::CHECKER,
                "early-key",
                "data",
                super::ENCRYPTION,
                super::EARLY_KEY_PROPERTY,
                "data/atomos-journal"
            ]
        );
        assert_eq!(
            loading(&journal, false),
            [
                super::CHECKER,
                "key",
                "data",
                super::ENCRYPTION,
                "data/atomos-journal"
            ]
        );
        assert_eq!(
            super::reserve(
                "data",
                &[
                    ("data/atomos-journal", None),
                    ("data/atomos-keyring", Some(67_108_864))
                ]
            ),
            [
                super::CHECKER.to_owned(),
                "reserve".to_owned(),
                "data".to_owned(),
                super::JOURNAL_RESERVATION_MOST.to_string(),
                "data/atomos-journal".to_owned(),
                super::SIZED_BY_THE_POOL.to_owned(),
                "data/atomos-keyring".to_owned(),
                "67108864".to_owned(),
            ]
        );
    }

    /// Where the runtime vault's mount unit is written, as systemd names a
    /// mount by its path.
    const RUNTIME_VAULT_MOUNT: &str = "/etc/systemd/system/var-lib-atomos\\x2dkeyring-vault.mount";

    /// The runtime vault of the pool `data`, keyed as `keyed` says, mounted
    /// in an empty image: the image, and the mount unit as text.
    fn runtime_vault(keyed: &str) -> (atomos_modulekit::rootfs::Rootfs, String) {
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        super::runtime_vault_mounted(&mut image, &format!("data {keyed}"))
            .unwrap_or_else(|error| panic!("mounted: {}", atomos_error::said(&error)));
        let mount = String::from_utf8(
            image
                .read(RUNTIME_VAULT_MOUNT)
                .expect("the mount unit is written")
                .to_vec(),
        )
        .expect("a unit is text");
        (image, mount)
    }

    /// Requirement: Q-128 -- the runtime vault is the dataset
    /// `<pool>/atomos-keyring`, mounted once its pool is imported, with the
    /// local filesystems, executing nothing, and never waiting for a key the
    /// vault itself derives: the keyring it is for gives those. Technique:
    /// equivalence partitioning -- a plain pool. Oracle: systemd.mount(5) and
    /// systemd.unit(5): `What=`, `Where=`, `Type=`, `Options=`, the
    /// dependencies, and the `local-fs.target.wants/` link `[Install]` makes.
    #[test]
    fn the_runtime_vault_is_mounted_from_its_dataset_once_the_pool_is_imported() {
        use atomos_modulekit::rootfs::{Content, Owner};
        let (image, mount) = runtime_vault(super::PLAIN);
        for line in [
            "Requires=atomos-pool-import-data.service",
            "After=atomos-pool-import-data.service",
            "What=data/atomos-keyring",
            "Where=/var/lib/atomos-keyring/vault",
            "Type=zfs",
            "Options=nodev,nosuid,noexec",
            "TimeoutSec=10s",
            "WantedBy=local-fs.target",
        ] {
            assert!(
                mount.lines().any(|written| written == line),
                "{line} in:\n{mount}"
            );
        }
        assert!(!mount.contains("pool-key"), "{mount}");
        assert!(!mount.contains("early"), "{mount}");
        assert_eq!(
            image
                .entry(
                    "/etc/systemd/system/local-fs.target.wants/\
                     var-lib-atomos\\x2dkeyring-vault.mount"
                )
                .map(|entry| &entry.content),
            Some(&Content::Symlink(
                "../var-lib-atomos\\x2dkeyring-vault.mount".to_owned()
            ))
        );
        // Its directory and the mount point, root's and nobody else's: what
        // is there before the dataset is mounted is no less secret.
        for directory in ["/var/lib/atomos-keyring", "/var/lib/atomos-keyring/vault"] {
            let entry = image
                .entry(directory)
                .unwrap_or_else(|| panic!("{directory} is made"));
            assert_eq!(entry.content, Content::Directory, "{directory}");
            assert_eq!(entry.mode & 0o7777, 0o700, "{directory}");
            assert_eq!(entry.owner, Owner::ROOT, "{directory}");
        }
    }

    /// Requirement: Q-399 -- on an encrypted pool the runtime vault's dataset
    /// is opened with the early key, so its mount waits for the unit that
    /// loads it as well as the import. Technique: equivalence partitioning --
    /// an encrypted pool -- and error guessing: a runtime vault said without
    /// its pool, and a file where its directory belongs. Oracle:
    /// systemd.unit(5) -- `Requires=` and `After=` list every unit,
    /// space-separated -- and Q-399 as decided.
    #[test]
    fn on_an_encrypted_pool_the_runtime_vault_waits_for_the_early_key_too() {
        let (_, mount) = runtime_vault(super::EARLY_KEYED);
        for line in [
            "Requires=atomos-pool-import-data.service atomos-early-key.service",
            "After=atomos-pool-import-data.service atomos-early-key.service",
            "What=data/atomos-keyring",
        ] {
            assert!(
                mount.lines().any(|written| written == line),
                "{line} in:\n{mount}"
            );
        }
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        assert!(super::runtime_vault_mounted(&mut image, "data").is_err());
        assert!(!image.exists(RUNTIME_VAULT_MOUNT));
        // A file where the vault's directory belongs: refused by its path,
        // and no mount is written that would mount over it.
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        image
            .write(super::RUNTIME_DIRECTORY, b"", 0o600)
            .expect("written");
        let said = atomos_error::said(
            &super::runtime_vault_mounted(&mut image, "data plain")
                .expect_err("a file in the directory's place is refused"),
        );
        assert!(
            said.contains(&format!("making {}", super::RUNTIME_DIRECTORY)),
            "{said}"
        );
        assert!(!image.exists(RUNTIME_VAULT_MOUNT));
    }
}
