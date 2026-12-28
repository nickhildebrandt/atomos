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
//!   disk, laid out as `mirrored` says, with the properties every pool has.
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
//!   device vault's and the journal's datasets, which are needed before
//!   the vault is open -- opened by the early unit the way the vault opens,
//!   given to a unit of this module's before the local filesystems are
//!   mounted, and written nowhere either. A key that does not load stops the
//!   machine, as a vault that does not open does.
//! - **No `/etc/fstab`** (master prompt D-30): mount units, named as systemd
//!   names them after their paths.
//! - **The ARC's share of the memory is what `file_cache` says**
//!   ([`atomos_config::schema::Config::file_cache_percent`]): carried where
//!   `atomos-pools arc` reads it ([`atomos_pools::arc::SHARE`], one name of
//!   the program's, decision 0367), and worked out in bytes of the memory
//!   the machine has by [`ARC_UNIT`] at every start, which writes it to
//!   OpenZFS's parameter once the module is loaded and before any pool is
//!   created or imported.
//! - **Block cloning is off** ([`BLOCK_CLONING_OFF`]; the owner, 2026-12-24,
//!   amending Q-510): a module option in the image ([`OPTIONS`]), which
//!   OpenZFS is given as it loads, until a release atomos ships mends its
//!   issue 19739.
//! - **Every pool is looked after**: scrubbed every month, trimmed every
//!   week, its devices' health checked and its room watched every day, each
//!   by a service of atomos's own under the baseline, started by a timer --
//!   and what ZFS meets meanwhile is said by `zed`, confined, in the journal.
//!
//! **And the places of a person's home their session's programs see**
//! (the coordinator's ruling (b) of 2026-12-23): each place the shell's parts and the
//! compositor read or write ([`atomos_programs::SESSION_HOME_PLACES`]), and
//! each directory of the base it is below, made for each person of the
//! desktop at every start, before the
//! session -- the person's, `0700`, and only where it is not there: what is
//! there is the person's own, kept as the person left it. The units bind
//! each place from the same list, so that none is bound that is not made.
//! `systemd-tmpfiles` follows no link a person put in its way to a place
//! that is not theirs (an "unsafe path transition", refused and said).
//!
//! **And each person's home a filesystem other than the image's holds** --
//! a dataset of a pool or a mount, at the home or above it
//! ([`Config::held_homes`]): the home the image makes, the person's, is
//! hidden under it, and the filesystem's top is whoever made it -- root,
//! for every dataset the pools' units make. So the home is given to its
//! person, `0700`, at every start once the local filesystems are mounted
//! ([`HOMES_OWNED`]) -- made there where it is not there yet -- whether
//! the filesystem was made at the machine's first start, received from a
//! backup, or declared since: without it the person's session writes
//! nothing of its own, its secrets and alarms among it.
//!
//! **And `mounts`** (Q-114): a filesystem that exists already, found by its
//! UUID or its label -- a subvolume of it, for btrfs -- mounted the same way, on
//! every target. It is the one storage a machine without pools has, and it
//! needs nothing installed: the kernel finds the filesystem's type itself.
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md

use std::fmt::Write as _;

use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_config::layers::Layer;
use atomos_config::project::CLUSTER_DATA;
use atomos_config::schema::mounts::{HOMES_OWNED, escaped_path};
use atomos_config::schema::storage::{
    ARC_UNIT, CHECKER, EARLY_KEY_PROPERTY, EARLY_KEY_UNIT, ENCRYPTION, Key, Owner, POOL_PROPERTIES,
    Pool, RECORD, ROOT_PROPERTIES, ZED, ZED_RUNTIME, create_unit, dataset, import_unit,
    journal_reservation_said, key_unit, reserve_unit,
};
use atomos_config::schema::vault::{
    DEVICE_VAULT_DATASET, DEVICE_VAULT_MOUNT, EARLY_GIVE, EARLY_UNIT, GIVE, KEYRING_DIRECTORY,
};
use atomos_config::schema::{Config, at, home_of};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    AddressFamily, Capability, Device, Failing, Kind, ProgramManifest, Restart, Root, User,
};
use atomos_vault::CREDENTIAL_TABLES;

use crate::systemd::{self, Changed, Daemon, First, Mount, Service, Stage, Timer};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("storage");

/// The input a pool is under: `pool:data`, saying `encrypted` or `plain`,
/// how many disks it has, `mirrored` or `single`, and `internal` or
/// `external` -- the disks its members may be on ([`carried`]) -- apart by
/// spaces.
const POOL: &str = "pool:";

/// The input the device vault's dataset is under, where a plain pool keeps
/// it: `kept:<pool>`, saying the dataset as ZFS names it.
const KEPT: &str = "kept:";

/// The input a dataset's mount is under: `mount:/srv`, saying
/// `<pool>\n<dataset>\n<noexec>\n<key>\n<why>`, `noexec` `0` or `1` and
/// `key` the word of its [`Key`] -- or `plain`.
const MOUNT: &str = "mount:";

/// The input a person's home a filesystem other than the image's holds is
/// under: `home:<path>`, saying `<user> <group> <mode>` as [`OWNED`] says
/// them -- the person's, `0700` ([`Owner::person`]).
const HELD: &str = "home:";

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

/// Where the places of each desktop person's home the session's programs
/// see are made at every start, by `systemd-tmpfiles-setup.service`, before
/// any service of the session: each a directory of the person's, `0700`,
/// only where it is not there (`tmpfiles.d(5)`'s `:`).
pub const SESSION_PLACES: &str = "/etc/tmpfiles.d/atomos-session.conf";

/// The input a place of a person's home is under: `place:<path>`, saying
/// the person.
const PLACE: &str = "place:";

/// The input the early key is under (Q-399), where the state pool is
/// encrypted: `early:<pool>`, saying the datasets it opens, apart by spaces.
const EARLY: &str = "early:";

/// The input the device vault's mount is under (Q-128): the pool it is
/// kept on, and `early` where its dataset is opened by the early key
/// (Q-399) or `plain`, apart by a space.
const DEVICE_VAULT: &str = "device vault";

/// What the device vault's dataset is opened by where the first pool is
/// encrypted: the early key (Q-399).
const EARLY_KEYED: &str = "early";

/// `step`, carrying where the machine keeps its device vault (Q-128), if
/// it keeps one, and writing its place and its mount.
fn with_the_device_vault(step: Step, config: &Config) -> Step {
    let Some(pool) = config.device_vault_pool() else {
        return step;
    };
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    let mount = format!("{}.mount", escaped_path(DEVICE_VAULT_MOUNT));
    let keyed = if config.early_key_pool().is_some() {
        EARLY_KEYED
    } else {
        PLAIN
    };
    step.with(DEVICE_VAULT, format!("{} {keyed}", pool.name.value))
        .writes(Place::path(KEYRING_DIRECTORY))
        .writes(Place::path(DEVICE_VAULT_MOUNT))
        .writes(unit(&mount))
        .writes(unit(&format!("local-fs.target.wants/{mount}")))
}

/// The device vault's place (Q-128), `kept` as [`DEVICE_VAULT`] says it: a
/// directory root's alone, and in it the mount of its dataset, at boot, once
/// the pool is imported -- by its unit, which has a time limit of its own
/// (decision 0054) -- and, where it is opened by the early key, once that is
/// loaded (Q-399): never a key the vault derives, which the keyring the
/// mount is for gives. Among the local filesystems, and nothing on it run.
fn device_vault_mounted(image: &mut Rootfs, kept: &str) -> Result<(), Error> {
    let Some((pool, keyed)) = kept.split_once(' ') else {
        return Err(unplanned("a device vault said without its pool"));
    };
    for directory in [KEYRING_DIRECTORY, DEVICE_VAULT_MOUNT] {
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
        ID,
        &systemd::Dataset {
            name: dataset(pool, DEVICE_VAULT_DATASET),
            path: DEVICE_VAULT_MOUNT.to_owned(),
            options: vec!["noexec".to_owned()],
            needs,
            keyed: false,
            because: "The device vault, on this machine's first pool (Q-128)".to_owned(),
        },
    )
}

/// What a dataset of a pool that is not encrypted is keyed with.
const PLAIN: &str = "plain";

/// The input the state pool's reservations are under (Q-287):
/// `reserve:<pool>`, a line per dataset, `<dataset> <bytes>` -- or
/// [`SIZED_BY_THE_POOL`] for the bytes.
const RESERVE: &str = "reserve:";

/// The input the state pool's quotas are under: `quota:<pool>`, a line per
/// dataset bounded, `<dataset> <bytes>` -- the diagnostic record's where
/// the image raises detail (decision 0352).
const QUOTA: &str = "quota:";

/// The input naming the dataset of the state pool removed where it is:
/// `gone:<pool>`, the diagnostic record's, where the image no longer raises
/// detail (decision 0352, the coordinator's ruling on the review's finding
/// 3): personal detail is not kept past the search it was raised for.
const GONE: &str = "gone:";

/// The input saying how many journals journald may rotate at once on the
/// machine, which the journal's room is sized for beside its pool
/// (`atomos_config::schema::Config::journals`): `journals:<pool>`, a number.
const JOURNALS: &str = "journals:";

/// The bytes a reservation the machine sizes from its pool is said as: the
/// journal's, [`atomos_config::schema::storage::journal_reservation`] of the pool's size.
const SIZED_BY_THE_POOL: &str = "tenth";

/// How long setting the reservations may take: two properties written.
const RESERVE_LIMIT: &str = "1min";

/// The input the ARC's share of the memory is under, in per cent.
const ARC: &str = "arc";

/// What looks at a pool, and what changes it.
const ZPOOL: &str = "/usr/sbin/zpool";

/// What looks at a dataset, and loads its key.
const ZFS: &str = "/usr/sbin/zfs";

/// Where the kernel is told to load ZFS as the machine starts: before any
/// pool is imported, by `systemd-modules-load`.
pub const LOADED: &str = "/etc/modules-load.d/atomos-zfs.conf";

/// Where the image gives ZFS its options, read by kmod at every load of
/// the module (`systemd-modules-load`, `modprobe`) before what the
/// kernel's command line gives it.
pub const OPTIONS: &str = "/etc/modprobe.d/atomos-zfs.conf";

/// OpenZFS's block cloning, off (the owner, 2026-12-24 14:24, amending
/// Q-510): writers at once into the blocks of a file cloned in the same
/// transaction group can leave it with wrong contents (OpenZFS issue
/// 19739, open on 2.4.5). A copy is then an ordinary one, made in the
/// kernel: `cp` and `copy_file_range(2)` -- Files' copies among them --
/// still copy, taking the time to write and the room of the whole file,
/// and `ioctl(FICLONE)` is refused with `EOPNOTSUPP`; blocks cloned before
/// are read and freed as ever. A constant, so the image carries it and
/// nothing writes it at run time; given as the module loads, before any
/// pool is imported. Off until the first OpenZFS release atomos ships that
/// holds the mend: the list of the pinned release's known defects
/// (`docs/modules/zfs.md`), read again at every pin, names the issue as
/// long as this is written.
pub const BLOCK_CLONING_OFF: &str = "zfs_bclone_enabled=0";

/// OpenZFS's parameter of the ARC's most, which the ARC's unit alone may
/// write, as `atomos_pools::arc::PARAMETER` names it.
const ARC_PARAMETER: &str = "/sys/module/zfs/parameters/zfs_arc_max";

/// How long writing the ARC's most may take: one number, written to the
/// kernel.
const ARC_LIMIT: &str = "30s";

/// How long a pool's import may take: its disks waited for, and the import
/// itself, which replays what the pool had not yet written when it was last
/// let go -- seconds, on any pool measured; three minutes leave a large
/// pool's room without a machine that waits a quarter of an hour to say its
/// data is not there.
const IMPORT_LIMIT: &str = "3min";

/// How long the disks of a pool that is seen with one missing are waited
/// for before it is imported without it, in seconds: a USB disk is counted
/// in a few.
const MISSING_PATIENCE: u32 = 10;

/// How long a pool that is not seen at all is waited for, in seconds,
/// before its import fails: what a disk takes to appear, with room.
const UNSEEN_PATIENCE: u32 = 60;

/// How long loading a pool's key may take once the keyring has given it --
/// or, at the machine's first start, making the datasets it opens with it.
const KEY_LIMIT: &str = "1min";

/// How long creating a pool may take: its disks waited for, by
/// `atomos-pools`, at most a minute, and the creation itself, seconds on any
/// disk measured; three minutes leave a slow disk its room, as the import's
/// do.
const CREATE_LIMIT: &str = "3min";

/// What starts zed, as OpenZFS's units say: the target it is wanted by.
const ZFS_TARGET: &str = "zfs.target";

/// The other name zed's unit gives it.
const ZED_ALIAS: &str = "zed.service";

/// The module.
#[derive(Debug)]
pub struct Storage;

impl Module for Storage {
    fn id(&self) -> ModuleId {
        ID
    }

    /// OpenZFS's event daemon, which this module enables and confines
    /// itself. OpenZFS's own import, mount and share units are not this
    /// module's: atomos imports each pool by a unit of its own, so a
    /// package that enabled them would see the preset disable them (Q-398).
    fn package_units(&self) -> &'static [&'static str] {
        &[ZED, ZFS_TARGET]
    }

    fn after(&self) -> &'static [ModuleId] {
        // ZFS's programs and its unit for `zed` are the `zfs` module's.
        &[systemfile::ID, systemd::ID, crate::zfs::ID]
    }

    /// `atomos-pools`, root's alone to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::POOLS,
            mode: 0o700,
        }]
    }

    /// For a machine with a pool, which the unit that creates a pool asks
    /// whether every member is there and empty (Q-370).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.is_persistent()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Storage {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(pools(config)
            .into_iter()
            .chain(found(config))
            .chain(homes(config))
            .chain(places(config))
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.keys().any(|key| key.starts_with(FOUND)) {
            return mount_what_is_found(step, build);
        }
        if step.inputs.keys().any(|key| key.starts_with(HELD)) {
            return give_the_homes(step, build);
        }
        if step.inputs.keys().any(|key| key.starts_with(PLACE)) {
            return make_the_places(step, build);
        }
        set_up_the_pools(step, build)
    }
}

/// The input a mount by identity is under: `found:/srv/cache`, saying
/// `<device>\n<subvolume, or nothing>`.
const FOUND: &str = "found:";

/// `step` writing the units of the ARC's share and of ZED, and the image's
/// preset, and reading what the preset enables them by.
fn with_the_daemons(mut step: Step) -> Step {
    for written in [
        ARC_UNIT.to_owned(),
        format!("local-fs.target.wants/{ARC_UNIT}"),
        format!("{ZED}.d/20-atomos.conf"),
        format!("{ZED}.d/{HARDENING_DROP_IN}"),
        format!("{ZFS_TARGET}.wants/{ZED}"),
        format!("multi-user.target.wants/{ZFS_TARGET}"),
        ZED_ALIAS.to_owned(),
    ] {
        step = step.writes(Place::path(format!("{}/{written}", systemd::DIRECTORY)));
    }
    step = step.writes(Place::path(systemd::presets::PRESET));
    for read in [ZED, ZFS_TARGET]
        .iter()
        .flat_map(|unit| systemd::presets::read_to_enable(unit))
    {
        step = step.reads(read);
    }
    step
}

/// The step that sets the pools up, on a machine whose pools are made for
/// it: each created at its first start, imported, its key loaded, its
/// datasets made and mounted, and looked after.
fn pools(config: &Config) -> Option<Step> {
    // An installation's pools and a virtual machine's alike are made on the
    // machine (Q-370); a machine with a pool writes its file cache's share
    // (decision 0100).
    let (first, share) = config.pools.first().zip(config.file_cache_percent())?;
    let datasets = config.datasets();
    let paths: Vec<&str> = datasets.iter().map(|one| one.path.as_ref()).collect();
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
    for path in [LOADED, OPTIONS, atomos_pools::arc::SHARE] {
        step = step.writes(Place::path(path));
    }
    step = with_the_daemons(step);
    for pool in &config.pools {
        step = with_pool(step, pool);
    }
    if let Some(pool) = config
        .device_vault_pool()
        .filter(|pool| !pool.is_encrypted())
    {
        step = step.with(
            format!("{KEPT}{}", pool.name.value),
            dataset(&pool.name.value, DEVICE_VAULT_DATASET),
        );
    }
    step = with_the_device_vault(step, config);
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
        let mount = format!("{}.mount", escaped_path(&one.path));
        step = step
            .writes(unit(&mount))
            .writes(unit(&format!("local-fs.target.wants/{mount}")));
        if let Some(place) = systemd::laid_place(&one.path) {
            step = step.writes(Place::path(place));
        }
    }
    // A machine with a pool keeps its state on one of them, and every
    // machine keeps at least its clock's place and the timers' records; a
    // cluster member's keeps k3s's data, root's alone, though k3s has not
    // started (decision 0148); and a machine that raises detail its
    // diagnostic record, journald's, though nothing was said into it yet
    // (decision 0352).
    step = step.writes(Place::path(OWNERS));
    let owned = config
        .state_places()
        .into_iter()
        .map(|place| (place.path, place.user, place.group, place.mode))
        .chain(
            datasets
                .iter()
                .filter(|one| {
                    one.path == CLUSTER_DATA
                        || one.path == atomos_config::schema::journal::RECORD_DIRECTORY
                })
                .map(|one| {
                    (
                        one.path.as_ref(),
                        one.owner.user,
                        one.owner.group,
                        one.owner.mode,
                    )
                }),
        );
    for (path, user, group, mode) in owned {
        step = step.with(format!("{OWNED}{path}"), format!("{user} {group} {mode:o}"));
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
                if pool.mirrored.value {
                    "mirrored"
                } else {
                    "single"
                },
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
/// device vault's datasets (Q-287), `first` the pool they are on, and the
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
    let name = &first.name.value;
    let step = match config.bounded().as_slice() {
        [] => step.with(
            format!("{GONE}{name}"),
            dataset(name, atomos_config::schema::journal::RECORD_DATASET),
        ),
        bounded => step.with(
            format!("{QUOTA}{name}"),
            bounded
                .iter()
                .map(|(one, bytes)| format!("{one} {bytes}"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    };
    step.with(format!("{RESERVE}{name}"), room)
        .with(format!("{JOURNALS}{name}"), config.journals().to_string())
        .writes(unit(&reserving))
        .writes(unit(&format!("local-fs.target.wants/{reserving}")))
}

/// The step that makes the places of each desktop person's home the
/// session's programs see ([`SESSION_PLACES`]): each place and each
/// directory of its base's path, the person's -- the inputs sorted by path,
/// a directory before what is below it.
fn places(config: &Config) -> Option<Step> {
    let desktop = config.desktop.as_ref()?;
    let mut step = Step::new(
        ID,
        "Make the places of each desktop person's home their session sees",
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("desktop.users", at(desktop))
    .writes(Place::path(SESSION_PLACES));
    for person in &desktop.value.users {
        let home = home_of(&person.value);
        for place in atomos_programs::SESSION_HOME_PLACES.into_iter().flatten() {
            for path in place.made(&home) {
                step = step.with(format!("{PLACE}{path}"), person.value.clone());
            }
        }
    }
    Some(step)
}

/// Write the rules of [`SESSION_PLACES`]: each place a directory of its
/// person's, `0700`, its mode, owner and group given only as it is made.
fn make_the_places(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let mut rules = String::new();
    let places = step
        .inputs
        .iter()
        .filter_map(|(key, person)| key.strip_prefix(PLACE).map(|path| (path, person)));
    for (path, person) in places {
        let _ = writeln!(rules, "d {path} :0700 :{person} :{person} -");
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: SESSION_PLACES.to_owned(),
            contents: rules,
            because: "the places of each person's home the desktop's session sees, the \
                      person's (desktop.users)"
                .to_owned(),
        },
    )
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
    // Each mount unit's line in the preset, added to it.
    step = systemd::presets::deciding(step);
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
            )));
        if let Some(place) = systemd::laid_place(&mount.path.value) {
            step = step.writes(Place::path(place));
        }
        step = step.with(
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
    Some(step)
}

/// The step that gives each person's home a filesystem other than the
/// image's holds -- a mount or a pool's dataset, at the home or above it --
/// to its person at every start ([`HOMES_OWNED`]): one rule for each, from
/// the one list ([`Config::held_homes`]), whoever made the filesystem and
/// whenever -- at the machine's first start, from a backup, or declared
/// since. No program runs.
fn homes(config: &Config) -> Option<Step> {
    let held = config.held_homes();
    let first = held.first()?;
    let mut step = Step::new(
        ID,
        "Give each person's home a mount or a dataset holds to its person at every start",
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("users.name", at(&first.name))
    .writes(Place::path(HOMES_OWNED));
    for person in held {
        let name = &person.name.value;
        let owner = Owner::person(name);
        step = step.with(
            format!("{HELD}{}", home_of(name)),
            format!("{} {} {:o}", owner.user, owner.group, owner.mode),
        );
    }
    Some(step)
}

/// Write the rules of [`HOMES_OWNED`]: each home its person's, made where
/// it is not there.
fn give_the_homes(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    owned(
        step,
        HELD,
        build.image,
        (HOMES_OWNED, String::new()),
        "each person's home a mount or a dataset holds the person's, whoever made the \
         filesystem (users, mounts, pools.datasets)",
    )
}

/// Write a mount unit for each filesystem `mounts` names.
fn mount_what_is_found(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    for (path, value) in step
        .inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(FOUND)?, value)))
    {
        let (device, subvolume) = value.split_once('\n').unwrap_or((value, ""));
        let (kind, options) = if subvolume.is_empty() {
            (String::new(), Vec::new())
        } else {
            ("btrfs".to_owned(), vec![format!("subvol=/{subvolume}")])
        };
        systemd::mount(
            build.image,
            ID,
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
    /// Whether every block is kept twice.
    mirrored: bool,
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
                    layout @ ("mirrored" | "single"),
                    on @ ("internal" | "external"),
                ] if disks.parse::<u32>().is_ok() => Ok(Declared {
                    name,
                    encrypted: kind == "encrypted",
                    disks,
                    mirrored: layout == "mirrored",
                    external: on == "external",
                }),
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
            ID,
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
    arc_limited(build.image, &pools)?;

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
            let room = room_of(pool, value)?;
            let journals = step
                .inputs
                .get(&format!("{JOURNALS}{pool}"))
                .and_then(|journals| journals.parse::<u64>().ok())
                .ok_or_else(|| unplanned(&format!("the journals of {pool} said as no number")))?;
            let quotas = step
                .inputs
                .get(&format!("{QUOTA}{pool}"))
                .map_or(Ok(Vec::new()), |quotas| room_of(pool, quotas))?;
            let gone = step.inputs.get(&format!("{GONE}{pool}"));
            reserving(
                build.image,
                pool,
                (&room, journals),
                (&quotas, gone.map(String::as_str)),
                early,
            )?;
        }
    }
    each_mounted(build.image, &datasets)?;
    step.inputs
        .get(DEVICE_VAULT)
        .map_or(Ok(()), |kept| device_vault_mounted(build.image, kept))?;
    let gone = step.inputs.keys().any(|key| key.starts_with(GONE));
    owned(
        step,
        OWNED,
        build.image,
        (OWNERS, record_place(&datasets, gone)),
        "each place a service keeps state in its owner's, though the service has not started \
         (decision 0094); the diagnostic record's directory in the journal's, where a pool is \
         (decision 0352)",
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
/// step says is owned under the inputs' `prefix`, [`OWNED`] or [`HELD`], a
/// directory of its owner, group and mode -- made where it is not there,
/// and given them where it is, as `tmpfiles.d(5)` reads `d` -- after the
/// `rules` the file has whatever the step says, or nothing where neither
/// says any.
fn owned(
    step: &Step,
    prefix: &str,
    image: &mut Rootfs,
    (file, mut rules): (&str, String),
    because: &str,
) -> Result<(), Error> {
    for (key, value) in &step.inputs {
        let Some(path) = key.strip_prefix(prefix) else {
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

/// The rule of [`OWNERS`] for the diagnostic record's directory in the
/// journal's: named by the machine's ID, which no mount of a build can
/// name, so made at every start (decision 0352). Where the image raises
/// detail -- the record's dataset among `datasets` -- a link to that
/// dataset's mountpoint; where a pool is and the image raises none
/// (`gone`), the directory removed with whatever an earlier image's record
/// left in it; nothing else.
fn record_place(datasets: &[Mounted<'_>], gone: bool) -> String {
    use atomos_config::schema::journal::{DIRECTORY, RECORD, RECORD_DATASET, RECORD_DIRECTORY};
    let directory = format!("{DIRECTORY}/%m.{RECORD}");
    if datasets.iter().any(|one| one.name == RECORD_DATASET) {
        format!("L+ {directory} - - - - {RECORD_DIRECTORY}\n")
    } else if gone {
        format!("R {directory}\n")
    } else {
        String::new()
    }
}

/// The credential a pool's key is given to its unit under.
const KEY: &str = "key";

/// ZFS loaded as the machine starts, its block cloning off from its load
/// ([`OPTIONS`]), and its ARC held to `share` per cent of the memory the
/// machine has: worked out on the machine at every start, as the image
/// cannot know the memory, by the ARC's unit ([`arc_limited`]) of the share
/// the image carries ([`atomos_pools::arc::SHARE`]).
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
            path: OPTIONS.to_owned(),
            contents: format!(
                "# Generated by atomos. Do not edit.\n\
                 # Block cloning off until an OpenZFS release atomos ships mends its\n\
                 # issue 19739 (Q-510, as amended on 2026-12-24).\n\
                 options zfs {BLOCK_CLONING_OFF}\n"
            ),
            because: "OpenZFS's block cloning off".to_owned(),
        },
    )?;
    systemfile::install(
        image,
        &SystemFile {
            path: atomos_pools::arc::SHARE.to_owned(),
            contents: format!(
                "# Generated by atomos. Do not edit.\n\
                 # The share of the memory, in per cent, the ZFS ARC holds at most: atomos\n\
                 # derives it from what else the machine runs (decision 0054), and\n\
                 # atomos-zfs-arc.service gives the module its most of it at every start.\n\
                 {share}\n"
            ),
            because: format!("the ARC's share of the memory, {share} %"),
        },
    )
}

/// The ARC's most written at every start by a unit of its own,
/// [`ARC_UNIT`]: `atomos-pools arc`, which works it out of the share the
/// image carries and the memory the kernel counts, and writes it to
/// OpenZFS's parameter -- once systemd loaded the module, and before any of
/// `pools` is created or imported, so that no pool is ever read with
/// OpenZFS's own most. Root's ([`Root::Sizing`]): the parameter is a file
/// of root's, which asks no capability, and the one path it may write. Its
/// failure fails no import: the ARC keeps OpenZFS's own most, said, and the
/// claim `storage:arc` finds it.
fn arc_limited(image: &mut Rootfs, pools: &[Declared<'_>]) -> Result<(), Error> {
    let mut program = ProgramManifest::new(
        ARC_UNIT.trim_end_matches(".service"),
        "Hold ZFS's ARC to its share of the machine's memory",
    )
    .running(&[CHECKER, "arc"]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Sizing);
    // `-`: where ZFS did not load, the program runs and says so, rather
    // than the unit failing before it as it sets up what it may write.
    program.writable = vec![format!("-{ARC_PARAMETER}")];
    program.limits.time = Some(ARC_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the ARC is held to its share before any pool is read",
    );
    service.early = true;
    service.after = vec!["systemd-modules-load.service".to_owned()];
    service.before = pools
        .iter()
        .flat_map(|declared| [create_unit(declared.name), import_unit(declared.name)])
        .collect();
    systemd::install(image, ID, &service)
}

/// The pool `declared` created by a unit of its own at the machine's first
/// start (Q-370), before its import: `atomos-pools` asked, which says the
/// pool was created already where its GUID is kept on the ESP -- nothing
/// then, whether or not its disks are there: a pool whose GUID is kept is
/// never created again -- and otherwise whether every member is there and
/// empty, waiting for them a minute at most; and the pool created as it
/// answers, with every pool's properties, its root's and its layout, and
/// its GUID given to `atomos-pools` to keep before it is imported. Never
/// `-f`: a member that holds anything but this machine's own pool is never
/// written over, and `atomos-pools` refuses it. A pool that is not created
/// fails the unit, said at the journal's error level, and its import with
/// it; one created whose GUID is not kept is let go again, and fails it too
/// -- the next start keeps it, as this machine's.
///
/// A shutdown that comes while it runs ends it, as it ends every early
/// service ([`systemd::Service::early`]), and the ESP is unmounted only once
/// it has ended: whatever step it was cut at, the next start finds the pool
/// as a power cut would leave it -- labels of a creation that never
/// committed, which `atomos-pools` clears and creates again, or a pool of
/// this machine's whose GUID was not kept, which it keeps (`made`) -- or
/// its GUID kept whole.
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
    let script = create(declared);
    let mut program = ProgramManifest::new(
        create_unit(pool).trim_end_matches(".service"),
        format!("Create the pool {pool} at the machine's first start"),
    )
    .running(&["/bin/sh", "-c", &script]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs, Device::Disks];
    // Where `atomos-init` mounted the ESP; `-`: a machine without it starts
    // the unit, and `atomos-pools` says why it creates nothing.
    program.writable = vec![format!("-{}", recorded_in())];
    program.limits.time = Some(CREATE_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the pool is created at the first start, before its import, and never again",
    );
    service.early = true;
    // And unmounted only once the unit has ended, at a shutdown that comes
    // while it runs: the GUID it keeps is written whole or not at all.
    service.mounts = vec![recorded_in().to_owned()];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
    ];
    // Never in atomos Setup: the installed machine creates its pools at its
    // own first start (Q-370).
    service.conditions = vec![systemd::outside_setup()];
    systemd::install(image, ID, &service)
}

/// The directory on the ESP the GUIDs of the pools a machine created are
/// kept in ([`RECORD`]).
fn recorded_in() -> &'static str {
    RECORD
        .rsplit_once('/')
        .map_or(RECORD, |(directory, _)| directory)
}

/// `-<flag> <property>=<value>` for each of `properties`, as `zpool create`
/// takes them.
fn flagged(flag: &str, properties: &[(&str, &str)]) -> String {
    properties
        .iter()
        .map(|(property, value)| format!("-{flag} {property}={value}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What creates the pool `declared`, as `sh` runs it: see [`created`].
fn create(declared: &Declared<'_>) -> String {
    let pool = declared.name;
    format!(
        "said=$({CHECKER} {pool} {disks} {layout} {carried}) || exit 1; \
         case \"$said\" in \
           'recorded '*|'made '*) exit 0 ;; \
           'create '*) ;; \
           *) echo \"<3>the pool {pool} is not created: atomos-pools said $said\"; exit 1 ;; \
         esac; \
         echo \"creating the pool {pool} on ${{said#create }}\"; \
         if ! {ZPOOL} create {pool_properties} {root_properties} {pool} ${{said#create }}; then \
           echo \"<3>the pool {pool} is not created: nothing kept on it is mounted\"; exit 1; \
         fi; \
         guid=$({ZPOOL} get -H -o value guid {pool}) && {CHECKER} {pool} {disks} {layout} {carried} \"$guid\" >/dev/null || \
         {{ {ZPOOL} export {pool}; \
           echo \"<3>the pool {pool} is created, and let go: its GUID is not kept, which the \
         next start keeps\"; exit 1; }}",
        disks = declared.disks,
        layout = if declared.mirrored {
            "mirrored"
        } else {
            "single"
        },
        carried = carried(declared.external),
        pool_properties = flagged("o", POOL_PROPERTIES),
        root_properties = flagged("O", ROOT_PROPERTIES),
    )
}

/// A pool imported by a unit of its own, before the local filesystems are
/// mounted, by the GUID `atomos-pools` says the machine created it with
/// (Q-370) and by nothing else, from the devices it says alone -- the
/// members it took, each given to `zpool import -d`, so that ZFS looks at
/// no other device, as it would at every one without: its disks waited for,
/// asked of `atomos-pools` again each time, the pool of that name and that
/// GUID imported once they are -- or once one has been missing for
/// [`MISSING_PATIENCE`] seconds, said at the journal's error level -- and
/// not at all, failing the unit, where it is not seen within
/// [`UNSEEN_PATIENCE`] seconds or another machine has it. A pool there of
/// its name with another GUID is never imported, and said; one imported
/// already with another fails the unit. A pool whose GUID is kept is never
/// created again: one that is not there stays not there, loudly. A shutdown
/// that comes before it has started cancels it, rather than starting it
/// once the ESP it reads the GUID from is unmounted.
///
/// Never `-f`: a pool another host ID imported last is another machine's
/// until somebody says otherwise. `-N`: nothing of it mounted by ZFS, which
/// the mount units do; and no cache file, which a root in memory would not
/// keep. Then, imported, what a creation a crash cut short may have left
/// undone, and what a configuration added since: the root's properties set
/// again, and each of `plain` -- the datasets of the pool that have no key
/// -- made where it is not there yet, never mounted by ZFS (`-u`). Run as
/// root ([`Root::Storage`]), so that each dataset's root is root's, holding
/// the right to administer alone, with `/dev/zfs` and the disks alone of the
/// devices: root owns every disk's node, and every file of the ESP it reads.
fn imported(
    image: &mut Rootfs,
    (pool, external): (&str, bool),
    plain: &[String],
) -> Result<(), Error> {
    let script = import((pool, external), plain);
    let mut program = ProgramManifest::new(
        import_unit(pool).trim_end_matches(".service"),
        format!("Import the pool {pool}"),
    )
    .running(&["/bin/sh", "-c", &script]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs, Device::Disks];
    program.limits.time = Some(IMPORT_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the pool is imported before its datasets are mounted",
    );
    service.early = true;
    let create = create_unit(pool);
    service.requires = vec![create.clone()];
    // The GUID it imports by is read off the ESP.
    service.mounts = vec![recorded_in().to_owned()];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
        create,
    ];
    // Nor imported there.
    service.conditions = vec![systemd::outside_setup()];
    systemd::install(image, ID, &service)
}

/// What imports `pool` and makes its datasets `plain`, as `sh` runs it: see
/// [`imported`].
fn import((pool, external): (&str, bool), plain: &[String]) -> String {
    let properties: Vec<String> = ROOT_PROPERTIES
        .iter()
        .map(|(property, value)| format!("{property}={value}"))
        .collect();
    format!(
        "pool={pool}; \
         said=$({CHECKER} \"$pool\" {carried}) || exit 1; said=${{said#recorded }}; \
         guid=${{said%% *}}; \
         if {ZPOOL} list -H -o name \"$pool\" >/dev/null 2>&1; then \
           if [ \"$({ZPOOL} get -H -o value guid \"$pool\")\" != \"$guid\" ]; then \
             echo \"<3>the pool $pool imported is not the one this machine created, $guid: \
         nothing kept on it is mounted\"; exit 1; \
           fi; \
         else \
         waited=0; seen=; \
         while :; do \
           said=$({CHECKER} \"$pool\" {carried}) || exit 1; said=${{said#recorded }}; \
           from=; for device in ${{said#\"$guid\"}}; do from=\"$from -d $device\"; done; \
           listed=; [ -z \"$from\" ] || listed=$({ZPOOL} import $from 2>/dev/null); \
           state=$(printf '%s\\n' \"$listed\" | sed -n \"/^ *pool: $pool\\$/{{n;/^ *id: $guid\\$/{{n;s/^ *state: //p;}};}}\"); \
           [ \"$state\" = ONLINE ] && break; \
           if [ -n \"$state\" ]; then \
             [ -n \"$seen\" ] || seen=$waited; \
             [ $((waited - seen)) -lt {MISSING_PATIENCE} ] || break; \
           elif [ \"$waited\" -ge {UNSEEN_PATIENCE} ]; then \
             printf '%s\\n' \"$listed\" | grep -q \"^ *pool: $pool\\$\" && \
             echo \"<3>a pool named $pool is on this machine's disks with another GUID than \
         $guid, the one it created: it is never imported\"; \
             echo \"<3>the pool $pool, $guid, is on no disk this machine has: nothing kept on it \
         is mounted, and it is never created again\"; \
             exit 1; \
           fi; \
           sleep 1; waited=$((waited + 1)); \
         done; \
         if ! {ZPOOL} import -N -o cachefile=none $from \"$guid\"; then \
           echo \"<3>the pool $pool is not imported: nothing kept on it is mounted\"; exit 1; \
         fi; \
         fi; \
         health=$({ZPOOL} list -H -o health \"$pool\"); \
         if [ \"$health\" != ONLINE ]; then \
           echo \"<3>the pool $pool is imported $health: a disk of it is missing or failing\"; \
         fi; \
         {ZFS} set {properties} \"$pool\" || exit 1; \
         for dataset in {plain}; do \
           {ZFS} list -H -o name \"$dataset\" >/dev/null 2>&1 && continue; \
           {ZFS} create -u \"$dataset\" || \
           {{ echo \"<3>$dataset is not made: nothing is mounted from it\"; exit 1; }}; \
         done",
        properties = properties.join(" "),
        plain = plain.join(" "),
        carried = carried(external),
    )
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

/// The room the journal's, the device vault's and the services' kept
/// state's datasets keep on the state pool `pool`
/// (Q-287, decision 0094): set as each one's `reservation` at every boot,
/// once the pool is imported -- and where they are encrypted, `early`, once
/// the early key's unit made them -- by a unit of its own -- `room` the datasets
/// and their bytes, none for the journal's, which keeps what journald fills
/// at most of a filesystem the pool bounds and the room of its writes above
/// it for the machine's `journals`
/// ([`atomos_config::schema::storage::journal_reservation`]). The rest
/// of the pool filled, they still have theirs:
/// journald keeps writing, and the keyring keeps what it is handed. A
/// reservation the pool has no room for is said at the error level, and
/// the unit fails; nothing waits for it.
///
/// The same unit bounds each dataset `quotas` names by its quota, and
/// removes the dataset `gone` names where it is, saying so.
fn reserving(
    image: &mut Rootfs,
    pool: &str,
    (room, journals): (&[(&str, Option<u64>)], u64),
    (quotas, gone): (&[(&str, Option<u64>)], Option<&str>),
    early: bool,
) -> Result<(), Error> {
    let script = reserve(pool, room, journals, &bounds_and_removal(quotas, gone));
    let mut program = ProgramManifest::new(
        reserve_unit(pool).trim_end_matches(".service"),
        format!("Keep room on the pool {pool} for what atomos keeps on it"),
    )
    .running(&["/bin/sh", "-c", &script]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.leaves_nothing = Some(
        "it sets the room and the bounds datasets keep, and makes nothing: it removes only the \
         diagnostic record's dataset an image no longer raises detail for"
            .to_owned(),
    );
    program.limits.time = Some(RESERVE_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "each kept dataset's room is set once its pool is imported",
    );
    service.early = true;
    let import = import_unit(pool);
    service.requires = vec![import.clone()];
    service.after = vec![import];
    // Nothing of a pool's in atomos Setup, where it is not imported.
    service.conditions = vec![systemd::outside_setup()];
    if early {
        service.requires.push(EARLY_KEY_UNIT.to_owned());
        service.after.push(EARLY_KEY_UNIT.to_owned());
    }
    systemd::install(image, ID, &service)
}

/// What bounds each of `quotas` by its quota and removes `gone` where it
/// is, as `sh` runs it within [`reserve`]: each failure said at the error
/// level and counted in its `failed`.
fn bounds_and_removal(quotas: &[(&str, Option<u64>)], gone: Option<&str>) -> String {
    let mut script = String::new();
    for (one, bytes) in quotas {
        let bytes = bytes.unwrap_or(0);
        let _ = write!(
            script,
            "{ZFS} set quota={bytes} {one} || {{ echo \"<3>{one} is bounded by no quota of \
             {bytes} bytes\"; failed=1; }}; "
        );
    }
    if let Some(gone) = gone {
        let _ = write!(
            script,
            "if {ZFS} list -H -o name {gone} >/dev/null 2>&1; then {ZFS} destroy -r {gone} && \
             echo \"<5>{gone} removed: the image no longer raises detail, and the diagnostic \
             record it kept goes with it\" || {{ echo \"<3>{gone} could not be removed: the \
             diagnostic record it keeps stays\"; failed=1; }}; fi; "
        );
    }
    script
}

/// What sets the reservations of [`reserving`], as `sh` runs it: the
/// journal's [`atomos_config::schema::storage::journal_reservation`] of the
/// pool's size for the machine's `journals`.
fn reserve(pool: &str, room: &[(&str, Option<u64>)], journals: u64, bounds: &str) -> String {
    let mut script = format!(
        "failed=0; \
         size=$({ZPOOL} get -Hp -o value size {pool}) || exit 1; \
         {journal}; \
         reserve() {{ {ZFS} set reservation=\"$2\" \"$1\" || {{ echo \"<3>$1 keeps no room of \
         its own: the pool {pool} has not $2 bytes left for it\"; failed=1; }}; }};",
        journal = journal_reservation_said(journals)
    );
    for (one, size) in room {
        let bytes = size.map_or_else(|| "$journal".to_owned(), |size| size.to_string());
        let _ = write!(script, " reserve {one} {bytes};");
    }
    let _ = write!(script, " {bounds}exit $failed");
    script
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
/// systemd takes away as the unit ends, and written nowhere. A oneshot, so
/// that it does end.
///
/// A dataset not there yet -- the machine's first start, or one the
/// configuration added since (Q-370) -- is made with that key, its own
/// encryption root, read from the credential and kept nowhere, never mounted
/// by ZFS (`-u`) -- as root ([`Root::Storage`]), so that its root is root's.
/// The early
/// key's unit first keeps the early key sealed on the pool where the pool
/// keeps none: before any dataset is made with it, so that a start cut
/// short between the two opens the same key at the next.
fn key_loaded(image: &mut Rootfs, loading: &Loading<'_>) -> Result<(), Error> {
    let script = load(loading);
    let import = import_unit(loading.pool);
    let (giver, socket) = loading.from;
    let mut program = ProgramManifest::new(
        loading.unit.trim_end_matches(".service"),
        loading.what.clone(),
    )
    .running(&["/bin/sh", "-c", &script]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    // It makes a dataset where one is not there yet, whose root is root's.
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.credentials = vec![(KEY.to_owned(), socket.to_owned())];
    if loading.early {
        program
            .credentials
            .push((SEALED.to_owned(), socket.to_owned()));
    }
    // A key that does not open stops the machine, the reason on its console,
    // as the keyring does (decision 0031); interim, until the image runs
    // without secrets instead (Q-499, roadmap M7.34).
    if loading.early {
        program.failing = Failing::Halts;
    }
    program.limits.time = Some(KEY_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage);
    // Nothing of a pool's in atomos Setup, where it is not imported.
    service.conditions = vec![systemd::outside_setup()];
    service.requires = vec![import.clone(), giver.to_owned()];
    service.after = vec![import, giver.to_owned()];
    service.early = loading.early;
    systemd::install(image, ID, &service)
}

/// What loads the key of [`key_loaded`], or makes a dataset with it, as
/// `sh` runs it.
fn load(loading: &Loading<'_>) -> String {
    let keep = if loading.early {
        format!(
            "if [ \"$({ZFS} get -H -o value {EARLY_KEY_PROPERTY} {pool})\" = - ]; then \
               {ZFS} set {EARLY_KEY_PROPERTY}=\"$(cat \"$CREDENTIALS_DIRECTORY/{SEALED}\")\" \
               {pool} || exit 1; \
             fi; ",
            pool = loading.pool,
        )
    } else {
        String::new()
    };
    format!(
        "{keep}for dataset in {}; do \
           if ! {ZFS} list -H -o name \"$dataset\" >/dev/null 2>&1; then \
             {ZFS} create -u -o encryption={ENCRYPTION} -o keyformat=raw -o keylocation=prompt \
             \"$dataset\" < \"$CREDENTIALS_DIRECTORY/{KEY}\" || exit 1; continue; \
           fi; \
           [ \"$({ZFS} get -H -o value keystatus \"$dataset\")\" = available ] || \
           {ZFS} load-key -L \"file://$CREDENTIALS_DIRECTORY/{KEY}\" \"$dataset\" || exit 1; \
         done",
        loading.datasets.join(" ")
    )
}

/// What trims `pool`'s disks, as `sh` runs it: `zpool trim -w`, which
/// waits for every disk's end. A pool whose disks take no discard has
/// nothing to trim, and says so; anything else -- a disk it cannot write
/// among them, which OpenZFS refuses the whole trim for -- is said at the
/// journal's error level, and fails the unit.
fn trim(pool: &str) -> String {
    format!(
        "said=$({ZPOOL} trim -w {pool} 2>&1) && exit 0; \
         case \"$said\" in \
           *'support trim operations'*) echo \"no disk of the pool {pool} takes a discard\" ;; \
           *) printf '<3>%s\\n' \"$said\"; exit 1 ;; \
         esac"
    )
}

/// What checks the health of `pool`'s devices, as `sh` runs it: OpenZFS's
/// own word, `zpool status -x` -- which says of a pool with nothing to
/// report that it `is healthy`, in those words, and of any other what it
/// is, why and what to do -- said whole, the unit passing; or every line of
/// it at the journal's error level, the unit failing.
fn health(pool: &str) -> String {
    format!(
        "said=$({ZPOOL} status -x {pool} 2>&1); \
         if [ \"$said\" = \"pool '{pool}' is healthy\" ]; then echo \"$said\"; exit 0; fi; \
         printf '%s\\n' \"$said\" | sed 's/^/<3>/'; exit 1"
    )
}

/// What watches how full `pool` is, as `sh` runs it: `zpool list`'s
/// `capacity`, the share of the pool's blocks that are written. At
/// [`full`] per cent, said at the journal's warning level, the unit
/// failing; under it, said, the unit passing.
fn room(pool: &str) -> String {
    let full = full();
    format!(
        "used=$({ZPOOL} list -H -p -o capacity {pool}) || exit 1; \
         if [ \"$used\" -ge {full} ]; then echo \"<4>the pool {pool} is $used % full\"; exit 1; fi; \
         echo \"the pool {pool} is $used % full\""
    )
}

/// What looks after each pool, each a service of atomos's and its timer,
/// `atomos-<what>-<pool>`: its scrub, its trim, the check of its devices'
/// health and of its room.
const LOOKED_AFTER: [&str; 4] = ["scrub", "trim", "device-errors", "pool-room"];

/// How full a pool may get before it is said, in per cent: the fault of
/// the pool's row of the runtime catalogue, nine tenths of what it can hold
/// (Q-296; roadmap M7.18), the one place the number is written. A bound
/// between two whole per cent is taken at the lower, so that the watch,
/// which counts whole per cent, says a pool early rather than late.
fn full() -> i64 {
    atomos_catalogue::runtime::rows::POOL_ALLOCATED
        .fault
        .map_or(100, |bound| bound.at.hundredths())
}

/// A pool looked after: scrubbed every month and trimmed every week, its
/// devices' health checked and its room watched every day (Q-296) -- each a
/// service of atomos's own, as a user of the moment with `/dev/zfs` alone of
/// the devices, started by a timer. A scrub and a trim are ZFS's to run, in
/// the kernel, and each service waits for its end; the two that look hold
/// nothing of root's.
fn looked_after(image: &mut Rootfs, pool: &str) -> Result<(), Error> {
    let trim = trim(pool);
    let errors = health(pool);
    let room = room(pool);
    let [scrubbed, trimmed, checked, watched] = LOOKED_AFTER;
    for (what, description, start, administers, calendar, spread) in [
        (
            scrubbed,
            format!("Scrub the pool {pool}"),
            vec![
                ZPOOL.to_owned(),
                "scrub".to_owned(),
                "-w".to_owned(),
                pool.to_owned(),
            ],
            true,
            "monthly",
            "1d",
        ),
        (
            trimmed,
            format!("Trim the pool {pool}'s disks"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), trim],
            true,
            // A week from the scrub's first, which reads every disk too.
            "Sun *-*-* 03:00:00",
            "1d",
        ),
        (
            checked,
            format!("Check the health of the pool {pool}'s devices"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), errors],
            false,
            "daily",
            "1h",
        ),
        (
            watched,
            format!("Check how full the pool {pool} is"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), room],
            false,
            "daily",
            "1h",
        ),
    ] {
        let name = format!("atomos-{what}-{pool}");
        let argv: Vec<&str> = start.iter().map(String::as_str).collect();
        let mut program = ProgramManifest::new(&name, description.clone()).running(&argv);
        program.kind = Kind::Oneshot;
        program.restart = Restart::Never;
        if administers {
            program.capabilities = vec![Capability::Administer];
        }
        program.devices = vec![Device::Zfs];
        program.leaves_nothing =
            Some("it scrubs, trims or reads the state of a pool, and makes nothing".to_owned());
        let mut service = Service::declared(program).in_layer(Layer::Storage);
        service.after = vec![import_unit(pool)];
        systemd::timer(
            image,
            ID,
            &Timer {
                service: &service,
                description: &format!("{description}, now and then"),
                calendar,
                spread,
                first: First::AtItsDate,
            },
        )?;
    }
    Ok(())
}

/// `zed`, ZFS's event daemon, started with the machine and confined: what
/// the pools go through -- a disk lost, a scrub's end, a checksum error --
/// said in the journal, under its own name, by the scripts OpenZFS ships.
///
/// Started by the command OpenZFS's unit carries: its process ID and its
/// state are where the build placed them ([`ZED_RUNTIME`]), in the runtime
/// directory its hardening has systemd make.
fn zed(image: &mut Rootfs) -> Result<(), Error> {
    systemd::change(
        image,
        &Changed {
            unit: ZED,
            slice: None,
            name: "20-atomos",
            because: &[
                "zed reads the pools' events from the module this image loads: it starts",
                "once the module is loaded, or its unit's condition finds no ZFS.",
            ],
            description: None,
            requires: &[],
            after: &["systemd-modules-load.service"],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
            logs: None,
        },
    )?;
    systemd::harden(
        image,
        &Daemon {
            unit: ZED,
            layer: Layer::Storage,
            tasks: None,
            because: &[
                "zed reads the events of the pools from ZFS and runs a script for each, which",
                "says it in the journal. It keeps CAP_SYS_ADMIN, which reading the events takes;",
                "it opens /dev/zfs and the disks, which a script that replaces one acts on,",
                "and listens on netlink to udev for a disk that comes or goes.",
            ],
            families: &[AddressFamily::Unix, AddressFamily::Netlink],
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
                "block-mmc rw",
            ],
            system_calls: &[],
            lifted: &[],
        },
    )?;
    // As OpenZFS's units say: zed wanted by `zfs.target`, and the target by
    // `multi-user.target` -- the two decided here and nothing else of
    // OpenZFS's (Q-398).
    systemd::presets::enable(
        image,
        ID,
        ZFS_TARGET,
        "the pools' units and zed are wanted by it, and it by every start",
    )?;
    systemd::presets::enable(
        image,
        ID,
        ZED,
        "it says in the journal what the pools go through, as ZFS finds it",
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Output;

    #[test]
    fn block_cloning_is_off_while_the_pinned_release_s_known_defects_name_issue_19739() {
        // The end of BLOCK_CLONING_OFF is the first OpenZFS release atomos
        // ships that mends issue 19739. The list of the pinned release's
        // known defects is read again at every pin (zfs.rs holds it to
        // zfs::VERSION), and an issue leaves it only with the release that
        // carries its fix: while the option is written here, the list names
        // the issue and says what atomos does of it.
        let documented = include_str!("../../../docs/modules/zfs.md");
        let list = documented
            .split("\n## ")
            .find(|section| section.starts_with("Known defects of the pinned release\n"))
            .expect("docs/modules/zfs.md lists the pinned release's known defects");
        let row = list
            .lines()
            .find(|line| line.starts_with("| [#19739]("))
            .expect("the list names OpenZFS issue 19739 while block cloning is off for it");
        assert!(
            row.contains(&format!("`{}`", super::BLOCK_CLONING_OFF)) && row.contains("Q-510"),
            "the list's row of issue 19739 says what atomos does of it: {row}"
        );
    }

    /// How a unit's script calls the stand-in program at `path`: by it.
    fn by(path: &Path) -> String {
        path.display().to_string()
    }

    /// `sleep` in `bin`, which waits for nothing: a link to `true`.
    fn sleeps_none(bin: &Path) {
        match std::os::unix::fs::symlink("/bin/true", bin.join("sleep")) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                panic!("linked: {}", atomos_error::said(&error))
            }
            _ => {}
        }
    }

    /// A stand-in for `zpool` that answers as the environment says of the
    /// pool `$POOL`, `$GUID` -- and only where it is told the one device
    /// `atomos-pools` said, never asked to look at every device -- one for
    /// `atomos-pools` that says the pool was created with that GUID and is
    /// taken from `/dev/vdb1`, and one for `sleep` that does not wait: what
    /// the import decides, in no time.
    const ZPOOL: &str = "#!/bin/sh\n\
        case \"$*\" in\n\
        \"list -H -o name $POOL\") [ -n \"$IMPORTED\" ] && echo \"$POOL\" ;;\n\
        \"list -H -o health $POOL\") echo \"$HEALTH\" ;;\n\
        \"get -H -o value guid $POOL\") echo \"$GUID\" ;;\n\
        'import -d /dev/vdb1') printf '%s\\n' \"$LISTED\" ;;\n\
        \"import -N -o cachefile=none -d /dev/vdb1 $GUID\") echo imported >> \"$CALLS\"; exit \"$REFUSES\" ;;\n\
        *) echo \"asked $*\" >&2; exit 2 ;;\n\
        esac\n";

    /// What `zpool import` printed of pools on files of a running machine's
    /// memory, recorded from `a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back`
    /// (`tests/fixtures/zpool`), which that run holds to what it prints
    /// each time: a mirror and a pool of one, both seen whole, and then the
    /// mirror with its second member missing.
    const IMPORTED: &str = include_str!("../tests/fixtures/zpool/zpool-import.txt");

    /// The pool `name` of [`IMPORTED`], by its name and its GUID as `zpool
    /// import` lists it -- read from the recording, whose GUIDs are each
    /// run's own: the mirror, `atomos-listing`, or the pool of one beside
    /// it, `atomos-other`.
    fn recorded(name: &'static str) -> (&'static str, &'static str) {
        let mut lines = IMPORTED.lines().map(str::trim);
        lines
            .find(|line| line.strip_prefix("pool: ") == Some(name))
            .unwrap_or_else(|| panic!("{name} is not in the recording"));
        let guid = lines
            .find_map(|line| line.strip_prefix("id: "))
            .unwrap_or_else(|| panic!("the recording says no id of {name}"));
        (name, guid)
    }

    /// The mirror of [`IMPORTED`].
    fn mirror() -> (&'static str, &'static str) {
        recorded("atomos-listing")
    }

    #[test]
    fn each_pool_of_the_recording_is_known_by_the_guid_it_lists_it_by_wherever_it_lists_it() {
        // Read, never written down: a recording made again has GUIDs of its
        // own. Each pool is listed under both headings by one GUID, a
        // number, and the two pools' differ.
        let (mirror, other) = (mirror(), recorded("atomos-other"));
        for (name, guid) in [mirror, other] {
            assert!(guid.bytes().all(|byte| byte.is_ascii_digit()), "{guid}");
            for heading in [WHOLE, MISSING] {
                let part = listed(heading);
                if part.contains(&format!("pool: {name}\n")) {
                    assert!(part.contains(&format!("id: {guid}\n")), "{part}");
                }
            }
        }
        assert_ne!(mirror.1, other.1);
    }

    /// What [`IMPORTED`] lists under its heading `heading`.
    fn listed(heading: &str) -> &'static str {
        let from = IMPORTED.find(heading).expect("the heading") + heading.len();
        let part = &IMPORTED[from..];
        part[..part.find("\n==").unwrap_or(part.len())].trim_matches('\n')
    }

    /// Of a pool seen whole, and of one seen with a member missing.
    const WHOLE: &str = "== seen whole";
    const MISSING: &str = "== seen with a member missing";

    /// The import of the pool `pool`, created with the GUID `guid`, run
    /// where `zpool` answers so: what it said, and whether it imported.
    fn run(
        (pool, guid): (&str, &str),
        imported: bool,
        listed: &str,
        (refuses, health): (bool, &str),
    ) -> (Output, bool) {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (name, script) in [
            ("zpool", ZPOOL),
            (
                "atomos-pools",
                "#!/bin/sh\necho \"recorded $GUID /dev/vdb1\"\n",
            ),
            ("zfs", "#!/bin/sh\n"),
        ] {
            atomos_testkit::executable::write(at.join(name), script, 0o755);
        }
        sleeps_none(at);
        let calls = at.join("calls");
        let script = super::import((pool, false), &[])
            .replace(super::ZPOOL, &by(&at.join("zpool")))
            .replace(super::ZFS, &by(&at.join("zfs")))
            .replace(super::CHECKER, &by(&at.join("atomos-pools")));
        let output = atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
            .env("POOL", pool)
            .env("GUID", guid)
            .env("IMPORTED", if imported { "1" } else { "" })
            .env("LISTED", listed)
            .env("REFUSES", if refuses { "1" } else { "0" })
            .env("HEALTH", health)
            .env("CALLS", &calls)
            .output()
            .expect("sh runs");
        (output, Path::new(&calls).exists())
    }

    /// The reservations of the pool `data` set where `zfs` refuses the
    /// sizes in `refused` and the pool is `size` bytes: what it said, what
    /// `zfs` was asked, and whether it succeeded.
    fn reserved(size: &str, refused: &str) -> (Output, String) {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let calls = at.join("calls");
        for (name, script) in [
            (
                "zpool",
                "#!/bin/sh
[ \"$*\" = 'get -Hp -o value size data' ] && [ -n \"$SIZE\" ] && echo \"$SIZE\"
",
            ),
            (
                "zfs",
                "#!/bin/sh
echo \"$*\" >> \"$CALLS\"
case \"$2\" in \"reservation=$REFUSED\") exit 1 ;; esac
",
            ),
        ] {
            atomos_testkit::executable::write(at.join(name), script, 0o755);
        }
        let script = super::reserve(
            "data",
            &[
                ("data/atomos-journal", None),
                ("data/atomos-keyring", Some(67_108_864)),
            ],
            atomos_config::schema::journal::TESTED_JOURNALS,
            "",
        )
        .replace(super::ZPOOL, &by(&at.join("zpool")))
        .replace(super::ZFS, &by(&at.join("zfs")));
        let output = atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .env("SIZE", size)
            .env("REFUSED", refused)
            .env("CALLS", &calls)
            .output()
            .expect("sh runs");
        (output, std::fs::read_to_string(&calls).unwrap_or_default())
    }

    /// Verifies: decision 0352 (the review's findings 2 and 3). Technique:
    /// state-transition. Oracle: specification.
    ///
    /// Where the image raises detail, the record's dataset is bounded by
    /// its quota; where it no longer does, the dataset is removed if it is
    /// there, said, and left alone if it is not; a quota or a removal ZFS
    /// refuses fails the unit, said at the error level.
    #[test]
    fn the_record_is_bounded_where_raised_and_removed_where_it_no_longer_is() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let calls = at.join("calls");
        atomos_testkit::executable::write(at.join("zpool"), "#!/bin/sh\necho 10737418240\n", 0o755);
        atomos_testkit::executable::write(
            at.join("zfs"),
            "#!/bin/sh\necho \"$*\" >> \"$CALLS\"\n\
             case \"$1\" in list) [ -n \"$LISTED\" ] ;; destroy|set) [ \"$1\" != \"$REFUSED\" ] ;; esac\n",
            0o755,
        );
        let run = |bounds: &str, listed: &str, refused: &str| {
            let _ = std::fs::remove_file(&calls);
            let script = super::reserve("data", &[], 3, bounds)
                .replace(super::ZPOOL, &by(&at.join("zpool")))
                .replace(super::ZFS, &by(&at.join("zfs")));
            let output = atomos_testkit::run::command("sh")
                .args(["-c", &script])
                .env("CALLS", &calls)
                .env("LISTED", listed)
                .env("REFUSED", refused)
                .output()
                .expect("sh runs");
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                std::fs::read_to_string(&calls).unwrap_or_default(),
            )
        };
        let bounded = super::bounds_and_removal(&[("data/atomos-record", Some(428_867_584))], None);
        let (succeeded, _, asked) = run(&bounded, "", "");
        assert!(succeeded);
        assert_eq!(asked, "set quota=428867584 data/atomos-record\n");
        let (succeeded, said, _) = run(&bounded, "", "set");
        assert!(!succeeded);
        assert!(
            said.contains("<3>data/atomos-record is bounded by no quota"),
            "{said}"
        );
        let removal = super::bounds_and_removal(&[], Some("data/atomos-record"));
        let (succeeded, said, asked) = run(&removal, "yes", "");
        assert!(succeeded, "{said}");
        assert_eq!(
            asked,
            "list -H -o name data/atomos-record\ndestroy -r data/atomos-record\n"
        );
        assert!(said.contains("<5>data/atomos-record removed"), "{said}");
        let (succeeded, said, asked) = run(&removal, "", "");
        assert!(succeeded && said.is_empty(), "{said}");
        assert_eq!(asked, "list -H -o name data/atomos-record\n");
        let (succeeded, said, _) = run(&removal, "yes", "destroy");
        assert!(!succeeded);
        assert!(
            said.contains("<3>data/atomos-record could not be removed"),
            "{said}"
        );
    }

    #[test]
    fn the_unit_keeps_the_journal_s_room_as_the_configuration_works_it_out_at_its_bounds() {
        // The one rule stands twice until the pools' units leave the shell
        // (M7.16, M8.24): in the configuration, which the least pool and
        // the claim read, and in the unit that sets it at every boot. Both
        // over its bounds: the least pool, the room's least and most, the
        // journal's most, and beyond.
        use atomos_config::schema::storage::journal_reservation;
        const GIB: u64 = 1 << 30;
        for size in [
            576 << 20,
            128 * GIB / 10,
            128 * GIB / 10 + 100,
            40 * GIB,
            512 * GIB / 10,
            512 * GIB / 10 + 100,
            1 << 40,
        ] {
            let (output, asked) = reserved(&size.to_string(), "");
            assert!(output.status.success(), "{size}: {output:?}");
            assert!(
                asked.starts_with(&format!(
                    "set reservation={} data/atomos-journal\n",
                    journal_reservation(size, atomos_config::schema::journal::TESTED_JOURNALS)
                )),
                "{size}: {asked}"
            );
        }
    }

    #[test]
    fn the_journal_keeps_what_journald_fills_and_the_room_of_its_writes_and_the_keyring_its_own() {
        // A pool of 10 GiB: a tenth of it for what journald fills, and the
        // room of its writes above it.
        // A hundredth of each pool, 102 MiB and 10 GiB: the least room, and
        // the most.
        let (least, most) = (
            atomos_config::schema::journal::ROOM_LEAST,
            atomos_config::schema::journal::ROOM_MOST,
        );
        let (output, asked) = reserved("10737418240", "");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            asked,
            format!(
                "set reservation={} data/atomos-journal\n\
                 set reservation=67108864 data/atomos-keyring\n",
                1_073_741_824 + least
            )
        );
        // A pool of a terabyte: journald's most, 4 GiB, and the room.
        let (output, asked) = reserved("1099511627776", "");
        assert!(output.status.success(), "{output:?}");
        assert!(
            asked.starts_with(&format!(
                "set reservation={} data/atomos-journal\n",
                4_294_967_296 + most
            )),
            "{asked}"
        );
        // A pool too full for the keyring's: said, the other kept, and failed.
        let (output, asked) = reserved("10737418240", "67108864");
        assert!(!output.status.success());
        assert_eq!(asked.lines().count(), 2, "{asked}");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            said.starts_with("<3>data/atomos-keyring keeps no room of its own"),
            "{said}"
        );
        // A pool not there to size: nothing set.
        let (output, asked) = reserved("", "");
        assert!(!output.status.success());
        assert!(asked.is_empty(), "{asked}");
    }

    /// What OpenZFS 2.4.5 printed of the pool `data` on a running machine,
    /// recorded from `a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back`
    /// (`tests/fixtures/zpool`), which that run holds to what it prints
    /// each time: `zpool status -x` of the mirror healthy, and of it started
    /// with its second disk absent.
    const HEALTHY: &str = include_str!("../tests/fixtures/zpool/zpool-status-x-healthy.txt");
    const DEGRADED: &str = include_str!("../tests/fixtures/zpool/zpool-status-x-degraded.txt");

    /// The health check of the pool `data` run where `zpool status -x`
    /// prints `said`: what it said, and whether it passed.
    fn checked(said: &str) -> Output {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        atomos_testkit::executable::write(
            at.join("zpool"),
            "#!/bin/sh\n[ \"$*\" = 'status -x data' ] || exit 2\nprintf '%s' \"$SAID\"\n",
            0o755,
        );
        let script = super::health("data").replace(super::ZPOOL, &by(&at.join("zpool")));
        atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .env("SAID", said)
            .output()
            .expect("sh runs")
    }

    #[test]
    fn a_healthy_pool_passes_its_check_in_openzfs_s_own_words() {
        let output = checked(HEALTHY);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("{}\n", HEALTHY.trim_end())
        );
    }

    #[test]
    fn a_degraded_pool_fails_its_check_with_every_line_openzfs_said_at_the_error_level() {
        // State partition: what OpenZFS said of the mirror with a member
        // absent. The oracle is its text: each line, in its order, behind
        // the journal's error level -- and nothing else.
        let output = checked(DEGRADED);
        assert!(!output.status.success());
        let said: Vec<String> = DEGRADED
            .trim_end()
            .lines()
            .map(|line| format!("<3>{line}"))
            .collect();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .collect::<Vec<_>>(),
            said
        );
        assert!(DEGRADED.contains("state: DEGRADED"), "{DEGRADED}");
        // A healthy word of another pool's, or one not whole, is no health
        // of this one's.
        for other in ["pool 'other' is healthy", "pool 'data' is healthy, mostly"] {
            let output = checked(other);
            assert!(!output.status.success(), "{other}");
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                format!("<3>{other}\n")
            );
        }
    }

    #[test]
    fn a_pool_seen_whole_is_imported_once_and_one_imported_already_is_left_alone() {
        // Looked for, and imported, on the device atomos-pools said alone --
        // `-d /dev/vdb1`, which the stand-in answers and nothing else: ZFS is
        // never let look at every device (Q-370).
        // OpenZFS's own listing: the pool of one first, the mirror after it,
        // each found by its name and its GUID.
        for pool in [mirror(), recorded("atomos-other")] {
            let (output, called) = run(pool, false, listed(WHOLE), (false, "ONLINE"));
            assert!(output.status.success(), "{output:?}");
            assert!(called);
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
        }
        let script = super::import(("data", false), &[]);
        assert!(
            script.contains("from=\"$from -d $device\"")
                && script.contains("import $from 2>/dev/null")
                && script.contains("import -N -o cachefile=none $from \"$guid\""),
            "{script}"
        );
        let (output, called) = run(mirror(), true, "", (false, "ONLINE"));
        assert!(output.status.success(), "{output:?}");
        assert!(!called, "imported again");
    }

    #[test]
    fn where_atomos_pools_names_no_member_zfs_is_never_asked_to_look_anywhere() {
        // Q-370: no member there yet, no device to look at -- waited for,
        // and the pool said to be on no disk; `zpool import` is never run
        // without `-d`, which would look at every device.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (name, script) in [
            (
                "zpool",
                "#!/bin/sh\necho \"$*\" >> \"$0.calls\"\n[ \"$1\" = list ] && exit 1\nexit 0\n",
            ),
            ("atomos-pools", "#!/bin/sh\necho 'recorded 2'\n"),
        ] {
            atomos_testkit::executable::write(at.join(name), script, 0o755);
        }
        sleeps_none(at);
        let script = super::import(("data", false), &[])
            .replace(super::ZPOOL, &by(&at.join("zpool")))
            .replace(super::CHECKER, &by(&at.join("atomos-pools")));
        let output = atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
            .output()
            .expect("sh runs");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("<3>the pool data, 2, is on no disk"),
            "{output:?}"
        );
        let calls = std::fs::read_to_string(at.join("zpool.calls")).expect("asked");
        assert_eq!(calls, "list -H -o name data\n");
    }

    #[test]
    fn a_pool_seen_without_a_disk_is_imported_after_its_wait_and_said_at_the_error_level() {
        // OpenZFS's own listing of the mirror with its second member
        // missing: `state: DEGRADED`, waited for, and imported.
        let (output, called) = run(mirror(), false, listed(MISSING), (false, "DEGRADED"));
        assert!(output.status.success(), "{output:?}");
        assert!(called);
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "<3>the pool atomos-listing is imported DEGRADED: a disk of it is missing or failing\n"
        );
    }

    #[test]
    fn a_pool_not_seen_or_not_imported_fails_the_unit_and_says_so() {
        // Only other pools there -- OpenZFS's own listing, of none of the
        // name: waited for, and failed.
        let (output, called) = run(("data", "2"), false, listed(WHOLE), (false, ""));
        assert!(!output.status.success());
        assert!(!called);
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .starts_with("<3>the pool data, 2, is on no disk"),
            "{output:?}"
        );
        // Of its name, with another GUID: never imported.
        let (output, called) = run(("atomos-listing", "2"), false, listed(WHOLE), (false, ""));
        assert!(!output.status.success());
        assert!(!called);
        assert!(
            String::from_utf8_lossy(&output.stdout).starts_with(
                "<3>a pool named atomos-listing is on this machine's disks with another GUID"
            ),
            "{output:?}"
        );
        // Seen, and refused -- another machine's, which is never forced.
        let (output, called) = run(mirror(), false, listed(WHOLE), (true, ""));
        assert!(!output.status.success());
        assert!(called);
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .starts_with("<3>the pool atomos-listing is not imported"),
            "{output:?}"
        );
    }

    /// A machine's pool and its datasets, as stand-ins for `zpool`, `zfs`
    /// and `atomos-pools` keep them in the directory `$S`: each change
    /// counted, and the change numbered `$CRASH_AT` the moment the machine
    /// loses its power -- the stand-in leaves what that moment would and
    /// ends the boot. What is imported and what key is loaded is the
    /// kernel's, and gone at the next boot; the rest is on the disk.
    const MACHINE: &str = "#!/bin/sh
changed() {
  n=$(( $(cat \"$S/changes\" 2>/dev/null || echo 0) + 1 )); echo \"$n\" > \"$S/changes\"
  if [ \"$n\" = \"$CRASH_AT\" ]; then : > \"$S/crashed\"; return 1; fi
}
named() { echo \"$1\" | tr / _; }
last() { for one; do :; done; echo \"$one\"; }
case \"${0##*/} $*\" in
  'zpool list -H -o name data') [ -e \"$S/imported\" ] ;;
  'zpool list -H -o health data') echo ONLINE ;;
  'zpool import -d /dev/vda2') [ -e \"$S/pool\" ] && [ ! -e \"$S/imported\" ] && \
    printf '   pool: data\\n     id: %s\\n  state: ONLINE\\n' \"$(cat \"$S/guid\")\" ; true ;;
  'zpool import -N -o cachefile=none -d /dev/vda2 '*)
    [ -e \"$S/pool\" ] && [ \"$7\" = \"$(cat \"$S/guid\")\" ] && : > \"$S/imported\" ;;
  'zpool get -H -o value guid data') [ -e \"$S/imported\" ] && cat \"$S/guid\" ;;
  'zpool export data') rm \"$S/imported\" ;;
  'zpool get -Hp -o value size data') echo 10737418240 ;;
  'zpool create '*)
    [ ! -e \"$S/pool\" ] && [ ! -e \"$S/labels\" ] || { echo 'in use: -f needed' >&2; exit 1; }
    # The labels are written, and then the pool committed.
    changed || { : > \"$S/labels\"; exit 137; }
    rm -f \"$S/labels\"; : > \"$S/pool\"; : > \"$S/imported\"; echo \"$*\" > \"$S/created\"
    echo 4242 > \"$S/guid\"
    changed || exit 137 ;;
  'atomos-pools data internal')
    [ -e \"$S/record\" ] || { echo '<3>never created' >&2; exit 1; }
    echo \"recorded $(cat \"$S/record\") /dev/vda2\" ;;
  'atomos-pools data 1 single internal')
    if [ -e \"$S/record\" ]; then echo \"recorded $(cat \"$S/record\")\"; exit 0; fi
    if [ -e \"$S/pool\" ]; then
      changed || exit 137; cp \"$S/guid\" \"$S/record\"; echo \"made $(cat \"$S/guid\")\"; exit 0
    fi
    if [ -e \"$S/labels\" ]; then changed || exit 137; rm \"$S/labels\"; fi
    echo 'create /dev/vda2' ;;
  'atomos-pools data 1 single internal '*)
    changed || exit 137; echo \"$5\" > \"$S/record\"; echo \"recorded $5\" ;;
  'zfs set '*)
    changed || exit 137
    shift; target=$(last \"$@\"); for one; do [ \"$one\" = \"$target\" ] || \
      echo \"$target $one\" >> \"$S/set\"; done
    case \"$1\" in atomos:early-key=*) echo \"${1#atomos:early-key=}\" > \"$S/early\" ;; esac ;;
  'zfs get -H -o value atomos:early-key data') cat \"$S/early\" 2>/dev/null || echo - ;;
  'zfs get -H -o value keystatus '*)
    [ -e \"$S/loaded/$(named \"$5\")\" ] && echo available || echo unavailable ;;
  'zfs list -H -o name '*) [ -e \"$S/datasets/$(named \"$5\")\" ] ;;
  'zfs create '*)
    changed || exit 137
    shift; dataset=$(named \"$(last \"$@\")\")
    case \"$*\" in *encryption=*) cat > \"$S/datasets/$dataset\"; : > \"$S/loaded/$dataset\" ;;
      *) : > \"$S/datasets/$dataset\" ;; esac ;;
  'zfs load-key '*)
    dataset=$(named \"$4\"); file=${3#file://}
    cmp -s \"$file\" \"$S/datasets/$dataset\" && : > \"$S/loaded/$dataset\" ;;
  *) echo \"asked ${0##*/} $*\" >&2; exit 2 ;;
esac
";

    /// The datasets of the machine of [`booted`]: those the early key opens,
    /// those the pool's key does, and those of no key.
    struct Datasets {
        early: Vec<String>,
        keyed: Vec<String>,
        plain: Vec<String>,
    }

    /// One boot of a machine whose pool `data` is one disk, the units that
    /// make and open it run in their order -- each a script, `$S` the
    /// machine's state -- until one fails: whether every one ran. Only a
    /// change the stand-ins number `crash_at` fails one; any other failure
    /// fails the test.
    fn booted(at: &Path, datasets: &Datasets, crash_at: Option<u32>, boot: u32) -> bool {
        let state = at.join("state");
        stood_in(at);
        // What the kernel held is gone.
        let _ = std::fs::remove_file(state.join("imported"));
        let _ = std::fs::remove_dir_all(state.join("loaded"));
        std::fs::create_dir_all(state.join("loaded")).expect("made");
        // The early unit's credentials: the key the pool keeps sealed, or a
        // new one where it keeps none -- this boot's own.
        let early = at.join("early-credentials");
        std::fs::create_dir_all(&early).expect("made");
        let key = std::fs::read_to_string(state.join("early")).map_or_else(
            |_| format!("early-key-{boot}"),
            |sealed| sealed.trim_end().trim_start_matches("sealed:").to_owned(),
        );
        std::fs::write(early.join(super::KEY), &key).expect("written");
        std::fs::write(early.join(super::SEALED), format!("sealed:{key}")).expect("written");
        let keyed = at.join("pool-credentials");
        std::fs::create_dir_all(&keyed).expect("made");
        std::fs::write(keyed.join(super::KEY), "pool-key").expect("written");

        let declared = super::Declared {
            name: "data",
            encrypted: !datasets.keyed.is_empty(),
            disks: "1",
            mirrored: false,
            external: false,
        };
        let loading = |datasets: &[String], early: bool| {
            super::load(&super::Loading {
                unit: "",
                pool: "data",
                what: String::new(),
                datasets,
                from: ("", ""),
                early,
            })
        };
        let mut units = vec![
            (super::create(&declared), None),
            (super::import(("data", false), &datasets.plain), None),
        ];
        if !datasets.early.is_empty() {
            units.push((loading(&datasets.early, true), Some(&early)));
        }
        if !datasets.keyed.is_empty() {
            units.push((loading(&datasets.keyed, false), Some(&keyed)));
        }
        let room: Vec<(&str, Option<u64>)> = vec![("data/atomos-journal", None)];
        units.push((
            super::reserve(
                "data",
                &room,
                atomos_config::schema::journal::TESTED_JOURNALS,
                "",
            ),
            None,
        ));
        for (script, credentials) in units {
            let output = ran(at, &script, credentials.map(PathBuf::as_path), crash_at);
            if !output.status.success() {
                assert!(
                    std::fs::remove_file(state.join("crashed")).is_ok(),
                    "a unit failed with no crash: {output:?}"
                );
                return false;
            }
        }
        true
    }

    /// The machine of [`booted`] at `at`: its state, and the programs that
    /// stand in for ZFS's, `atomos-pools` and `sleep`, which sleeps none.
    fn stood_in(at: &Path) {
        let state = at.join("state");
        let bin = at.join("bin");
        for directory in ["datasets", "loaded"] {
            std::fs::create_dir_all(state.join(directory)).expect("made");
        }
        std::fs::create_dir_all(&bin).expect("made");
        for name in ["zpool", "zfs", "atomos-pools"] {
            atomos_testkit::executable::write(bin.join(name), MACHINE, 0o755);
        }
        sleeps_none(&bin);
    }

    /// A unit's `script` run on the machine of [`booted`] at `at`, given
    /// `credentials`, the change `crash_at` failing.
    fn ran(at: &Path, script: &str, credentials: Option<&Path>, crash_at: Option<u32>) -> Output {
        let bin = at.join("bin");
        let script = script
            .replace(super::ZPOOL, &by(&bin.join("zpool")))
            .replace(super::ZFS, &by(&bin.join("zfs")))
            .replace(super::CHECKER, &by(&bin.join("atomos-pools")));
        let mut command = atomos_testkit::run::command("sh");
        command
            .args(["-c", &script])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("S", at.join("state"))
            .env(
                "CRASH_AT",
                crash_at.map_or_else(String::new, |n| n.to_string()),
            );
        if let Some(credentials) = credentials {
            command.env("CREDENTIALS_DIRECTORY", credentials);
        }
        command.output().expect("sh runs")
    }

    /// What the machine of [`booted`] keeps on its disk, as a person would
    /// check it: the pool, its root's properties, each dataset and the key
    /// it is encrypted with, the early key it keeps, the room kept.
    fn kept(at: &Path, datasets: &Datasets) {
        let state = at.join("state");
        assert!(state.join("pool").exists(), "no pool");
        assert!(!state.join("labels").exists(), "labels left over");
        let created = std::fs::read_to_string(state.join("created")).expect("created");
        for (property, value) in super::POOL_PROPERTIES {
            assert!(
                created.contains(&format!("-o {property}={value}")),
                "{created}"
            );
        }
        assert!(created.ends_with("data /dev/vda2\n"), "{created}");
        // And on its ESP, the GUID the pool was created with.
        assert_eq!(
            std::fs::read_to_string(state.join("record")).expect("kept"),
            std::fs::read_to_string(state.join("guid")).expect("drawn"),
        );
        let set = std::fs::read_to_string(state.join("set")).expect("set");
        for (property, value) in super::ROOT_PROPERTIES {
            assert!(set.contains(&format!("data {property}={value}\n")), "{set}");
        }
        assert!(set.contains("data/atomos-journal reservation="), "{set}");
        let held = |dataset: &str| {
            std::fs::read_to_string(state.join("datasets").join(dataset.replace('/', "_")))
                .unwrap_or_else(|_| panic!("{dataset} is not made"))
        };
        for one in &datasets.plain {
            assert_eq!(held(one), "", "{one} is plain");
        }
        for one in &datasets.keyed {
            assert_eq!(held(one), "pool-key", "{one}");
        }
        if !datasets.early.is_empty() {
            // Every early dataset with the one key the pool keeps sealed.
            let early = std::fs::read_to_string(state.join("early")).expect("kept");
            let key = early.trim_end().trim_start_matches("sealed:");
            for one in &datasets.early {
                assert_eq!(held(one), key, "{one} has a key the pool does not keep");
            }
        }
    }

    fn plain_pool() -> Datasets {
        Datasets {
            early: Vec::new(),
            keyed: Vec::new(),
            plain: vec![
                "data/srv".to_owned(),
                "data/atomos-journal".to_owned(),
                "data/atomos-keyring".to_owned(),
            ],
        }
    }

    fn encrypted_pool() -> Datasets {
        Datasets {
            early: vec![
                "data/atomos-journal".to_owned(),
                "data/atomos-keyring".to_owned(),
            ],
            keyed: vec!["data/srv".to_owned()],
            plain: Vec::new(),
        }
    }

    #[test]
    fn a_first_start_makes_the_pool_and_every_dataset_and_a_second_changes_nothing() {
        for datasets in [plain_pool(), encrypted_pool()] {
            let directory = tempfile::tempdir().expect("a directory");
            let at = directory.path();
            assert!(booted(at, &datasets, None, 1));
            kept(at, &datasets);
            let changes = std::fs::read_to_string(at.join("state/changes")).expect("counted");
            let created = std::fs::read_to_string(at.join("state/created")).expect("created");
            // The next start: imported, opened, and nothing made again.
            assert!(booted(at, &datasets, None, 2));
            kept(at, &datasets);
            assert_eq!(
                std::fs::read_to_string(at.join("state/created")).expect("created"),
                created
            );
            let again = std::fs::read_to_string(at.join("state/changes")).expect("counted");
            let (first, second): (u32, u32) = (
                changes.trim().parse().expect("a number"),
                again.trim().parse().expect("a number"),
            );
            // The root's properties and the room are set again; nothing
            // else changes.
            assert_eq!(second - first, 2, "{first} then {second}");
        }
    }

    #[test]
    fn a_first_start_cut_short_at_any_change_is_finished_by_the_next() {
        // Q-370: a crash anywhere leaves nothing, or what the next start
        // completes -- never a pool it refuses, nor a dataset with a key the
        // pool does not keep.
        for datasets in [plain_pool(), encrypted_pool()] {
            let whole = tempfile::tempdir().expect("a directory");
            assert!(booted(whole.path(), &datasets, None, 1));
            let changes: u32 = std::fs::read_to_string(whole.path().join("state/changes"))
                .expect("counted")
                .trim()
                .parse()
                .expect("a number");
            assert!(changes > 3, "{changes}");
            for crash_at in 1..=changes {
                let directory = tempfile::tempdir().expect("a directory");
                let at = directory.path();
                assert!(
                    !booted(at, &datasets, Some(crash_at), 1),
                    "change {crash_at} cut nothing short"
                );
                assert!(booted(at, &datasets, None, 2), "after change {crash_at}");
                kept(at, &datasets);
            }
        }
    }

    #[test]
    fn a_pool_whose_guid_is_kept_is_imported_by_it_alone_and_never_created_again() {
        let create = super::create(&super::Declared {
            name: "data",
            encrypted: false,
            disks: "1",
            mirrored: false,
            external: false,
        });
        let import = super::import(("data", false), &[]);
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        let state = at.join("state");
        // Its GUID kept, the pool on no disk: nothing created, and its
        // import waits, then fails loudly.
        std::fs::write(state.join("record"), "4242\n").expect("written");
        assert!(ran(at, &create, None, None).status.success());
        assert!(!state.join("created").exists(), "created again");
        let output = ran(at, &import, None, None);
        assert!(!output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "<3>the pool data, 4242, is on no disk this machine has: nothing kept on it is \
             mounted, and it is never created again\n"
        );
        // A pool of its name with another GUID, seen or imported: never
        // imported, and said.
        std::fs::write(state.join("guid"), "17\n").expect("written");
        std::fs::write(state.join("pool"), "").expect("written");
        let output = ran(at, &import, None, None);
        assert!(!output.status.success());
        assert!(!state.join("imported").exists(), "imported");
        assert!(
            String::from_utf8_lossy(&output.stdout).starts_with(
                "<3>a pool named data is on this machine's disks with another GUID than 4242, \
                 the one it created: it is never imported\n"
            ),
            "{output:?}"
        );
        std::fs::write(state.join("imported"), "").expect("written");
        let output = ran(at, &import, None, None);
        assert!(!output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "<3>the pool data imported is not the one this machine created, 4242: nothing kept \
             on it is mounted\n"
        );
        // Its own GUID: imported by it.
        std::fs::remove_file(state.join("imported")).expect("removed");
        std::fs::write(state.join("guid"), "4242\n").expect("written");
        let output = ran(at, &import, None, None);
        assert!(output.status.success(), "{output:?}");
        assert!(state.join("imported").exists());
        // Never kept, the import asks for nothing.
        std::fs::remove_file(state.join("record")).expect("removed");
        assert!(!ran(at, &import, None, None).status.success());
    }

    #[test]
    fn a_created_pool_whose_guid_is_not_kept_is_let_go() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let checker = at.join("atomos-pools");
        atomos_testkit::executable::write(
            &checker,
            "#!/bin/sh\ncase $# in 4) echo 'create /dev/vda2' ;; *) exit 1 ;; esac\n",
            0o755,
        );
        let zpool = at.join("zpool");
        atomos_testkit::executable::write(
            &zpool,
            "#!/bin/sh\necho \"$*\" >> \"$0.calls\"\n[ \"$1\" = get ] && echo 17\nexit 0\n",
            0o755,
        );
        let script = super::create(&super::Declared {
            name: "data",
            encrypted: false,
            disks: "1",
            mirrored: false,
            external: false,
        })
        .replace(super::ZPOOL, &by(&zpool))
        .replace(super::CHECKER, &by(&checker));
        let output = atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .output()
            .expect("sh runs");
        assert!(!output.status.success());
        let calls = std::fs::read_to_string(at.join("zpool.calls")).expect("asked");
        assert!(
            calls.ends_with("get -H -o value guid data\nexport data\n"),
            "{calls}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).ends_with(
                "<3>the pool data is created, and let go: its GUID is not kept, which the next \
                 start keeps\n"
            ),
            "{output:?}"
        );
    }

    #[test]
    fn a_pool_atomos_pools_refuses_is_not_created_and_said_at_the_error_level() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let checker = at.join("atomos-pools");
        atomos_testkit::executable::write(
            &checker,
            "#!/bin/sh\necho '<3>a member holds a file system' >&2\nexit 1\n",
            0o755,
        );
        let zpool = at.join("zpool");
        atomos_testkit::executable::write(
            &zpool,
            "#!/bin/sh\necho \"$*\" >> \"$0.calls\"\nexit 1\n",
            0o755,
        );
        let script = super::create(&super::Declared {
            name: "data",
            encrypted: false,
            disks: "2",
            mirrored: true,
            external: true,
        });
        assert!(
            script.contains("atomos-pools data 2 mirrored external)"),
            "{script}"
        );
        let output = atomos_testkit::run::command("sh")
            .args([
                "-c",
                &script
                    .replace(super::ZPOOL, &by(&zpool))
                    .replace(super::CHECKER, &by(&checker)),
            ])
            .output()
            .expect("sh runs");
        assert!(!output.status.success());
        // Nothing asked of ZFS at all.
        assert!(!at.join("zpool.calls").exists());
        // And where it says what it does not mean, nothing is created either.
        atomos_testkit::executable::write(&checker, "#!/bin/sh\necho perhaps\n", 0o755);
        let output = atomos_testkit::run::command("sh")
            .args([
                "-c",
                &script
                    .replace(super::ZPOOL, &by(&zpool))
                    .replace(super::CHECKER, &by(&checker)),
            ])
            .output()
            .expect("sh runs");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .starts_with("<3>the pool data is not created: atomos-pools said perhaps"),
            "{output:?}"
        );
        // And a creation that fails is said so.
        atomos_testkit::executable::write(
            &checker,
            "#!/bin/sh\necho 'create mirror /dev/a /dev/b'\n",
            0o755,
        );
        let output = atomos_testkit::run::command("sh")
            .args([
                "-c",
                &script
                    .replace(super::ZPOOL, &by(&zpool))
                    .replace(super::CHECKER, &by(&checker)),
            ])
            .output()
            .expect("sh runs");
        assert!(!output.status.success());
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            said.contains("creating the pool data on mirror /dev/a /dev/b"),
            "{said}"
        );
        assert!(
            said.contains("<3>the pool data is not created: nothing kept"),
            "{said}"
        );
    }

    /// Where the device vault's mount unit is written, as systemd names a
    /// mount by its path.
    const DEVICE_VAULT_MOUNT: &str = "/etc/systemd/system/var-lib-atomos\\x2dkeyring-vault.mount";

    /// The device vault of the pool `data`, keyed as `keyed` says, mounted
    /// in an empty image: the image, and the mount unit as text.
    fn device_vault(keyed: &str) -> (atomos_modulekit::rootfs::Rootfs, String) {
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        super::device_vault_mounted(&mut image, &format!("data {keyed}"))
            .unwrap_or_else(|error| panic!("mounted: {}", atomos_error::said(&error)));
        let mount = String::from_utf8(
            image
                .read(DEVICE_VAULT_MOUNT)
                .expect("the mount unit is written")
                .to_vec(),
        )
        .expect("a unit is text");
        (image, mount)
    }

    /// Requirement: Q-128 -- the device vault is the dataset
    /// `<pool>/atomos-keyring`, mounted once its pool is imported, with the
    /// local filesystems, executing nothing, and never waiting for a key the
    /// vault itself derives: the keyring it is for gives those. Technique:
    /// equivalence partitioning -- a plain pool. Oracle: systemd.mount(5) and
    /// systemd.unit(5): `What=`, `Where=`, `Type=`, `Options=`, the
    /// dependencies, and the `local-fs.target.wants/` link `[Install]` makes.
    #[test]
    fn the_device_vault_is_mounted_from_its_dataset_once_the_pool_is_imported() {
        use atomos_modulekit::rootfs::{Content, Owner};
        let (image, mount) = device_vault(super::PLAIN);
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

    /// Requirement: Q-399 -- on an encrypted pool the device vault's dataset
    /// is opened with the early key, so its mount waits for the unit that
    /// loads it as well as the import. Technique: equivalence partitioning --
    /// an encrypted pool -- and error guessing: a device vault said without
    /// its pool, and a file where its directory belongs. Oracle:
    /// systemd.unit(5) -- `Requires=` and `After=` list every unit,
    /// space-separated -- and Q-399 as decided.
    #[test]
    fn on_an_encrypted_pool_the_device_vault_waits_for_the_early_key_too() {
        let (_, mount) = device_vault(super::EARLY_KEYED);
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
        assert!(super::device_vault_mounted(&mut image, "data").is_err());
        assert!(!image.exists(DEVICE_VAULT_MOUNT));
        // A file where the vault's directory belongs: refused by its path,
        // and no mount is written that would mount over it.
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        image
            .write(super::KEYRING_DIRECTORY, b"", 0o600)
            .expect("written");
        let said = atomos_error::said(
            &super::device_vault_mounted(&mut image, "data plain")
                .expect_err("a file in the directory's place is refused"),
        );
        assert!(
            said.contains(&format!("making {}", super::KEYRING_DIRECTORY)),
            "{said}"
        );
        assert!(!image.exists(DEVICE_VAULT_MOUNT));
    }
}
