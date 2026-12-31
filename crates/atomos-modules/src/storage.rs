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
//!   after: the root's properties set at every start, and each dataset made
//!   once, as the pool's record of its datasets says -- an encrypted one
//!   with its key.
//! - **A dataset is made once, never again** (the owner's
//!   D-20261225-0413-3): the pool's root records each dataset it is given,
//!   planned before it is made and made once it is
//!   (`atomos_pools_model::datasets`); one the record says was made that the
//!   pool lacks is said -- the journal's `dataset-missing`, by a unit of
//!   the pool's without root -- and never made again, empty: its mount is
//!   held by systemd's own assertion of the fact the act lays of it, never
//!   failed, so nothing that keeps its state there starts, the rest of the
//!   machine does, and the check of a boot's assessment passes it over.
//! - **Each pool is imported by a unit of its own, with a time limit**: the
//!   pool waited for until its every disk is there, or for ten seconds once
//!   one is, then imported once -- never with `-f`, which would take a pool
//!   another machine has in use, and never quietly degraded: a pool that
//!   comes up without a disk says so in the journal at its error level. A
//!   pool that is not there, or not this machine's, fails the unit, within
//!   the limit and visibly, and nothing that needs it starts (Q-061). The
//!   machine's host ID, which the pool is held to, is of its machine ID
//!   (below).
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
//!   the vault is open -- derived by the early unit from the unlock key
//!   that opened the vault, the same at every start, given to a unit of
//!   this module's before the local filesystems are mounted, and written
//!   nowhere either. A key that does not load stops the
//!   machine, as a vault that does not open does.
//! - **No `/etc/fstab`** (master prompt D-30): mount units, named as systemd
//!   names them after their paths.
//! - **The ARC's share of the memory is what `file_cache` says**
//!   ([`atomos_config::schema::Config::file_cache_percent`]): carried where
//!   `atomos-pools arc` reads it ([`atomos_pools_model::arc::SHARE`], one
//!   name of the program's, decision 0367), and worked out in bytes of the memory
//!   the machine has by [`ARC_UNIT`] at every start, which writes it to
//!   OpenZFS's parameter once the module is loaded and before any pool is
//!   created or imported.
//! - **The machine's host ID is its machine ID's** (decision 0054): written
//!   to [`HOSTID_FILE`] by [`HOSTID_UNIT`] at every start, before any pool is
//!   created or imported, the same at every boot, as the machine ID is kept
//!   on the ESP.
//! - **Block cloning is off** ([`BLOCK_CLONING_OFF`]; the owner, 2026-12-24,
//!   amending Q-510): a module option in the image
//!   (`/etc/modprobe.d/atomos-zfs.conf`), which
//!   OpenZFS is given as it loads, until a release atomos ships mends its
//!   issue 19739.
//! - **Direct I/O is off** ([`DIRECT_IO_OFF`]; the coordinator,
//!   2026-12-30 09:13, D-20261230-0913, after the owner's word on block
//!   cloning): an option beside it in the same line, until a release atomos
//!   ships mends OpenZFS's issue 20459.
//! - **No set-ID file honoured in a snapshot** OpenZFS mounts itself
//!   ([`SNAPSHOTS_NO_SETUID`]; decision 0325, amended 2026-12-30): an option
//!   beside them in the same line.
//! - **Every pool is looked after**: scrubbed every month, trimmed every
//!   week, its devices' health checked and its room watched every day, each
//!   by a service of atomos's own under the baseline, started by a timer --
//!   and what ZFS meets meanwhile is said by `zed`, confined, in the journal.
//! - **ZFS's device is root's alone** (attack-r35-1, roadmap M19.76):
//!   `/dev/zfs` `0600 root:root`, by a rule of atomos's own read after
//!   OpenZFS's, which opens it to everybody -- so that a delegation stored
//!   on a dataset, which whoever holds the disk sets without its key, is
//!   nobody's to use; every unit that acts on a pool runs as root. But on a
//!   machine whose backup's accounts act on its pools as themselves, until
//!   they act through a service of root's (00-backupzfsright): there it
//!   stays as OpenZFS leaves it, said by `zfs-device-open`.
//!
//! **And the places of a person's home their session's programs see**
//! (the coordinator's ruling (b) of 2026-12-23): each place the shell's parts and the
//! compositor read or write ([`atomos_programs::SESSION_HOME_PLACES`]) for
//! each person of the desktop, and the sound stack's
//! ([`atomos_programs::SOUND_HOME_PLACES`]) for each person it runs for,
//! and each directory of the base it is below, made at every start, before
//! the person's session -- the person's, `0700`, and only where it is not there: what is
//! there is the person's own, kept as the person left it. They are made by
//! the person's own unit, as the person, holding no right, once the home's
//! filesystem is mounted (D-20261226-1659): so a link the person put in its
//! way leads nowhere the person could not write, and a home that is not
//! theirs fails the unit, saying so, and is never re-owned. The units bind
//! each place from the same list, so that none is bound that is not made.
//!
//! **And each person's home a pool's dataset holds**, at the home or above
//! it ([`Config::held_homes`]): the home the image makes, the person's, is
//! hidden under it, and the person's, `0700`, by one rule for each kind
//! ([`HOMES_MADE`]). A home below a dataset's top, as a dataset at `/home`
//! holds every home: made by the start that finds it not there yet --
//! received from a backup, or the person declared since -- and left as it
//! is found where it is (D-20261223-0423-2). A dataset at the home, root's
//! as the pools' units make every dataset: given to its person at every
//! start once the local filesystems are mounted, until roadmap M6.39's
//! dataset homes are made the measured way -- without it the person's
//! session writes nothing of its own, its secrets and alarms among it. The
//! claims of each home say a departure by name.
//!
//! **Nothing else outlives a start** (D-20261229-1348): persistent storage
//! is ZFS alone, and the file refuses a filesystem mounted by its UUID or
//! its label (`mounts`).
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md

use std::fmt::Write as _;
use std::time::Duration;

use atomos_composition::ResourceKind;
use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_config::layers::Layer;
use atomos_config::project::{CLUSTER_DATA, CLUSTER_DATASET};
use atomos_config::repairs::RepairDebt;
use atomos_config::schema::desktop::places_unit;
use atomos_config::schema::storage::{
    ARC_UNIT, CHECKER, EARLY_KEY_UNIT, ENCRYPTION, HOMES_MADE, HOSTID_UNIT, Key, MountedDataset,
    Owner, POOL_PROPERTIES, Pool, RECORD, ROOT_PROPERTIES, Upkeep, ZED, ZED_RUNTIME,
    ZFS_DEVICE_RULE, ZFS_DEVICE_RULE_TEXT, ZfsDevice, create_unit, dataset, import_unit, key_unit,
    lost_unit,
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
use atomos_objects::KernelDirectory;
use atomos_pools_model::acts::APART;
use atomos_pools_model::acts::linked;
use atomos_pools_model::datasets::things;
use atomos_pools_model::headroom::Share;
use atomos_program_manifest::{
    AddressFamily, Capability, Device, Enforcement, Exception, Failing, Kind, Network, Output,
    ProgramManifest, Restart, Root, Stopped, User,
};
use atomos_vault::CREDENTIAL_TABLES;

use crate::systemd::{self, Changed, Daemon, DaemonUser, First, Service, Stage, Timer};
use crate::systemfile::{self, SystemFile};
use crate::tmpfiles::{self, Setting};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("storage");

/// The input that says ZFS's device is root's alone (attack-r35-1, roadmap
/// M19.76), `root`: there on every machine with a pool whose backup's
/// accounts do not open it as themselves ([`ZfsDevice::RootsAlone`]), and
/// [`ZFS_DEVICE_RULE`] laid for it.
const ZFS_DEVICE_INPUT: &str = "zfs device";

/// The input a pool is under: `pool:data`, saying `encrypted` or `plain`,
/// how many disks it has, how many of them it survives, `internal` or
/// `external` -- the disks its members may be on ([`carried`]) --, its
/// headroom's share (`standard`, or a written share, Q-509) and its
/// `failmode` by its role (`wait` or `continue`), apart by spaces.
const POOL: &str = "pool:";

/// The input the device vault's dataset is under, where a plain pool keeps
/// it: `kept:<pool>`, saying the dataset as ZFS names it.
const KEPT: &str = "kept:";

/// The input a hub's tree is under, where its backups are received below:
/// `received:<pool>`, saying its datasets as ZFS names them
/// ([`Holding::tree`](atomos_config::schema::backup::Holding::tree)), apart
/// by spaces -- made once, as the pool is imported, never anew, empty (the
/// owner's D-20261225-0413-3).
const RECEIVED_TREE: &str = "received:";

/// `step` given a hub's tree ([`RECEIVED_TREE`]) where `config` holds the
/// backups: none for any other machine.
fn with_the_received_tree(step: Step, config: &Config) -> Step {
    match config
        .backup_carried()
        .and_then(|backup| backup.holding.as_ref())
    {
        Some(holding) => step.with(
            format!("{RECEIVED_TREE}{}", holding.pool),
            holding.tree().join(" "),
        ),
        None => step,
    }
}

/// A hub's tree on the pool `pool`, as `step` says it ([`RECEIVED_TREE`]):
/// made apart, never mounted and written by a receive alone, by the
/// import, once; none on any other pool.
fn received_tree(step: &Step, pool: &str) -> Vec<String> {
    step.inputs
        .get(&format!("{RECEIVED_TREE}{pool}"))
        .into_iter()
        .flat_map(|tree| tree.split(' ').map(str::to_owned))
        .collect()
}

/// The input a pool's key unit is under, where it has one
/// ([`Config::pool_key_unit`]): `key:<pool>`, saying the unit's name.
const KEY_UNIT: &str = "key:";

/// The input a dataset's mount is under: `mount:/srv`, saying
/// `<pool>\n<dataset>\n<noexec>\n<key>\n<why>`, `noexec` `0` or `1` and
/// `key` the word of its [`Key`] -- or `plain`.
const MOUNT: &str = "mount:";

/// The input a person's home below the top of a pool's dataset is under:
/// `home:<path>`, saying `<user> <group> <mode>` as [`OWNED`] says them --
/// the person's, `0700` ([`Owner::person`]) -- which the start gives it
/// only as it makes it, where it is not there yet.
const HELD: &str = "home:";

/// The input a dataset whose top is a person's home is under:
/// `given:<path>`, saying `<user> <group> <mode>` as [`OWNED`] says them --
/// the person's, `0700` ([`Owner::person`]) -- which the start gives it at
/// every start, until roadmap M6.39's dataset homes are made the measured
/// way.
const GIVEN: &str = "given:";

/// The input a kept place's owner is under (decision 0094): `owned:<path>`,
/// saying `<user> <group> <mode>`, the mode in octal -- what its unit's
/// `StateDirectory=` gives it as it starts, and the rule of [`OWNERS`] at
/// every start of the machine.
const OWNED: &str = "owned:";

/// What the key of each input of the pools' step begins with whose state
/// place's unit asks whether its dataset is mounted, its path after it
/// ([`systemd::on_its_dataset`]).
const ASKING: &str = "asking:";

/// Where the owner and mode of each place the services keep state in are
/// given at every start, by `systemd-tmpfiles-setup.service`, once the
/// local filesystems -- the places' datasets among them -- are mounted:
/// so that a place is its service's though the service has not started, as
/// systemd's own rule gives the journal's dataset its owner. A repair of
/// the closed list, [`RepairDebt::StatePlacesOwned`], until 05-datasetsonce
/// sets them once, as each dataset is made.
pub const OWNERS: &str = atomos_config::repairs::STATE_PLACES;

/// The rules of the places of each desktop person's home the session's
/// programs see: each a directory of the person's, `0700`, only where it is
/// not there (`tmpfiles.d(5)`'s `:`). Read by each person's own unit
/// ([`places_unit`]), which applies the lines below that person's home as
/// that person, holding no right (D-20261226-1659) -- never by
/// `systemd-tmpfiles-setup.service`, which would apply them as root and
/// before a home a filesystem holds is mounted: so the file is not in
/// `tmpfiles.d`.
pub const SESSION_PLACES: &str = "/etc/atomos/session-places.conf";

/// What applies the rules of [`SESSION_PLACES`]: systemd's own.
const TMPFILES: &str = "/usr/bin/systemd-tmpfiles";

/// How long making a person's places may take: a few directories made.
const PLACES_LIMIT: &str = "30s";

/// The input a place of a person's home is under: `place:<path>`, saying
/// the person.
const PLACE: &str = "place:";

/// The input that names the barrier every pool's creation and import wait
/// for -- [`atomos_config::schema::vault::BARRIER_UNIT`] -- on a machine
/// whose vault opens at boot and keeps its device vault on a pool (roadmap
/// M4.60): written by the keyring's step, whose early unit opens the
/// vault's seal before it.
const BARRIER: &str = "barrier";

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
    let keyed = if config.early_key_pool().is_some() {
        EARLY_KEYED
    } else {
        PLAIN
    };
    let step = step
        .with(DEVICE_VAULT, format!("{} {keyed}", pool.name.value))
        .writes(Place::path(KEYRING_DIRECTORY))
        .writes(Place::path(DEVICE_VAULT_MOUNT));
    systemd::written_by_a_mount(DEVICE_VAULT_MOUNT)
        .into_iter()
        .flatten()
        .fold(step, Step::writes)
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
    let early = keyed == EARLY_KEYED;
    if early {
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
            started: early.then(|| started(EARLY_KEY_UNIT)),
            held: held(&dataset(pool, DEVICE_VAULT_DATASET)),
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

/// The input saying how many journals journald may rotate at once on the
/// machine, which the journal's room is sized for beside its pool
/// (`atomos_config::schema::Config::journals`): `journals:<pool>`, a number.
const JOURNALS: &str = "journals:";

/// The input saying whether the image raises detail, so that the state
/// pool's reserve unit lays the diagnostic record's place as a link to its
/// dataset or takes it away (decision 0352, section 6): `recorded:<pool>`,
/// the reserve act's word ([`atomos_pools_model::acts::linked`]).
const RECORDED: &str = "recorded:";

/// The bytes a reservation the machine sizes from its pool is said as: the
/// journal's, [`atomos_journal::room::reservation`] of the pool's size.
const SIZED_BY_THE_POOL: &str = "journal";

/// How long setting the reservations may take: two properties written.
const RESERVE_LIMIT: &str = "1min";

/// The input the ARC's share of the memory is under, in per cent.
const ARC: &str = "arc";

/// The name of the files that set ZFS at boot: in `modules-load.d`, where
/// the kernel is told to load it as the machine starts, before any pool is
/// imported, by `systemd-modules-load`; and in `modprobe.d`, where the
/// image gives it its options ([`ZFS_OPTIONS`]), read by kmod at
/// every load of the module (`systemd-modules-load`, `modprobe`) before
/// what the kernel's command line gives it.
const ZFS_SETTINGS: &str = "atomos-zfs";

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

/// OpenZFS's Direct I/O, off (the coordinator, 2026-12-30 09:13,
/// D-20261230-0913, after the owner's word on block cloning,
/// D-20261224-1424): parallel `O_DIRECT` writers into a new file can end
/// the kernel (OpenZFS issue 20459, open on 2.4.5), and a Direct I/O write
/// `fsync(2)` acknowledged can be lost at a power cut (issue 20257, open on
/// 2.4.5). Every `O_DIRECT` request then goes through the ARC as uncached
/// I/O, as under the dataset property `direct=disabled` (zfs.4;
/// `zfs_setup_direct` in 2.4.5's `zfs_vnops.c`): it is still served,
/// copied through an ARC buffer that is dropped once it is written or
/// read, its write made in the transaction group and logged by the intent
/// log as every buffered write is, never straight to the disks. A
/// dataset's `direct=standard` then acts as `disabled`, and `direct=always`
/// only makes every request of the dataset uncached. A constant, so the image
/// carries it and nothing writes it at run time; given as the module
/// loads, before any pool is imported. Off until the first OpenZFS release
/// atomos ships that holds the mend of issue 20459: the list of the pinned
/// release's known defects (`docs/modules/zfs.md`), read again at every
/// pin, names the issue as long as this is written.
pub const DIRECT_IO_OFF: &str = "zfs_dio_enabled=0";

/// No set-ID file honoured in a snapshot OpenZFS mounts itself under a
/// dataset's `.zfs/snapshot` (decision 0325, amended 2026-12-30): OpenZFS
/// mounts it by its own `mount -i`, which reads none of the dataset's
/// properties -- `setuid=off` among them, which every dataset carries
/// ([`atomos_config::schema::storage::ROOT_PROPERTIES`]) -- and gives it
/// `nosuid` only where this switch is on, so that a set-ID file a person
/// made in their home and kept in a snapshot runs as nobody else from
/// there (seen on the versions machine, 2026-12-31). A module option in
/// the image, as [`BLOCK_CLONING_OFF`] is.
pub const SNAPSHOTS_NO_SETUID: &str = "zfs_snapshot_no_setuid=1";

/// The options the image gives OpenZFS as it loads: block cloning off,
/// Direct I/O off and no set-ID file honoured in a snapshot it mounts
/// itself. They go in one `options zfs` line of `modprobe.d`,
/// because the kernel module's realiser refuses two `options` of one kernel
/// module from one instance: an option added to ZFS goes in this array,
/// never in a second [`systemfile::options`] of `zfs`.
const ZFS_OPTIONS: [&str; 3] = [BLOCK_CLONING_OFF, DIRECT_IO_OFF, SNAPSHOTS_NO_SETUID];

/// Where each act of a pool that gives it datasets lays the fact of each one
/// it holds -- lost, or not made below one lost -- a file each, which the
/// dataset's mount asserts is not there, as
/// `atomos_pools_model::datasets::held::DIRECTORY` names it.
const HELD_FACTS: &str = "/run/atomos-pools/held";

/// The fact of the dataset `dataset` in [`HELD_FACTS`], its name with each `/`
/// written as `+`, as `atomos_pools_model::datasets::held::path` names it.
fn held(dataset: &str) -> String {
    format!("{HELD_FACTS}/{}", dataset.replace('/', "+"))
}

/// Where systemd makes the runtime directory of each act of a pool that
/// loads a key as it starts that act ([`started`]).
const STARTED: &str = "/run/atomos-pools/started";

/// The runtime directory systemd makes for the act `unit`, which loads a
/// pool's key -- the pool's own or the early key -- as it starts it, and
/// keeps for the start (`RuntimeDirectoryPreserve=`, systemd.exec(5)): there
/// exactly where that act was started at this start, by systemd alone, and
/// never where its condition skipped it -- the vault or the early key shut,
/// for any cause. Each dataset that key opens is mounted only where it is
/// there and that act succeeded (Q-499; attack-r20-2, the coordinator's
/// R28-9 point 1): never where its key was not loaded, so that a dataset
/// put plain under its name is never mounted; and what keeps its state
/// there is skipped by the unit module's rule ([`systemd::Keyed`]), but the
/// services Q-499 keeps running ([`systemd::IN_MEMORY`]), whose directory
/// is then on the root's writable layer, which is memory, for that start.
fn started(unit: &str) -> String {
    format!("{STARTED}/{}", unit.trim_end_matches(".service"))
}

/// OpenZFS's parameter of the ARC's most, which the ARC's unit alone may
/// write, as `atomos_pools_model::arc::PARAMETER` names it.
const ARC_PARAMETER: &str = "/sys/module/zfs/parameters/zfs_arc_max";

/// How long writing the ARC's most may take: one number, written to the
/// kernel.
const ARC_LIMIT: &str = "30s";

/// The host ID's file, which OpenZFS's module and programs read and the
/// host ID's unit alone may write, as `atomos_pools_model::hostid::FILE`
/// names it: laid empty by the build, which is no host ID.
pub const HOSTID_FILE: &str = "/etc/hostid";

/// How long writing the host ID may take: one file read, four bytes
/// written.
const HOSTID_LIMIT: &str = "30s";

/// How long a pool's import may take: its disks waited for, and the import
/// itself, which replays what the pool had not yet written when it was last
/// let go -- seconds, on any pool measured; three minutes leave a large
/// pool's room without a machine that waits a quarter of an hour to say its
/// data is not there.
const IMPORT_LIMIT: &str = "3min";

/// How long loading a pool's key may take once the keyring has given it --
/// or, at the machine's first start, making the datasets it opens with it.
const KEY_LIMIT: &str = "1min";

/// How long each of the two looks at a pool may take -- its health checked
/// and its room watched, each the act's start and end (Q-296): the pool's
/// state, or two properties of its root dataset, read from what the kernel
/// holds of an imported pool -- where the reservations' unit is given a
/// minute to write two, with the transaction group a write waits for. Its
/// run measured at 80 ms on a full pool, on a machine in QEMU (the mirror
/// scenario, 2026-12-26).
/// Half the minute the disk disturbance's daemon waits for the room watch it
/// starts (`atomos-testd`'s patience, docs/boot/testd.md, `full`): the other
/// half holds the stop systemd makes at the limit -- `SIGKILL` at once, and
/// each of its four phases waiting five seconds before the next, twenty in
/// all, before it gives up on a process the kernel holds
/// ([`Stopped::KilledWithinSeconds`]) -- so that a look that hangs, on a
/// pool whose I/O is suspended, ends failed and said by systemd as a timeout
/// before the daemon stops waiting. A oneshot has no
/// limit of its own (`TimeoutStartSec=` is infinite for one), and a look
/// that never ended would hold its daily timer off for good, saying nothing.
pub const LOOK_LIMIT: Duration = Duration::from_secs(30);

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

    /// `atomos-pools`, anybody's to run, as `zpool` is: what it may do is
    /// its caller's -- the right to administer and `/dev/zfs` each unit
    /// hands it, the device being root's alone ([`ZFS_DEVICE_RULE`]) but
    /// where the backup's accounts open it as themselves.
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

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Storage {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(pools(config)
            .into_iter()
            .chain(homes(config))
            .chain(places(config))
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step
            .inputs
            .keys()
            .any(|key| key.starts_with(HELD) || key.starts_with(GIVEN))
        {
            return make_the_homes(step, build);
        }
        if step.inputs.keys().any(|key| key.starts_with(PLACE)) {
            return make_the_places(step, build);
        }
        set_up_the_pools(step, build)
    }
}

/// `step` writing the units of the ARC's share, of the host ID and of ZED,
/// and the image's preset, and reading what the preset enables them by.
fn with_the_daemons(mut step: Step) -> Step {
    for written in [
        ARC_UNIT.to_owned(),
        format!("local-fs.target.wants/{ARC_UNIT}"),
        HOSTID_UNIT.to_owned(),
        format!("local-fs.target.wants/{HOSTID_UNIT}"),
        format!("{ZED}.d/20-atomos.conf"),
        format!("{ZED}.d/{HARDENING_DROP_IN}"),
        format!("{ZFS_TARGET}.wants/{ZED}"),
        format!("multi-user.target.wants/{ZFS_TARGET}"),
        ZED_ALIAS.to_owned(),
    ] {
        step = step.writes(Place::path(format!("{}/{written}", systemd::DIRECTORY)));
    }
    step = step
        .writes(systemd::profile_beside(ARC_UNIT))
        .writes(systemd::rights_beside(ARC_UNIT))
        .writes(systemd::profile_beside(HOSTID_UNIT))
        .writes(systemd::rights_beside(HOSTID_UNIT))
        .writes(Place::path(HOSTID_FILE))
        .writes(Place::path(systemd::presets::PRESET));
    for read in [ZED, ZFS_TARGET]
        .iter()
        .flat_map(|unit| systemd::presets::read_to_enable(unit))
    {
        step = step.reads(read);
    }
    step
}

/// `step`, laying ZFS's device root's alone where nothing but root opens
/// it ([`ZfsDevice::RootsAlone`]): the input that says so, and the rule it
/// writes.
fn with_the_device(step: Step, config: &Config) -> Step {
    if config.zfs_device() == Some(ZfsDevice::RootsAlone) {
        step.with(ZFS_DEVICE_INPUT, "root".to_owned())
            .writes(Place::path(ZFS_DEVICE_RULE))
    } else {
        step
    }
}

/// `step` with the barrier its pools' creation and import wait for: the
/// vault's seal closed before any pool is read, where the vault opens at
/// boot and is kept on a pool -- where the keyring's step writes the
/// barrier (roadmap M4.60).
fn with_the_barrier(step: Step, config: &Config) -> Step {
    if config.device_vault_pool().is_some() {
        step.with(BARRIER, atomos_config::schema::vault::BARRIER_UNIT)
    } else {
        step
    }
}

/// The early key's unit and the datasets it loads, where a pool's key is
/// loaded early.
fn with_the_early_key(step: Step, config: &Config) -> Step {
    let Some(pool) = config.early_key_pool() else {
        return step;
    };
    step.with(
        format!("{EARLY}{}", pool.name.value),
        config.early_datasets().join(" "),
    )
    .writes(Place::path(format!(
        "{}/{EARLY_KEY_UNIT}",
        systemd::DIRECTORY
    )))
    .writes(systemd::rights_beside(EARLY_KEY_UNIT))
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
    for directory in [KernelDirectory::ModulesLoad, KernelDirectory::Modprobe] {
        step = step.writes(Place::path(directory.file(ZFS_SETTINGS)));
    }
    step = step.writes(Place::path(atomos_pools_model::arc::SHARE));
    step = with_the_device(step, config);
    step = with_the_daemons(step);
    for pool in &config.pools {
        step = with_pool(step, config, pool);
    }
    step = with_the_barrier(step, config);
    if let Some(pool) = config
        .device_vault_pool()
        .filter(|pool| !pool.is_encrypted())
    {
        step = step.with(
            format!("{KEPT}{}", pool.name.value),
            dataset(&pool.name.value, DEVICE_VAULT_DATASET),
        );
    }
    step = with_the_device_vault(with_the_received_tree(step, config), config);
    step = with_the_early_key(step, config);
    step = with_room(step, config, first);
    // What an early key that does not load does, as a failed check does on
    // this machine (Q-499).
    step = systemd::Failed::carried(step, config);
    for one in &datasets {
        step = systemd::written_by_a_mount(&one.path)
            .into_iter()
            .flatten()
            .fold(step, Step::writes);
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
    step = asking(step, config);
    Some(with_mounts(step, &datasets))
}

/// `step`, with how each of `datasets` is mounted: its pool, its name,
/// whether it runs no program, its key, whose files it holds, and why it
/// is there.
fn with_mounts(mut step: Step, datasets: &[MountedDataset<'_>]) -> Step {
    for one in datasets {
        step = step.with(
            format!("{MOUNT}{}", one.path),
            format!(
                "{}\n{}\n{}\n{}\n{}\n{}",
                one.pool.name.value,
                one.name,
                u8::from(one.noexec),
                one.encrypted.map_or(PLAIN, Key::word),
                if one.people_s { FILES } else { PROGRAMS },
                one.because
            ),
        );
    }
    step
}

/// `step`, with each unit that keeps a place on a dataset a key opens on a
/// machine of `config` asking whether it is mounted, by the unit module's
/// rule (Q-499; [`systemd::on_its_dataset`]).
fn asking(step: Step, config: &Config) -> Step {
    systemd::asking_places(config)
        .into_iter()
        .fold(step, |step, place| {
            let step = step.with(format!("{ASKING}{}", place.path), "");
            systemd::asking_written(place)
                .into_iter()
                .fold(step, Step::writes)
        })
}

/// Each unit `step` names, that keeps a place on a dataset a key opens,
/// asking whether it is mounted ([`asking`]).
fn asked(step: &Step, image: &mut Rootfs) -> Result<(), Error> {
    for path in step
        .inputs
        .keys()
        .filter_map(|key| key.strip_prefix(ASKING))
    {
        let place = atomos_config::state::PLACES
            .iter()
            .find(|place| place.path == path)
            .ok_or_else(|| unplanned(&format!("a state place at {path}")))?;
        systemd::on_its_dataset(image, place)?;
    }
    Ok(())
}

/// `step`, with what it writes for `pool` of `config`, and how the pool is
/// said: its creation, its import, what looks after it, and its key's unit
/// where it has one ([`Config::pool_key_unit`]) -- the share its headroom
/// keeps where it is written ([`atomos_pools_model::headroom::Share`]), and
/// the `failmode` its role ([`Config::role`]) creates it with
/// ([`Role::failmode`](atomos_config::schema::storage::role::Role::failmode)).
fn with_pool(mut step: Step, config: &Config, pool: &Pool) -> Step {
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    let name = &pool.name.value;
    let (role, key) = (config.role(pool), config.pool_key_unit(name));
    let (import, create) = (import_unit(name), create_unit(name));
    let share = pool.headroom().map_or(Share::Standard, Share::Written);
    step = step
        .with(
            format!("{POOL}{name}"),
            format!(
                "{} {} {} {} {} {}",
                if pool.is_encrypted() {
                    "encrypted"
                } else {
                    "plain"
                },
                pool.disks.value,
                pool.layout().survives(),
                carried(pool.is_external()),
                share.word(),
                role.failmode(),
            ),
        )
        .writes(unit(&format!("local-fs.target.wants/{import}")))
        .writes(unit(&import))
        .writes(systemd::rights_beside(&import))
        .writes(unit(&format!("local-fs.target.wants/{create}")))
        .writes(unit(&create))
        .writes(systemd::rights_beside(&create))
        .writes(unit(&lost_unit(name)))
        .writes(systemd::rights_beside(&lost_unit(name)))
        .writes(unit(&format!(
            "multi-user.target.wants/{}",
            lost_unit(name)
        )));
    for upkeep in Upkeep::LOOKED_AFTER {
        let service = upkeep.program(name);
        step = step
            .writes(unit(&format!("{service}.service")))
            .writes(systemd::profile_beside(&service))
            .writes(systemd::rights_beside(&service))
            .writes(unit(&format!("{service}.timer")))
            .writes(unit(&format!("timers.target.wants/{service}.timer")));
    }
    if pool.is_encrypted() {
        step = step.writes(Place::path(format!("{CREDENTIAL_TABLES}/{ID}")));
    }
    if let Some(key) = key {
        step = step
            .writes(unit(&key))
            .writes(systemd::rights_beside(&key))
            .with(format!("{KEY_UNIT}{name}"), key);
    }
    step
}

/// `step`, with the room the state pool keeps for the journal's and the
/// device vault's datasets (Q-287), `first` the pool they are on, and the
/// unit that keeps it.
fn with_room(step: Step, config: &Config, first: &Pool) -> Step {
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    let reserving = Upkeep::Reserve.unit(&first.name.value);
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
        .with(
            format!("{JOURNALS}{}", first.name.value),
            config.journals().to_string(),
        )
        .with(
            format!("{RECORDED}{}", first.name.value),
            if config.diagnostics.is_some() {
                linked::RECORD
            } else {
                linked::NO_RECORD
            },
        )
        .writes(unit(&reserving))
        .writes(systemd::profile_beside(&reserving))
        .writes(systemd::rights_beside(&reserving))
        .writes(unit(&format!("local-fs.target.wants/{reserving}")))
}

/// The step that makes the places of each person's home their session's
/// programs see ([`SESSION_PLACES`]): the session's parts' for each desktop
/// person, the sound stack's for each person it runs for -- each place and
/// each directory of its base's path, the person's, the inputs sorted by
/// path, a directory before what is below it -- and each person's unit that
/// makes them ([`places_made`]).
fn places(config: &Config) -> Option<Step> {
    let session: Vec<(String, &[atomos_programs::HomePlace])> =
        config.desktop.as_ref().map_or_else(Vec::new, |desktop| {
            desktop
                .value
                .users
                .iter()
                .flat_map(|person| {
                    atomos_programs::SESSION_HOME_PLACES
                        .into_iter()
                        .map(|places| (person.value.clone(), places))
                })
                .collect()
        });
    let sound: Vec<(String, &[atomos_programs::HomePlace])> =
        atomos_config::media::sound_persons(config)
            .into_iter()
            .map(|(person, _)| (person, &atomos_programs::SOUND_HOME_PLACES[..]))
            .collect();
    let seen: Vec<(String, &[atomos_programs::HomePlace])> =
        session.into_iter().chain(sound).collect();
    if seen.is_empty() {
        return None;
    }
    let step = Step::new(
        ID,
        "Make the places of each person's home their session sees",
        crate::limits::WRITES,
    )
    .reads_nothing()
    .writes(Place::path(SESSION_PLACES));
    // The line that brought the places: the desktop's persons, or, without
    // a desktop, the sound card the sound stack runs for each person with.
    let mut step = if let Some(desktop) = &config.desktop {
        step.declared("desktop.users", at(desktop))
    } else {
        let brought = atomos_config::media::sound(config)?;
        step.declared(brought.field(), brought.at())
    };
    let mut persons: Vec<&str> = Vec::new();
    for (person, _) in &seen {
        if !persons.contains(&person.as_str()) {
            persons.push(person);
        }
    }
    for person in persons {
        for written in systemd::written_by(&places_made(person)) {
            step = step.writes(written);
        }
        // Enabled at boot: what the preset enables it by.
        for read in systemd::presets::read_to_enable(&places_unit(person)) {
            step = step.reads(read);
        }
    }
    for (person, places) in &seen {
        let home = home_of(person);
        for place in *places {
            for path in place.made(&home) {
                step = step.with(format!("{PLACE}{path}"), person.clone());
            }
        }
    }
    // Each person's unit made only where a key that opens the home has
    // opened it (Q-499).
    Some(systemd::Keyed::carried(step, config))
}

/// Write the rules of [`SESSION_PLACES`] -- each place a directory of its
/// person's, `0700`, its mode given only as it is made, its owner and group
/// the person's unit's own, which makes it as the person -- and each
/// person's unit that applies them ([`places_made`]). No owner or group is
/// named: a name would have `systemd-tmpfiles` ask the name service, whose
/// C library first opens a unix socket to `nscd`, a family the unit may not
/// open -- four refusals of its filter on a desktop boot, which fail
/// `hardening:nothing_refused` (measured 2026-12-30: `-` and numeric ids
/// ask nothing).
fn make_the_places(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let mut rules = String::new();
    let mut persons: Vec<&str> = Vec::new();
    let places = step
        .inputs
        .iter()
        .filter_map(|(key, person)| key.strip_prefix(PLACE).map(|path| (path, person)));
    for (path, person) in places {
        let _ = writeln!(rules, "d {path} :0700 - - -");
        if !persons.contains(&person.as_str()) {
            persons.push(person);
        }
    }
    let keyed = systemd::Keyed::declared(step)?;
    for person in persons {
        let mut made = places_made(person);
        made.keyed = keyed.clone();
        systemd::install(build.image, ID, &made)?;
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

/// The unit that makes the places of `person`'s home their session sees
/// (D-20261226-1659, the person's places made by the person): `person`'s
/// own, holding no right, writing in that home alone, applying the lines of
/// [`SESSION_PLACES`] below it once its filesystem is mounted -- a home a
/// dataset holds among them -- and before any unit that binds
/// one of them ([`places_unit`]), which want it. A place there already is
/// kept as the person left it; a home that is not the person's fails it,
/// saying so in the journal, and nothing is re-owned. Once a start, at
/// boot.
fn places_made(person: &str) -> Service {
    let home = home_of(person);
    let unit = places_unit(person);
    let prefix = format!("--prefix={home}");
    let mut program = ProgramManifest::new(
        unit.trim_end_matches(".service"),
        format!("Make the places of {person}'s home their session sees, as {person}"),
    )
    .running(&[TMPFILES, "--create", &prefix, SESSION_PLACES])
    .excepted(Exception::OwnHome);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Fixed(person.to_owned());
    program.limits.time = Some(PLACES_LIMIT.to_owned());
    let mut service = Service::declared(program).at_boot(
        Stage::MultiUser,
        "the places the session's parts bind are made, as their person, before the parts start",
    );
    service.mounts = vec![home];
    service
}

/// The step that writes the rules of each person's home a pool's dataset
/// holds ([`HOMES_MADE`]): a home below a dataset's top made where the start
/// finds it not there yet ([`Config::homes_below`]), and a dataset's top
/// that is the home given to its person at every start
/// ([`Config::dataset_homes`]). No program runs.
fn homes(config: &Config) -> Option<Step> {
    let below = config.homes_below();
    let datasets = config.dataset_homes();
    let first = below.first().or(datasets.first())?;
    let mut step = Step::new(
        ID,
        "Make each person's home below a dataset's top, and give a dataset at a home to its \
         person",
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("users.name", at(&first.name))
    .writes(Place::path(HOMES_MADE));
    for (prefix, person) in below
        .into_iter()
        .map(|person| (HELD, person))
        .chain(datasets.into_iter().map(|person| (GIVEN, person)))
    {
        let name = &person.name.value;
        let owner = Owner::person(name);
        step = step.with(
            format!("{prefix}{}", home_of(name)),
            format!("{} {} {:o}", owner.user, owner.group, owner.mode),
        );
    }
    Some(step)
}

/// Write the rules of [`HOMES_MADE`]: each home below a dataset's top
/// made its person's where it is not there, and left as it is found where
/// it is; each dataset's top that is a home given to its person.
fn make_the_homes(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    owned(
        step,
        &[(HELD, Setting::OnCreation), (GIVEN, Setting::Always)],
        build.image,
        RepairDebt::DatasetHomesGiven,
        "each person's home below a dataset's top made the person's where it is not there yet, \
         and each dataset at a home given to its person (users, pools.datasets)",
    )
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
    /// Whether it holds people's files, not programs' data: made with its
    /// names in form D ([`atomos_pools_model::datasets::made_with`]).
    people_s: bool,
    /// Why.
    because: &'a str,
}

/// What a dataset to mount holds, as the step carries it: people's files.
const FILES: &str = "files";

/// What a dataset to mount holds, as the step carries it: programs' data.
const PROGRAMS: &str = "programs";

/// The datasets the step carries, or what is wrong with one.
fn mounted(step: &Step) -> Result<Vec<Mounted<'_>>, Error> {
    step.inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(MOUNT)?, value)))
        .map(|(path, value)| {
            let parts: Vec<&str> = value.splitn(6, '\n').collect();
            match parts[..] {
                [
                    pool,
                    name,
                    noexec @ ("0" | "1"),
                    key,
                    holds @ (FILES | PROGRAMS),
                    because,
                ] => {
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
                        people_s: holds == FILES,
                        because,
                    })
                }
                _ => Err(unplanned(&format!("the mount at {path} says {value:?}"))),
            }
        })
        .collect()
}

/// The word an act of the pool `pool` names the dataset `one` by: marked
/// where it holds people's files ([`atomos_pools_model::datasets::Named`]).
fn named(pool: &str, one: &Mounted<'_>) -> String {
    atomos_pools_model::datasets::Named {
        name: dataset(pool, one.name),
        people_s: one.people_s,
    }
    .word()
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
    /// The share of it its headroom keeps.
    headroom: Share,
    /// What it does where every copy of a write is gone, by its role.
    failmode: &'a str,
    /// The unit that loads its own key, where it has one
    /// ([`Config::pool_key_unit`]).
    key: Option<&'a str>,
}

/// The disks a pool's members may be on, as the input and `atomos-pools`
/// say it (Q-370): `external`, any, or `internal`, the machine's own alone.
fn carried(external: bool) -> &'static str {
    if external { "external" } else { "internal" }
}

/// The pools the step carries, or what is wrong with one -- or with a key's
/// unit said of a pool it does not carry.
fn declared(step: &Step) -> Result<Vec<Declared<'_>>, Error> {
    if let Some((stray, _)) = step.inputs.iter().find(|(key, _)| {
        key.strip_prefix(KEY_UNIT)
            .is_some_and(|name| !step.inputs.contains_key(&format!("{POOL}{name}")))
    }) {
        return Err(unplanned(&format!(
            "{stray:?}, a key's unit of a pool the step does not carry"
        )));
    }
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
                    share,
                    failmode @ ("wait" | "continue"),
                ] if disks.parse::<u32>().is_ok() && survives.parse::<u8>().is_ok() => {
                    let encrypted = kind == "encrypted";
                    let key = step.inputs.get(&format!("{KEY_UNIT}{name}"));
                    if let Some(key) = key.filter(|key| !encrypted || **key != key_unit(name)) {
                        return Err(unplanned(&format!(
                            "the pool {name} said as {value:?}, its key's unit as {key:?}"
                        )));
                    }
                    Ok(Declared {
                        name,
                        encrypted,
                        disks,
                        survives,
                        external: on == "external",
                        headroom: Share::of(share).ok_or_else(|| {
                            unplanned(&format!("the pool {name}'s headroom said as {share:?}"))
                        })?,
                        failmode,
                        key: key.map(String::as_str),
                    })
                }
                _ => Err(unplanned(&format!("the pool {name} said as {value:?}"))),
            }
        })
        .collect()
}

/// Each of `datasets` mounted at boot, once its pool, one of `pools`, is
/// imported and its key loaded -- the pool's own, by the unit `pools` says,
/// or the early key (Q-399).
fn each_mounted(
    image: &mut Rootfs,
    pools: &[Declared<'_>],
    datasets: &[Mounted<'_>],
) -> Result<(), Error> {
    for one in datasets {
        let mut needs = vec![import_unit(one.pool)];
        let key = match one.encrypted {
            Some(Key::Pool) => Some(
                pools
                    .iter()
                    .find(|declared| declared.name == one.pool)
                    .and_then(|declared| declared.key)
                    .ok_or_else(|| {
                        unplanned(&format!(
                            "the dataset at {} of the pool {}'s own key, which has no unit that loads it",
                            one.path, one.pool
                        ))
                    })?
                    .to_owned(),
            ),
            Some(Key::Early) => Some(EARLY_KEY_UNIT.to_owned()),
            None => None,
        };
        needs.extend(key.clone());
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
                started: key.as_deref().map(started),
                held: held(&dataset(one.pool, one.name)),
                because: one.because.to_owned(),
            },
        )?;
    }
    Ok(())
}

/// What the import of the pool `declared` is told: what has no key of its
/// own, which it makes where it is not there yet; and, on an encrypted pool,
/// every dataset the image names -- the declared, the places', the early
/// key's -- which it proves the pool against before anything of it is
/// mounted (attack-r20-2), in order and once each. A hub's tree, `apart`,
/// is among the first, below a container the proof passes over.
fn imported_lists(
    step: &Step,
    (datasets, apart): (&[Mounted<'_>], &[String]),
    declared: &Declared<'_>,
) -> (Vec<String>, Vec<String>) {
    let pool = declared.name;
    // Each marked where it holds people's files, which the act makes with
    // names in form D.
    let plain = datasets
        .iter()
        .filter(|one| one.pool == pool && one.encrypted.is_none())
        .map(|one| named(pool, one))
        .chain(step.inputs.get(&format!("{KEPT}{pool}")).cloned())
        .chain(apart.iter().cloned())
        .collect();
    if !declared.encrypted {
        return (plain, Vec::new());
    }
    let mut named: Vec<String> = datasets
        .iter()
        .filter(|one| one.pool == pool)
        .map(|one| dataset(pool, one.name))
        .chain(
            step.inputs
                .get(&format!("{EARLY}{pool}"))
                .into_iter()
                .flat_map(|early| early.split(' ').map(str::to_owned)),
        )
        .collect();
    named.sort();
    named.dedup();
    (plain, named)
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
    let failed = systemd::Failed::declared(step)?;
    asked(step, build.image)?;
    loaded(build.image, share)?;
    arc_limited(build.image, &pools)?;
    hostid_given(build.image, &pools)?;
    if step.inputs.contains_key(ZFS_DEVICE_INPUT) {
        root_s_alone(build.image)?;
    }

    let mut table = String::from(
        "# Generated by atomos. Do not edit.\n\
         # Each encrypted pool's key, derived from the vault, given to the unit\n\
         # that loads it (decision 0054).\n",
    );
    let barrier = step.inputs.get(BARRIER).map(String::as_str);
    for declared in &pools {
        let pool = declared.name;
        created(build.image, declared, barrier, &planned(step, pool))?;
        let apart = received_tree(step, pool);
        let (plain, proven) = imported_lists(step, (&datasets, &apart), declared);
        imported(build.image, declared, (&plain, &apart, &proven), barrier)?;
        // After every act of the pool that gives it datasets.
        let mut acts = vec![import_unit(pool)];
        if let Some(unit) = declared.key {
            own_key_loaded(build.image, step, (pool, unit, failed), &datasets)?;
            let _ = writeln!(table, "pool\t{unit}\t{KEY}\t{pool}");
            acts.push(unit.to_owned());
        }
        looked_after(build.image, pool)?;
        if step.inputs.contains_key(&format!("{EARLY}{pool}")) {
            acts.push(EARLY_KEY_UNIT.to_owned());
        }
        lost_said(build.image, pool, acts)?;
    }
    for (key, value) in &step.inputs {
        if let Some(pool) = key.strip_prefix(EARLY) {
            early_loaded(build.image, (pool, value), failed)?;
        } else if let Some(pool) = key.strip_prefix(RESERVE) {
            reserving_as_said(build.image, step, pool, value)?;
        }
    }
    each_mounted(build.image, &pools, &datasets)?;
    step.inputs
        .get(DEVICE_VAULT)
        .map_or(Ok(()), |kept| device_vault_mounted(build.image, kept))?;
    owned(
        step,
        &[(OWNED, Setting::Always)],
        build.image,
        RepairDebt::StatePlacesOwned,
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

/// The pool's own key loaded by `unit`, the unit the step gives it
/// ([`Declared::key`]), into each of `datasets` of the pool keyed with it:
/// refused where the pool holds none, as no step the planner makes says.
fn own_key_loaded(
    image: &mut Rootfs,
    step: &Step,
    (pool, unit, failed): (&str, &str, systemd::Failed),
    datasets: &[Mounted<'_>],
) -> Result<(), Error> {
    let keyed: Vec<String> = datasets
        .iter()
        .filter(|one| one.pool == pool && one.encrypted == Some(Key::Pool))
        .map(|one| named(pool, one))
        .collect();
    if keyed.is_empty() {
        return Err(unplanned(&format!(
            "the pool {pool}'s key's unit {unit}, with no dataset of its key"
        )));
    }
    key_loaded(
        image,
        &Loading {
            unit,
            pool,
            what: format!("Load the pool {pool}'s key"),
            datasets: &keyed,
            early: false,
            beside_the_early: step.inputs.contains_key(&format!("{EARLY}{pool}")),
            failed,
        },
    )
}

/// ZFS's device root's alone, `0600 root:root` (attack-r35-1, roadmap
/// M19.76): atomos's own rule of `udev`, [`ZFS_DEVICE_RULE`], read after
/// OpenZFS's, which opens it to everybody -- so that no account but root
/// asks the kernel anything of a pool, and a delegation stored on a dataset,
/// which whoever holds the disk sets without its key, is nobody's to use.
/// Every unit of this module's that opens it runs as root
/// ([`Root::Storage`], [`Root::PoolUpkeep`]); the claim
/// `storage:zfs_device` asks it at every start.
fn root_s_alone(image: &mut Rootfs) -> Result<(), Error> {
    systemfile::install(
        image,
        &SystemFile {
            path: ZFS_DEVICE_RULE.to_owned(),
            contents: ZFS_DEVICE_RULE_TEXT.to_owned(),
            because: "ZFS's device root's alone (storage, attack-r35-1)".to_owned(),
        },
    )
}

/// What the creation of the pool `pool` plans in its record: the device
/// vault, where `step` keeps it on that pool (decision 0033 as amended
/// 2026-12-27), and nothing else.
fn planned(step: &Step, pool: &str) -> Vec<String> {
    step.inputs
        .get(DEVICE_VAULT)
        .and_then(|kept| kept.split_once(' '))
        .filter(|(kept_on, _)| *kept_on == pool)
        .map(|_| things::key(&dataset(pool, DEVICE_VAULT_DATASET), things::VAULT))
        .into_iter()
        .collect()
}

/// The rules of the repair `debt`'s file, [`OWNERS`] or [`HOMES_MADE`]:
/// each place the step says is owned under one of the inputs' `prefixes`
/// -- [`OWNED`], or [`HELD`] and [`GIVEN`] -- a directory of its owner,
/// group and mode, as `tmpfiles.d(5)` reads `d`: made where it is not
/// there, and given them where it is, or, where its prefix's setting is
/// [`Setting::OnCreation`], given them only as it is made and left as it is
/// found where it is there -- or nothing where the step says none.
fn owned(
    step: &Step,
    prefixes: &[(&str, Setting)],
    image: &mut Rootfs,
    debt: RepairDebt,
    because: &str,
) -> Result<(), Error> {
    let mut file = tmpfiles::File::owed(debt, because)?;
    for (key, value) in &step.inputs {
        let Some((path, setting)) = prefixes
            .iter()
            .find_map(|(prefix, setting)| Some((key.strip_prefix(prefix)?, *setting)))
        else {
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
        file.owed_directory(path, setting, (mode, user, group))?;
    }
    if file.is_empty() {
        return Ok(());
    }
    tmpfiles::install(image, &file)
}

/// The credential a pool's key is given to its unit under.
const KEY: &str = "key";

/// ZFS loaded as the machine starts, its block cloning and its Direct I/O
/// off from its load ([`ZFS_SETTINGS`]), and its ARC held to `share` per
/// cent of the memory the machine has: worked out on the machine at every
/// start, as the image cannot know the memory, by the ARC's unit
/// ([`arc_limited`]) of the share the image carries
/// ([`atomos_pools_model::arc::SHARE`]).
fn loaded(image: &mut Rootfs, share: u8) -> Result<(), Error> {
    let settings = [
        systemfile::loaded(ID, "zfs")?,
        systemfile::options(ID, "zfs", &ZFS_OPTIONS.join(" "))?,
    ];
    systemfile::install_kernel(
        image,
        ID,
        (ResourceKind::KernelModule, ZFS_SETTINGS),
        "ZFS, loaded as the machine starts, before any pool is imported (decision 0054), its \
         block cloning off until an OpenZFS release atomos ships mends its issue 19739 (Q-510, \
         as amended on 2026-12-24), its Direct I/O off until one mends its issue 20459 \
         (D-20261230-0913), and no set-ID file honoured in a snapshot it mounts itself \
         (decision 0325, as amended on 2026-12-30)",
        &settings,
    )?;
    systemfile::install(
        image,
        &SystemFile {
            path: atomos_pools_model::arc::SHARE.to_owned(),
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
/// OpenZFS's own most. Root's ([`Root::KernelParameters`]): the parameter is a file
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
    program.user = User::Root(Root::KernelParameters);
    // `-`: where ZFS did not load, the program runs and says so, rather
    // than the unit failing before it as it sets up what it may write.
    program.writable = vec![format!("-{ARC_PARAMETER}")];
    program.reason(
        ARC_PARAMETER,
        "it sets ZFS's ARC to its share of the machine's memory there",
    );
    program.limits.time = Some(ARC_LIMIT.to_owned());
    // Its profile's trace is whole -- the share it reads -- and it writes
    // the one parameter its unit lets it (roadmap M4.9).
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the ARC is held to its share before any pool is read",
    );
    service.ordering = systemd::Ordering::Early;
    service.after = vec!["systemd-modules-load.service".to_owned()];
    service.before = pools
        .iter()
        .flat_map(|declared| [create_unit(declared.name), import_unit(declared.name)])
        .collect();
    systemd::install(image, ID, &service)
}

/// The machine's host ID written at every start by a unit of its own,
/// [`HOSTID_UNIT`]: `atomos-pools hostid`, which makes it of the machine ID
/// in `/etc/machine-id` and writes it to [`HOSTID_FILE`], which OpenZFS's
/// module and its programs read -- before any of `pools` is created or
/// imported, so that each is created or imported under it (decision 0054).
/// The image lays the file empty, no host ID, so that the unit may write
/// that file alone of `/etc`: a path it is granted has to be there. Root's
/// ([`Root::KernelParameters`]): the file is root's, which asks no
/// capability. Its failure needs no import ordered to fail with it: without
/// a host ID, OpenZFS imports no pool another host ID had last, and
/// `atomos-pools` creates none, each said. A unit that came after the rule
/// that a new unit brings its own profile (D-20261230-0038-3): enforced,
/// its trace the machine ID it reads.
fn hostid_given(image: &mut Rootfs, pools: &[Declared<'_>]) -> Result<(), Error> {
    // Not through `systemfile`, as `identity`'s empty machine ID is not: its
    // files end in a newline, and one byte is a host ID of 0x0a to OpenZFS's
    // programs, which read what there is of four. This is no file that
    // describes the system; it is the absence of a host ID.
    image
        .write(HOSTID_FILE, b"", 0o644)
        .map_err(|error| Error::tree(ID, "the host ID's empty file", error))?;
    let mut program = ProgramManifest::new(
        HOSTID_UNIT.trim_end_matches(".service"),
        "Write the machine's host ID for ZFS",
    )
    .running(&[CHECKER, atomos_pools_model::HOSTID]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::KernelParameters);
    program.writable = vec![HOSTID_FILE.to_owned()];
    program.limits.time = Some(HOSTID_LIMIT.to_owned());
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the host ID is written before any pool is created or imported",
    );
    service.ordering = systemd::Ordering::Early;
    service.before = pools
        .iter()
        .flat_map(|declared| [create_unit(declared.name), import_unit(declared.name)])
        .collect();
    systemd::install(image, ID, &service)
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
/// service ([`systemd::Ordering::Early`]): `atomos-pools` holds the stop off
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
fn created(
    image: &mut Rootfs,
    declared: &Declared<'_>,
    barrier: Option<&str>,
    planned: &[String],
) -> Result<(), Error> {
    let pool = declared.name;
    let start = create(declared, planned);
    let mut program = ProgramManifest::new(
        create_unit(pool).trim_end_matches(".service"),
        format!("Create the pool {pool} at the machine's first start"),
    )
    .running(&start.iter().map(String::as_str).collect::<Vec<_>>());
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Storage);
    // `atomos-pools create` holds a stop off where its act may not end
    // (`acted::create::Held`): sent `SIGTERM`, never `SIGKILL` at once,
    // which would cut a clearing or a creation however the program holds it
    // -- but where Debian's systemd 257 took the program for none of its
    // children, it sends `SIGKILL` right after (roadmap M24.79): a cut the
    // next start finishes, the pool whole or made anew.
    program.stopped = Stopped::HeldOff;
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs, Device::Disks];
    // Where `atomos-init` mounted the ESP, which the unit must write: never
    // `-`, so that a machine where it is not there fails the unit at its
    // start, systemd saying the place, rather than run it without the right
    // and create a pool whose GUID it cannot keep.
    program.writable = vec![recorded_in().to_owned()];
    program.reason(
        recorded_in(),
        "it records there, on the ESP, the GUID of the pool it creates, which the machine keeps",
    );
    program.limits.time = Some(CREATE_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the pool is created at the first start, before its import, and never again",
    );
    service.ordering = systemd::Ordering::Early;
    // And unmounted only once the unit has ended, at a shutdown that comes
    // while it runs: the GUID it keeps is written whole or not at all.
    service.mounts = vec![recorded_in().to_owned()];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
    ];
    after_the_barrier(&mut service, barrier);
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

/// What creates the pool `declared`, its record planning each of `planned`
/// -- the device vault, on its pool (decision 0033 as amended 2026-12-27;
/// `atomos_pools_model::datasets::things`) --, the unit's one argument
/// vector: see [`created`] -- every pool's properties ([`POOL_PROPERTIES`])
/// and its role's `failmode`, each set once, there.
fn create(declared: &Declared<'_>, planned: &[String]) -> Vec<String> {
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
            .chain([&("failmode", declared.failmode)])
            .map(|(property, value)| format!("{property}={value}")),
    )
    .chain(planned.iter().cloned())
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
/// would not keep. Then, imported, the root's properties set again, and
/// each of `plain` -- the datasets of the pool that have no key -- given to
/// the pool as its record of its datasets says
/// (`atomos_pools_model::datasets`): made, never mounted, where the record
/// never had it -- a new pool, or a dataset a configuration added since --
/// or a start cut short its creation, those of `apart` -- a backup hub's
/// tree -- made apart, never mounted and written by a receive alone, as
/// they are made; said where the pool lost it, never
/// made again, empty (the owner's D-20261225-0413-3), its mount held
/// ([`holds`]) and nothing that keeps its state there started, while the
/// rest starts. Where the pool is encrypted, `named` -- every dataset the
/// image names on it -- proven before anything of it is mounted, whether
/// or not any key opens at this start: each its own encryption root, of
/// [`ENCRYPTION`] under a raw key, and no plain dataset of the pool but
/// its root and the containers atomos makes plain on it ([`containers`])
/// with what lies below them; where one is not, it is said at its name and
/// every one of
/// `named` held, nothing set back and nothing made
/// (`atomos_pools_model::datasets::proven`; attack-r20-2, the
/// coordinator's ruling R28-9 point 1). Run
/// as root ([`Root::Storage`]), so that each dataset's root is root's,
/// holding the right to administer alone, with `/dev/zfs` and the disks
/// alone of the devices: root owns every disk's node, and every file of the
/// ESP it reads.
fn imported(
    image: &mut Rootfs,
    declared: &Declared<'_>,
    (plain, apart, named): (&[String], &[String], &[String]),
    barrier: Option<&str>,
) -> Result<(), Error> {
    let pool = declared.name;
    let properties: Vec<String> = ROOT_PROPERTIES
        .iter()
        .map(|(property, value)| format!("{property}={value}"))
        .collect();
    let share = declared.headroom.word();
    let mut start = vec![CHECKER, "import", pool, carried(declared.external), &share];
    start.extend(properties.iter().map(String::as_str));
    let marked: Vec<String> = plain
        .iter()
        .map(|one| {
            if apart.contains(one) {
                format!("{one}{APART}")
            } else {
                one.clone()
            }
        })
        .collect();
    start.extend(marked.iter().map(String::as_str));
    let things = planned_with(pool, plain);
    start.extend(things.iter().map(String::as_str));
    let containers = containers(pool);
    if !named.is_empty() {
        start.extend([atomos_pools_model::acts::ENCRYPTED, ENCRYPTION]);
        start.extend(named.iter().map(String::as_str));
        start.push(atomos_pools_model::acts::BESIDE);
        start.extend(containers.iter().map(String::as_str));
    }
    let mut program = ProgramManifest::new(
        import_unit(pool).trim_end_matches(".service"),
        format!("Import the pool {pool}"),
    )
    .running(&start);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs, Device::Disks];
    program.limits.time = Some(IMPORT_LIMIT.to_owned());
    holds(&mut program);
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "the pool is imported before its datasets are mounted",
    );
    service.ordering = systemd::Ordering::Early;
    let create = create_unit(pool);
    service.requires = vec![create.clone()];
    // The GUID it imports by is read off the ESP.
    service.mounts = vec![recorded_in().to_owned()];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
        create,
    ];
    after_the_barrier(&mut service, barrier);
    // Nor imported there.
    service.conditions = vec![systemd::outside_setup()];
    systemd::install(image, ID, &service)
}

/// `service` -- a pool's creation or import, either of which reads its
/// disks -- required after `barrier`, where the machine's vault opens at
/// boot (roadmap M4.60): the barrier measures the phase that ends the moment
/// the vault's seal opens in, so that nothing a pool on the disks holds is
/// read while the seal can still be opened. Required, not only ordered: a
/// barrier that failed leaves the pool unread -- and stops the machine.
fn after_the_barrier(service: &mut Service, barrier: Option<&str>) {
    if let Some(barrier) = barrier {
        service.requires.push(barrier.to_owned());
        service.after.push(barrier.to_owned());
    }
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

/// [`reserving`] for the state pool `pool` as `step` says it: the room of
/// its datasets, `room` as its input is written, the journals the
/// journal's is reckoned for, whether the image raises detail, and whether
/// its datasets wait for the early key.
///
/// # Errors
///
/// [`Error::Unsupported`] where the step says any of them in another form
/// than its planner writes; any error of [`reserving`].
fn reserving_as_said(image: &mut Rootfs, step: &Step, pool: &str, room: &str) -> Result<(), Error> {
    let early = step.inputs.contains_key(&format!("{EARLY}{pool}"));
    let room = room_of(pool, room)?;
    let journals = step
        .inputs
        .get(&format!("{JOURNALS}{pool}"))
        .and_then(|journals| journals.parse::<u64>().ok())
        .ok_or_else(|| unplanned(&format!("the journals of {pool} said as no number")))?;
    let recorded = step
        .inputs
        .get(&format!("{RECORDED}{pool}"))
        .map(String::as_str)
        .filter(|word| linked::recorded(word).is_some())
        .ok_or_else(|| unplanned(&format!("whether {pool} keeps the record, unsaid")))?;
    reserving(image, pool, (&room, journals, recorded), early)
}

/// The diagnostic record's place in the journal's directory laid as a link
/// to its dataset where the image raises detail, and taken away where it
/// raises none, `recorded` the act's word (decision 0352, section 6;
/// [`atomos_pools_model::acts::linked`]) -- first, before the record's
/// journald opens it, which starts after this unit, on the journal's
/// dataset, which it is given to write beside nothing else -- and the room
/// the journal's, the device vault's and the services' kept
/// state's datasets keep on the state pool `pool`
/// (Q-287, decision 0094): set as each one's `reservation` at every boot,
/// once the pool is imported -- and where they are encrypted, `early`, once
/// the early key's unit made them -- by a unit of its own -- `room` the datasets
/// and their bytes, none for the journal's, which keeps what journald fills
/// at most of a filesystem the pool bounds and the room of its writes above
/// it for the machine's `journals`
/// ([`atomos_journal::room::reservation`]). The rest
/// of the pool filled, they still have theirs:
/// journald keeps writing, and the keyring keeps what it is handed. A
/// reservation the pool has no room for is said at the error level, and
/// the unit fails; nothing waits for it. As root ([`Root::PoolUpkeep`]),
/// with the right to administer, which `zfs set` asks for, and `/dev/zfs`
/// alone of the devices, which is root's alone ([`ZFS_DEVICE_RULE`]), under
/// its profile enforced ([`Upkeep::Reserve`]; roadmap M4.9).
fn reserving(
    image: &mut Rootfs,
    pool: &str,
    (room, journals, recorded): (&[(&str, Option<u64>)], u64, &str),
    early: bool,
) -> Result<(), Error> {
    let start = reserve(pool, room, journals, recorded);
    let start: Vec<&str> = start.iter().map(String::as_str).collect();
    let mut program = ProgramManifest::new(
        Upkeep::Reserve.program(pool),
        format!("Keep room on the pool {pool} for what atomos keeps on it"),
    )
    .running(&start);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Root(Root::PoolUpkeep);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.writable = vec![linked::JOURNALS.to_owned()];
    program.limits.time = Some(RESERVE_LIMIT.to_owned());
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::LocalFileSystems,
        "each kept dataset's room is set once its pool is imported",
    );
    service.ordering = systemd::Ordering::Early;
    let import = import_unit(pool);
    service.requires = vec![import.clone()];
    service.after = vec![import];
    // The record's place is in the journal's dataset, not on the layer
    // underneath.
    service.mounts = vec![linked::JOURNALS.to_owned()];
    // Nothing of a pool's in atomos Setup, where it is not imported.
    service.conditions = vec![systemd::outside_setup()];
    if early {
        service.requires.push(EARLY_KEY_UNIT.to_owned());
        service.after.push(EARLY_KEY_UNIT.to_owned());
    }
    systemd::install(image, ID, &service)
}

/// What lays the record's place and sets the reservations of
/// [`reserving`]: `atomos-pools reserve`, the machine's `journals` --
/// which the act reckons the journal's room for by the one function the
/// configuration's claim calls too ([`atomos_journal::room::reservation`])
/// -- whether the image raises detail, `recorded`, and each dataset and
/// its bytes or [`SIZED_BY_THE_POOL`].
fn reserve(pool: &str, room: &[(&str, Option<u64>)], journals: u64, recorded: &str) -> Vec<String> {
    let mut start = vec![
        CHECKER.to_owned(),
        "reserve".to_owned(),
        pool.to_owned(),
        journals.to_string(),
        recorded.to_owned(),
    ];
    for (one, size) in room {
        start.push((*one).to_owned());
        start.push(size.map_or_else(|| SIZED_BY_THE_POOL.to_owned(), |size| size.to_string()));
    }
    start
}

/// The early key's unit (Q-399), for the datasets of `pool` that `early`
/// names, apart by spaces: before the local filesystems, given the key by
/// the early unit, which derives the same one at every start -- the first
/// (Q-370) included, where the datasets are made with it.
fn early_loaded(
    image: &mut Rootfs,
    (pool, early): (&str, &str),
    failed: systemd::Failed,
) -> Result<(), Error> {
    let early: Vec<String> = early.split(' ').map(str::to_owned).collect();
    key_loaded(
        image,
        &Loading {
            unit: EARLY_KEY_UNIT,
            pool,
            what: format!("Load the pool {pool}'s early key"),
            datasets: &early,
            early: true,
            beside_the_early: false,
            failed,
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
    /// Whether it is the early key (Q-399): given by the early unit, and
    /// loaded before the local filesystems are mounted -- two of them need
    /// it -- rather than a key the keyring gives once the vault is open.
    early: bool,
    /// Whether the pool's early key is loaded too, by a unit of its own:
    /// this one runs after it, so that the two never write the pool's
    /// record of its datasets at once.
    beside_the_early: bool,
    /// What it does where it fails, as a failed check does on the machine:
    /// the early key's alone (Q-499).
    failed: systemd::Failed,
}

/// A key loaded into each of the `datasets` that does not have it yet:
/// given as a credential -- by the keyring, an encrypted pool's, or by the
/// early unit, the early key (Q-399) -- in memory of the unit's own that
/// systemd takes away as the unit ends, read by `atomos-pools` ([`load`]) into
/// memory it wipes, handed to ZFS's library from there, and written
/// nowhere. A oneshot, so that it does end. Where what gives it opened
/// nothing, it does not start, the datasets it opens stay unmounted --
/// their mounts skipped, conditioned on its [`started`] directory -- and
/// nothing else stops (Q-499): the early key's waits for the early unit
/// alone -- never for the vault, which needs the datasets it opens first --
/// and a key the vault derives for the vault opened, as every unit the
/// keyring gives a secret does. An early key given and not loaded fails as
/// the vault's gate does, a version on trial falling back, never a halt
/// (decision 0152 §7 as amended 2026-12-30).
///
/// Each dataset is given to the pool as the pool's record of its datasets
/// says (`atomos_pools_model::datasets`): one the record never had -- the
/// machine's first start, or one the configuration added since (Q-370) --
/// is made with that key, its own encryption root, never mounted -- as root
/// ([`Root::Storage`]), so that its root is root's; one the pool lost is
/// said, never made again, empty (the owner's D-20261225-0413-3), and its
/// mount held ([`holds`]), which fails no key and halts nothing. A start
/// cut short
/// after a dataset is made loads it at the next with the same key: the
/// vault's derive it, and so does the unlock key the early key comes from.
fn key_loaded(image: &mut Rootfs, loading: &Loading<'_>) -> Result<(), Error> {
    let start = load(loading);
    let start: Vec<&str> = start.iter().map(String::as_str).collect();
    let import = import_unit(loading.pool);
    let socket = if loading.early { EARLY_GIVE } else { GIVE };
    let mut program = ProgramManifest::new(
        loading.unit.trim_end_matches(".service"),
        loading.what.clone(),
    )
    .running(&start);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    // It makes a dataset where one is not there yet, whose root is root's.
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.credentials = vec![(KEY.to_owned(), socket.to_owned())];
    if loading.early {
        // An early key that does not load fails as the vault's gate does
        // (Q-499; decision 0152 §7 as amended 2026-12-30): a version on
        // trial falls back, one that ran well runs on without the datasets
        // it opens -- never a halt -- said on the console as one that does
        // not open is.
        program.failing = Failing::from(loading.failed);
        program.standard_error = Output::JournalAndConsole;
    }
    program.limits.time = Some(KEY_LIMIT.to_owned());
    holds(&mut program);
    // There, as systemd starts it, for the start: what its datasets' mounts
    // are conditioned on ([`started`]).
    program
        .directories
        .runtime
        .push(started(loading.unit).trim_start_matches("/run/").to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage);
    // Nothing of a pool's in atomos Setup, where it is not imported.
    service.conditions = vec![systemd::outside_setup()];
    service.requires = vec![import.clone()];
    service.after = vec![import];
    if loading.beside_the_early {
        service.after.push(EARLY_KEY_UNIT.to_owned());
    }
    if loading.early {
        // Wanted, never required: an early unit that fails leaves this one
        // skipped by its condition, not failed by the dependency -- which
        // would fail every mount and every service that keeps its state on
        // the early key's datasets with it, where they are to run on in
        // memory (Q-499).
        service.wants.push(EARLY_UNIT.to_owned());
        service.after.push(EARLY_UNIT.to_owned());
        // Not started where the early unit gives nothing: its socket is
        // there once it is ready, and never where the machine's measured
        // state kept the vault shut, for which it ends with the status
        // declared its success (Q-499).
        service
            .conditions
            .push(("ConditionPathExists".to_owned(), EARLY_GIVE.to_owned()));
    }
    service.ordering = if loading.early {
        systemd::Ordering::Early
    } else {
        systemd::Ordering::Default
    };
    systemd::install(image, ID, &service)
}

/// `program`, an act of a pool's that gives it datasets, given the
/// directory it lays the fact of each dataset it holds in ([`HELD_FACTS`]):
/// `/run`'s, which systemd makes
/// for it, and kept past it, as every such act of each pool shares it and
/// the readers read it after them -- each dataset's mount, which asserts
/// that its fact is not there, and the pool's unit that says what it lost.
fn holds(program: &mut ProgramManifest) {
    program.directories.runtime = vec![HELD_FACTS.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
}

/// The pool `pool`'s unit that says each dataset its acts found lost
/// (`atomos-pools lost`, [`atomos_pools_model::datasets::held::said`]):
/// as the journal's catalogue's `dataset-missing`, by its name, the pool and
/// the dataset named in its text -- by the stream, as a unit whose program
/// ends by itself says it (decision 0256 as amended 2026-12-26) -- what its
/// acts cannot say so, which run as root and reach no socket (§12b). A user of the moment, with local sockets
/// for the journal's and no device, once the import -- which it requires --
/// and every unit of the pool that loads a key -- `after` -- have laid
/// their facts; started with the machine's ordinary target, so that it
/// runs at every start, and never in atomos Setup. It fails only where the facts do not read, which it says.
fn lost_said(image: &mut Rootfs, pool: &str, after: Vec<String>) -> Result<(), Error> {
    let mut program = ProgramManifest::new(
        lost_unit(pool).trim_end_matches(".service"),
        format!("Say which datasets the pool {pool} lost"),
    )
    .running(&[CHECKER, "lost", pool]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.network = Network::Unix;
    program.leaves_nothing = Some("it reads the facts its pool's acts laid".to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Storage).at_boot(
        Stage::MultiUser,
        "what the pool lost is said at every start",
    );
    // Nothing of a pool's in atomos Setup, where it is not imported.
    service.conditions = vec![systemd::outside_setup()];
    // Never where the import did not run, which would leave no fact to say
    // and so no loss: nothing is said then but the import's failure.
    service.requires = vec![import_unit(pool)];
    service.after = after;
    systemd::install(image, ID, &service)
}

/// What loads the key of [`key_loaded`], or makes a dataset with it:
/// `atomos-pools key` for the pool's own key, which loads and makes nothing
/// while a restore order of the pool is begun, has moved a dataset aside and
/// is not carried out (`atomos_pools_model::restoring`) -- a restore systemd
/// counted done while it still ran leaves a pool half restored --, and
/// `atomos-pools early-key` for the early key, whose datasets no restore
/// puts back; the datasets, then the things made in them, each planned
/// with its dataset where the record never had it ([`planned_with`]), then
/// the containers atomos makes plain on the pool ([`containers`]).
fn load(loading: &Loading<'_>) -> Vec<String> {
    let verb = if loading.early { "early-key" } else { "key" };
    let mut start: Vec<String> = [CHECKER, verb, loading.pool, ENCRYPTION]
        .into_iter()
        .map(str::to_owned)
        .collect();
    start.extend(loading.datasets.iter().cloned());
    start.extend(planned_with(loading.pool, loading.datasets));
    start.push(atomos_pools_model::acts::BESIDE.to_owned());
    start.extend(containers(loading.pool));
    start
}

/// The containers atomos makes plain on the pool `pool`, as ZFS names them
/// (`atomos_config::schema::storage::CONTAINERS`): what its acts prove no
/// difference, with what lies below them.
fn containers(pool: &str) -> Vec<String> {
    atomos_config::schema::storage::CONTAINERS
        .iter()
        .map(|container| dataset(pool, container))
        .collect()
}

/// The things made in each of `datasets` of the pool `pool` -- each an
/// act's word, marked where it holds people's files -- that its record
/// plans with the dataset (the device vault's form, the
/// coordinator's rulings of 2026-12-29): etcd's data in k3s's dataset
/// (`atomos_pools_model::datasets::things::founding`), so that a member
/// that founded or joined its cluster tells a loss of them from a cluster
/// never founded (the owner's D-20261225-0413-3).
fn planned_with(pool: &str, datasets: &[String]) -> Vec<String> {
    let k3s = dataset(pool, CLUSTER_DATASET);
    datasets
        .iter()
        .map(|one| one.trim_start_matches(atomos_pools_model::datasets::PEOPLE_S))
        .filter(|one| *one == k3s)
        .map(|one| things::key(one, things::founding::ETCD))
        .collect()
}

/// How full a pool may get before it is said, in per cent: the fault of
/// the runtime catalogue's row of the quantity the room watch reads,
/// `pool-room-used`, nine tenths of the room its datasets may fill (Q-296;
/// roadmap M7.18; measurement 0203), the one place the number is written.
/// A bound between two whole per cent is taken at the lower, so that the
/// watch, which counts whole per cent, says a pool early rather than late.
fn full() -> i64 {
    atomos_catalogue::runtime::rows::POOL_ROOM_USED
        .fault
        .map_or(100, |bound| bound.at.hundredths())
}

/// A pool looked after: scrubbed every month and trimmed every week, its
/// devices' health checked and its room watched every day (Q-296) -- each a
/// service of atomos's own, `atomos-pools` and the act, as root
/// ([`Root::PoolUpkeep`]) with `/dev/zfs` alone of the devices, which is
/// root's alone ([`ZFS_DEVICE_RULE`]; attack-r35-1), started by a timer,
/// under its kind's profile enforced ([`Upkeep`]; roadmap M4.9): loaded at
/// every boot by the one loader, which the ARC's sizing unit, enforced
/// wherever a pool is, starts before any timer fires. A scrub and a trim
/// are ZFS's to run, in the kernel, with the right to administer, and each
/// service waits for its end; the two that look hold no capability.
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
///   filled on a running machine, 2026-12-22). From [`full`] per cent on it
///   is said at the warning level, the unit failing.
///
/// The two that look end by [`LOOK_LIMIT`], killed at once past it and
/// given up twenty seconds after at most where the kernel holds them
/// ([`Stopped::KilledWithinSeconds`]); a scrub and a trim take what the
/// pool's size takes.
fn looked_after(image: &mut Rootfs, pool: &str) -> Result<(), Error> {
    let full = full().to_string();
    for (upkeep, description, start, administers, calendar, spread, limit) in [
        (
            Upkeep::Scrub,
            format!("Scrub the pool {pool}"),
            vec![CHECKER, "scrub", pool],
            true,
            "monthly",
            "1d",
            None,
        ),
        (
            Upkeep::Trim,
            format!("Trim the pool {pool}'s disks"),
            vec![CHECKER, "trim", pool],
            true,
            // A week from the scrub's first, which reads every disk too.
            "Sun *-*-* 03:00:00",
            "1d",
            None,
        ),
        (
            Upkeep::DeviceErrors,
            format!("Check the health of the pool {pool}'s devices"),
            vec![CHECKER, "health", pool],
            false,
            "daily",
            "1h",
            Some(LOOK_LIMIT),
        ),
        (
            Upkeep::Room,
            format!("Check how full the pool {pool} is"),
            vec![CHECKER, "room", pool, &full],
            false,
            "daily",
            "1h",
            Some(LOOK_LIMIT),
        ),
    ] {
        let mut program =
            ProgramManifest::new(upkeep.program(pool), description.clone()).running(&start);
        if let Some(limit) = limit {
            program.limits.time = Some(format!("{}s", limit.as_secs()));
            program.stopped = Stopped::KilledWithinSeconds;
        }
        program.kind = Kind::Oneshot;
        program.restart = Restart::Never;
        program.user = User::Root(Root::PoolUpkeep);
        if administers {
            program.capabilities = vec![Capability::Administer];
        }
        program.devices = vec![Device::Zfs];
        program.apparmor = Enforcement::Enforced;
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
            layer: None,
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
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )?;
    systemd::harden(
        image,
        &Daemon {
            unit: ZED,
            layer: Layer::Storage,
            because: &[
                "zed reads the events of the pools from ZFS and runs a script for each, which",
                "says it in the journal. It keeps CAP_SYS_ADMIN, which reading the events takes;",
                "it opens /dev/zfs and the disks, which a script that replaces one acts on,",
                "and listens on netlink to udev for a disk that comes or goes.",
            ],
            families: &[AddressFamily::Unix, AddressFamily::Netlink],
            capabilities: &[Capability::Administer],
            user: DaemonUser::Root(Root::PoolEvents),
            writes: &[],
            runtime: Some(ZED_RUNTIME),
            alone: atomos_program_manifest::Alone {
                runtime: false,
                state: false,
                withheld: false,
            },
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
    use atomos_journal::room::TESTED_JOURNALS;

    /// Verifies: REQ-ZFS-11, REQ-OBSERVE-390. Technique: example of the
    /// catalogue's row of a pool's room. Oracle: specification -- Q-296's
    /// nine tenths, of the room the root dataset says (measurement 0203):
    /// the fault of the row `pool-room-used`, in whole per cent, and the
    /// row naming this crate as its reader.
    #[test]
    fn the_room_watch_s_bound_is_the_fault_of_its_own_row() {
        let rows = |name| atomos_catalogue::runtime::rows::row(name).expect("a row");
        let fault = |name| rows(name).fault.map(|bound| bound.at.hundredths());
        assert_eq!(super::full(), 90);
        assert_eq!(Some(super::full()), fault("pool-room-used"));
        assert_eq!(
            rows("pool-room-used"),
            &atomos_catalogue::runtime::rows::POOL_ROOM_USED
        );
        // The row names this crate as its reader, which the catalogue's
        // page of the table says (REQ-OBSERVE-390).
        assert!(
            rows("pool-room-used")
                .readers
                .iter()
                .any(|reader| reader.name == env!("CARGO_PKG_NAME"))
        );
    }

    /// Whether the room watch fails on a root dataset of `used` and
    /// `available` in a pool that keeps `headroom` free, and what
    /// `atomos status`'s check of a pool's room judges of the same room
    /// beside that headroom.
    fn watched_and_judged(
        used: u64,
        available: u64,
        headroom: u64,
    ) -> (bool, atomos_catalogue::status::Verdict) {
        let room = atomos_zfs_model::state::Room { used, available };
        let watched = atomos_pools_model::acts::upkeep::watched(
            "data",
            (room, headroom),
            super::full().unsigned_abs(),
        );
        let beside = room.beside(headroom);
        let judged = atomos_catalogue::runtime::evaluate::pool_room(
            "data",
            Some((beside.used, beside.available)),
        );
        (watched.failed(), judged.verdict)
    }

    /// Verifies: REQ-ZFS-11, REQ-OBSERVE-389. Technique: boundary value
    /// analysis. Oracle: specification -- a pool of no room fails the
    /// watch and is unknown to the check; nine tenths fails it and is a
    /// fault, a byte below does not and is a warning.
    #[test]
    fn the_room_watch_and_the_status_agree_at_a_room_of_nought_and_at_the_bound() {
        use atomos_catalogue::status::Verdict::{Fault, Unknown, Warning};
        assert_eq!(watched_and_judged(0, 0, 0), (true, Unknown));
        assert_eq!(watched_and_judged(900, 100, 0), (true, Fault));
        assert_eq!(watched_and_judged(899, 101, 0), (false, Warning));
        // A headroom the pool keeps is no room its datasets filled.
        assert_eq!(watched_and_judged(1_000, 100, 100), (true, Fault));
        assert_eq!(watched_and_judged(1_000, 101, 101), (false, Warning));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-ZFS-11, REQ-OBSERVE-389. Technique: property.
        /// Oracle: specification -- one row of a pool's room, whose fault
        /// the watch says and the status judges by: for any room up to
        /// `i64::MAX` bytes -- 8 EiB, past which the check says unknown of
        /// a room the watch still counts -- and any headroom up to what is
        /// used, the watch fails exactly where `atomos status`'s check,
        /// given the room beside the headroom, says a fault or reads no
        /// room.
        #[test]
        fn the_room_watch_fails_exactly_where_the_status_says_a_pool_full(
            room in 0..=i64::MAX.unsigned_abs(),
            share in 0..=1_000_u64,
            kept in 0..=1_000_u64,
        ) {
            use atomos_catalogue::status::Verdict;
            let used = u64::try_from(u128::from(room) * u128::from(share) / 1_000)
                .expect("a part of the room");
            let headroom = u64::try_from(u128::from(used) * u128::from(kept) / 1_000)
                .expect("a part of what is used");
            let (failed, judged) = watched_and_judged(used, room - used, headroom);
            proptest::prop_assert_eq!(
                failed,
                matches!(judged, Verdict::Fault | Verdict::Unknown),
                "{} of {}: {:?}",
                used,
                room,
                judged
            );
        }
    }

    /// Verifies: REQ-STORAGE-122. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-STORAGE-349. Technique: partition. Oracle: specification.
    #[test]
    fn direct_io_is_off_while_the_pinned_release_s_known_defects_name_issue_20459() {
        // The end of DIRECT_IO_OFF is the first OpenZFS release atomos
        // ships that mends issue 20459, as BLOCK_CLONING_OFF's is issue
        // 19739's: while the option is written here, the list of the pinned
        // release's known defects names the issue, says what atomos does of
        // it and what lifting it brings, and the row of issue 20257, which
        // the option avoids too, says so.
        let documented = include_str!("../../../docs/modules/zfs.md");
        let list = documented
            .split("\n## ")
            .find(|section| section.starts_with("Known defects of the pinned release\n"))
            .expect("docs/modules/zfs.md lists the pinned release's known defects");
        let row = |issue: &str| {
            list.lines()
                .find(|line| line.starts_with(&format!("| [#{issue}](")))
        };
        let option = format!("`{}`", super::DIRECT_IO_OFF);
        let crash = row("20459").expect("the list names OpenZFS issue 20459");
        assert!(
            crash.contains(&option) && crash.contains("D-20261230-0913"),
            "the list's row of issue 20459 says what atomos does of it: {crash}"
        );
        assert!(
            crash.contains("`direct=always`"),
            "the list's row of issue 20459 names what its lift brings: {crash}"
        );
        assert!(
            row("20257")
                .expect("the list names OpenZFS issue 20257")
                .contains(&option),
            "the list's row of issue 20257 says the option avoids it"
        );
    }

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
            headroom: super::Share::Standard,
            failmode: if external { "continue" } else { "wait" },
            key: None,
        };
        assert_eq!(
            super::create(&declared("1", "0", false), &[]),
            [
                super::CHECKER,
                "create",
                "data",
                "1",
                "0",
                "internal",
                "cachefile=none",
                "compatibility=openzfs-2.4",
                "failmode=wait"
            ]
        );
        assert_eq!(
            super::create(&declared("2", "1", true), &[])[2..],
            [
                "data",
                "2",
                "1",
                "external",
                "cachefile=none",
                "compatibility=openzfs-2.4",
                "failmode=continue"
            ]
        );
        assert_eq!(
            super::reserve(
                "data",
                &[
                    ("data/atomos-journal", None),
                    ("data/atomos-keyring", Some(67_108_864))
                ],
                TESTED_JOURNALS,
                "no-record"
            ),
            [
                super::CHECKER.to_owned(),
                "reserve".to_owned(),
                "data".to_owned(),
                TESTED_JOURNALS.to_string(),
                "no-record".to_owned(),
                "data/atomos-journal".to_owned(),
                super::SIZED_BY_THE_POOL.to_owned(),
                "data/atomos-keyring".to_owned(),
                "67108864".to_owned(),
            ]
        );
    }

    /// Requirement: the owner's of 2026-12-22, evening item 6.1, and
    /// D-20261225-0413-3 -- a pool's key unit asks `atomos-pools` for its
    /// act: its datasets, then the things made in them, each planned with
    /// its dataset. Technique: equivalence partitioning of the keys (the
    /// early key, a key the vault derives). Oracle: specification.
    #[test]
    fn a_pool_s_key_act_names_its_datasets_then_the_things_planned_with_them() {
        let loading = |datasets: &[String], early: bool| {
            super::load(&super::Loading {
                unit: "",
                pool: "data",
                what: String::new(),
                datasets,
                early,
                beside_the_early: false,
                failed: crate::systemd::Failed::Said,
            })
        };
        let journal = vec!["data/atomos-journal".to_owned()];
        // A member's k3s's dataset, the early key's: etcd's data planned
        // with it, after the datasets (D-20261225-0413-3).
        assert_eq!(
            loading(
                &[
                    "data/atomos-journal".to_owned(),
                    "data/atomos-k3s".to_owned()
                ],
                true
            ),
            [
                super::CHECKER,
                "early-key",
                "data",
                super::ENCRYPTION,
                "data/atomos-journal",
                "data/atomos-k3s",
                "data/atomos-k3s#etcd",
                "beside",
                "data/atomos-backups",
                "data/atomos-restore",
                "data/atomos-replaced",
                "data/atomos-headroom"
            ]
        );
        // The early key and a key the vault derives are loaded alike: the
        // early key is kept nowhere (decision 0258 as amended 2026-12-23).
        // The pool's own key's act alone waits for the pool's restore
        // (earlydone D8): no restore puts the early key's datasets back.
        for (early, verb) in [(true, "early-key"), (false, "key")] {
            assert_eq!(
                loading(&journal, early),
                [
                    super::CHECKER,
                    verb,
                    "data",
                    super::ENCRYPTION,
                    "data/atomos-journal",
                    "beside",
                    "data/atomos-backups",
                    "data/atomos-restore",
                    "data/atomos-replaced",
                    "data/atomos-headroom"
                ]
            );
            assert!(matches!(
                atomos_pools_model::acts::Act::of(&loading(&journal, early)[1..]),
                Some(atomos_pools_model::acts::Act::Key { restored, .. }) if restored != early
            ));
        }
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
