// SPDX-License-Identifier: Apache-2.0

//! Pools and the datasets mounted from them.
//!
//! ZFS only ([decision 0054]), and no swap. The root filesystem is a RAM
//! overlay from the UKI and is not described here at all: this block is about
//! the data that has to survive an image being replaced. What a pool holds is
//! a dataset, `datasets` in the configuration, mounted where atomos mounts
//! it (`mountpoint=legacy`).
//!
//! **No device paths and no serial numbers.** A pool says how many disks it
//! needs; which disks those are is decided by the installer against the machine
//! in front of it, and recorded in the settings file on disk. A configuration
//! that named `/dev/sda` would be a configuration for one machine.
//!
//! [decision 0054]: ../../../../docs/decisions/0054-zfs-the-one-filesystem.md

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::Error;

/// A set of disks managed as one ZFS pool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    /// Pool name. Becomes the ZFS pool's name, which `zpool import` finds it
    /// by, and is how the installer and the settings file refer to it.
    pub name: Spanned<String>,

    /// How many disks this pool needs. The installer refuses an assignment
    /// with fewer.
    pub disks: Spanned<u32>,

    /// Whether every block is kept twice, on two disks, so that a checksum
    /// error is *repaired* from the other copy, not merely found.
    ///
    /// Defaults to **true**, which is why a single-disk pool has to say
    /// `mirrored: false` by name: ZFS can only heal a block from a second good
    /// copy, so one disk means errors are found and not fixed. §12 says the
    /// safe setting is the default and the unsafe one is explicit.
    #[serde(default = "default_mirrored")]
    pub mirrored: Spanned<bool>,

    /// ZFS's own encryption (Q-369): `aes-256-gcm`, with a key of the
    /// pool's own derived from the vault (Q-131), loaded as a credential and
    /// written nowhere. Off unless asked for. Kept with where it was written,
    /// so that a claim about it can point there; read it through
    /// [`Pool::is_encrypted`].
    #[serde(default)]
    pub encrypted: Option<Spanned<bool>>,

    /// Whether the pool's members may be on a disk anybody can take out --
    /// USB, an SD card, Thunderbolt, IEEE 1394 (Q-370). Off unless asked
    /// for: the image carries the answer, signed with it, and the machine
    /// refuses a member found on such a disk of a pool that does not say
    /// so, whatever the list on the ESP says of it. Kept with where it was
    /// written, for the warning it raises; read it through
    /// [`Pool::is_external`].
    #[serde(default)]
    pub external: Option<Spanned<bool>>,

    /// What is mounted from this pool, and where.
    #[serde(default)]
    pub datasets: Vec<Dataset>,

    /// The room the pool's partition offers, on a virtual machine's disk,
    /// which the build makes (Q-070) -- sparse, so that it costs the host
    /// what is written alone: required there, as only the operator knows
    /// what the machine will hold, and refused on any other target, whose
    /// pools are as large as the disks the installer finds.
    #[serde(default)]
    pub capacity: Option<Spanned<super::units::Size>>,

    /// What the pool holds besides its datasets: `backups`, which makes its
    /// machine the backup hub of its site (Q-454, decision 0058). Nothing
    /// unless written.
    #[serde(default)]
    pub holds: Option<Spanned<super::backup::Holds>>,
}

impl Pool {
    /// Whether the pool is encrypted, written or defaulted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
            .as_ref()
            .is_some_and(|encrypted| encrypted.value)
    }

    /// Whether the pool's members may be on a disk anybody can take out,
    /// written or defaulted.
    #[must_use]
    pub fn is_external(&self) -> bool {
        self.external
            .as_ref()
            .is_some_and(|external| external.value)
    }

    /// How many top-level devices -- OpenZFS's top-level vdevs, across
    /// which it stripes -- the machine creates the pool of: a mirror of each
    /// two members, an odd one out the pool's spare, which adds no room;
    /// each member on its own where it is not mirrored. As `atomos-pools`
    /// lays the members out for `zpool create`.
    #[must_use]
    pub fn top_level_devices(&self) -> u64 {
        let disks = u64::from(self.disks.value);
        if self.mirrored.value {
            (disks / 2).max(1)
        } else {
            disks
        }
    }
}

/// One dataset of a pool and its mount point: `<pool>/<name>`, mounted at
/// `path`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dataset {
    /// The dataset's name inside the pool.
    pub name: Spanned<String>,

    /// Absolute path it is mounted at: `path`, as a mount's is.
    pub path: Spanned<String>,
}

/// The field that says where a dataset is mounted.
pub const DATASET_PATH: &str = "pools.datasets.path";

/// The cipher every encrypted dataset is written with (Q-369): AES-256 in
/// Galois/Counter Mode, which authenticates what it decrypts.
pub const ENCRYPTION: &str = "aes-256-gcm";

/// ZFS's event daemon's unit, as OpenZFS names it: what says in the journal
/// what the pools go through.
pub const ZED: &str = "zfs-zed.service";

/// The unit that creates the pool `pool` at the machine's first start
/// (Q-370): on the partitions the build or the installer marked as its
/// members, once `atomos-init` found every one there and empty; and at every
/// later start, nothing -- the pool is there.
#[must_use]
pub fn create_unit(pool: &str) -> String {
    format!("atomos-pool-create-{pool}.service")
}

/// Where an image with a pool carries `atomos-pools` (Q-370): what the
/// creating unit asks whether every member of a pool is there and empty,
/// and how the pool is laid out on them, and gives the GUID of the pool it
/// created to keep; and what the import asks for that GUID.
pub const CHECKER: &str = "/usr/lib/atomos/atomos-pools";

/// Where `atomos-pools` keeps the GUID of each pool the machine created
/// (Q-370), a line each, `<pool> <guid>`: on the ESP, where `atomos-init`
/// mounts it for the running machine. Its directory is what the creating
/// unit may write; the pool's import and its claim hold the pool to it.
pub const RECORD: &str = "/efi/EFI/atomos/pools.id";

/// How long a pool's partition's name may make the pool's: a GPT entry holds
/// 36 characters, and a member's name is the pool's, a colon and its number
/// (Q-370).
pub const LONGEST_POOL_NAME: usize = 32;

/// The name of the partition that is the `number`th member of the pool
/// `pool`, counted from one (Q-370): the pool's name, a colon, the number --
/// as the build and the installer name it (`atomos_image::disk::member`)
/// and the machine finds it (`atomos_pools::member`), held to this by a
/// test of the engine's, which reaches all three; and as a
/// claim finds it on the running machine, which numbers partitions by
/// their place in a table the slots make longer.
#[must_use]
pub fn member(pool: &str, number: u32) -> String {
    format!("{pool}:{number}")
}

/// What every pool is created with, of the pool's own properties (decision
/// 0054): blocks of 4 KiB, which every disk of today has or emulates -- a
/// pool made with smaller ones on such a disk writes each twice, and a
/// pool's block size is fixed once it is made -- and no cache file, which a
/// root in memory would not keep.
pub const POOL_PROPERTIES: &[(&str, &str)] = &[("ashift", "12"), ("cachefile", "none")];

/// What every pool's root dataset is given, and every dataset of it
/// inherits (decision 0054): LZ4, which costs less than it saves on
/// anything that compresses at all; no access times, which would turn every
/// read into a write; extended attributes and POSIX ACLs kept beside the
/// file, as Linux reads them; and mounted by atomos's units alone
/// (`mountpoint=legacy`), the root itself never.
pub const ROOT_PROPERTIES: &[(&str, &str)] = &[
    ("compression", "lz4"),
    ("atime", "off"),
    ("xattr", "sa"),
    ("acltype", "posixacl"),
    ("mountpoint", "legacy"),
    ("canmount", "off"),
];

/// The unit that imports the pool `pool` (decision 0054): of its own, with a
/// time limit, never forced.
#[must_use]
pub fn import_unit(pool: &str) -> String {
    format!("atomos-pool-import-{pool}.service")
}

/// The unit that loads the key of the encrypted pool `pool` (Q-369), given
/// to it as a credential by the keyring.
#[must_use]
pub fn key_unit(pool: &str) -> String {
    format!("atomos-pool-key-{pool}.service")
}

/// The unit that reserves room on the first pool `pool` for the datasets
/// the machine cannot do without -- the journal's and the runtime vault's
/// -- so that nothing else filling the pool takes it (Q-287).
#[must_use]
pub fn reserve_unit(pool: &str) -> String {
    format!("atomos-pool-reserve-{pool}.service")
}

/// The room the runtime vault's dataset keeps, in bytes: the runtime vault
/// is a file of a few kilobytes, rewritten whole beside itself, and ZFS's
/// copies of its metadata take more than it does; 64 MiB is all of that
/// many times over, and nothing on a pool.
pub const KEYRING_RESERVATION: u64 = 64 << 20;

/// The room the journal's sealing key's dataset keeps, in bytes (Q-439):
/// the key is under a kilobyte, rewritten by journald each minute, and on
/// a full pool ZFS could write no new copy of it -- the key of an epoch
/// gone would then stay on the disk, where an intruder who becomes root
/// reads it. 16 MiB holds that rewrite and ZFS's copies of its metadata
/// many times over.
pub const SEALING_RESERVATION: u64 = 16 << 20;

/// The most room the journal's dataset keeps where `journal.size` is not
/// written, in bytes: journald's own most for a journal it sizes itself,
/// which is otherwise a tenth of the filesystem (Q-136).
pub const JOURNAL_RESERVATION_MOST: u64 = 4 << 30;

/// What a pool's metadata takes before anything is written to it, in bytes,
/// beyond what [`reservable`] models exactly: the meta-object set with its
/// three copies, the root dataset, the datasets atomos makes and the space
/// maps of every metaslab -- a few mebibytes on a new pool, kept eight times
/// over.
pub const POOL_METADATA: u64 = 32 << 20;

/// The OpenZFS release whose arithmetic [`pool_size`] and [`reservable`]
/// reproduce: the one atomos builds. A different release is a model to
/// derive again -- 2.4.5 itself halved a small device's metaslabs against
/// 2.4.4 -- which a test holds the module that builds OpenZFS to.
pub const MODELLED_OPENZFS: &str = "2.4.5";

/// The parts of OpenZFS's own arithmetic that decide the room of a new
/// pool, as [`MODELLED_OPENZFS`] has them (`include/sys/vdev_impl.h`,
/// `module/zfs/vdev.c`, `module/zfs/spa_misc.c`, `module/zfs/spa.c`):
/// `spa_max_slop` since a 2.0 release, the embedded log since 2.1, a
/// small device's metaslab halved since 2.4.5.
mod openzfs {
    /// A label: `sizeof (vdev_label_t)`, to which a device's size is cut.
    pub(super) const LABEL: u64 = 256 << 10;
    /// What precedes the allocatable space: two labels and the boot region,
    /// `VDEV_LABEL_START_SIZE`.
    pub(super) const BEFORE: u64 = 2 * LABEL + (7 << 19);
    /// What follows it: two labels, `VDEV_LABEL_END_SIZE`.
    pub(super) const AFTER: u64 = 2 * LABEL;
    /// `zfs_vdev_default_ms_shift`: metaslabs of 512 MiB on a mid-sized device.
    pub(super) const DEFAULT_SHIFT: u32 = 29;
    /// `zfs_vdev_min_ms_count`: at least sixteen metaslabs.
    pub(super) const LEAST_COUNT: u64 = 16;
    /// `zfs_vdev_default_ms_count`: at most two hundred at the default size.
    pub(super) const DEFAULT_COUNT: u64 = 200;
    /// `SPA_MAXBLOCKSHIFT`: no metaslab smaller than a block of 16 MiB.
    pub(super) const LEAST_SHIFT: u32 = 24;
    /// `zfs_vdev_max_ms_shift`: no metaslab larger than 16 GiB...
    pub(super) const MOST_SHIFT: u32 = 34;
    /// ...unless there would be more than `zfs_vdev_ms_count_limit`.
    pub(super) const COUNT_LIMIT: u64 = 128 << 10;
    /// `zfs_embedded_slog_min_ms`: a device of more metaslabs than this --
    /// `vdev_metaslab_init` asks for more, not as many -- gives one to the
    /// embedded log class, out of the pool's normal space.
    pub(super) const EMBEDDED_LOG_PAST: u64 = 64;
    /// `spa_slop_shift`: the pool keeps back a thirty-second of itself...
    pub(super) const SLOP_SHIFT: u32 = 5;
    /// ...at least `spa_min_slop`, 128 MiB, but no more than half of it...
    pub(super) const SLOP_LEAST: u64 = 128 << 20;
    /// ...and at most `spa_max_slop`, 128 GiB.
    pub(super) const SLOP_MOST: u64 = 128 << 30;
}

/// What one top-level device on a partition of `partition` bytes gives a
/// new pool, as OpenZFS makes it: its normal class's space, and the space
/// of the metaslab it gives the embedded log class, if any. The partition
/// is cut to a whole label, its labels and boot region taken off
/// (`vdev_open`), and what is left divided into metaslabs as
/// `vdev_metaslab_set_size` sizes them -- its `highbit64` is the width of
/// a number in bits: only whole metaslabs are space. A mirror's device is
/// its smallest member's.
fn device_space(partition: u64) -> (u64, u64) {
    use openzfs::{
        AFTER, BEFORE, COUNT_LIMIT, DEFAULT_COUNT, DEFAULT_SHIFT, EMBEDDED_LOG_PAST, LABEL,
        LEAST_COUNT, LEAST_SHIFT, MOST_SHIFT,
    };
    let allocatable = (partition / LABEL * LABEL).saturating_sub(BEFORE + AFTER);
    let count = allocatable >> DEFAULT_SHIFT;
    let mut shift = if count < LEAST_COUNT {
        // One less, so that there are at least sixteen (2.4.5).
        (allocatable / LEAST_COUNT).bit_width().saturating_sub(1)
    } else if count > DEFAULT_COUNT {
        (allocatable / DEFAULT_COUNT).bit_width()
    } else {
        DEFAULT_SHIFT
    };
    if shift < LEAST_SHIFT {
        shift = LEAST_SHIFT;
    } else if shift > MOST_SHIFT {
        shift = MOST_SHIFT;
        if allocatable >> shift > COUNT_LIMIT {
            shift = (allocatable / COUNT_LIMIT).bit_width();
        }
    }
    let metaslabs = allocatable >> shift;
    let embedded = if metaslabs > EMBEDDED_LOG_PAST {
        1 << shift
    } else {
        0
    };
    ((metaslabs << shift) - embedded, embedded)
}

/// What a new pool of `devices` top-level devices, each on a partition of
/// `partition` bytes, is: its normal class's space and its embedded log
/// class's, every device's together.
fn pool_space(partition: u64, devices: u64) -> (u64, u64) {
    let (normal, embedded) = device_space(partition);
    (
        normal.saturating_mul(devices),
        embedded.saturating_mul(devices),
    )
}

/// What `zpool get size` says of a new pool of `devices` top-level devices
/// ([`Pool::top_level_devices`]), each on a partition of `partition` bytes:
/// the space of its metaslabs, the embedded log's with the rest's
/// (`spa_prop_get_config`), before OpenZFS keeps any back.
#[must_use]
pub fn pool_size(partition: u64, devices: u64) -> u64 {
    let (normal, embedded) = pool_space(partition, devices);
    normal.saturating_add(embedded)
}

/// The bytes the datasets of a new pool of `devices` top-level devices,
/// each on a partition of `partition` bytes, can reserve between them: its
/// normal class's space -- the embedded log's is no dataset's -- less what
/// OpenZFS keeps back of every pool, its slop (`spa_get_slop_space`), which
/// no reservation takes, and [`POOL_METADATA`]. A `zfs set reservation`
/// past it is refused.
#[must_use]
pub fn reservable(partition: u64, devices: u64) -> u64 {
    use openzfs::{SLOP_LEAST, SLOP_MOST, SLOP_SHIFT};
    let (space, embedded) = pool_space(partition, devices);
    let mut slop = (space >> SLOP_SHIFT).min(SLOP_MOST);
    slop -= embedded.min(slop >> 1);
    let slop = slop.max((space >> 1).min(SLOP_LEAST));
    space.saturating_sub(slop + POOL_METADATA)
}

/// The least whole number of mebibytes a partition is, from
/// [`super::vm::MINIMUM_POOL`] up, on which a pool of `devices` top-level
/// devices, each on such a partition, holds what `reserved` says its
/// datasets reserve there. `None` where no partition does.
fn least_holding(devices: u64, reserved: impl Fn(u64) -> u64) -> Option<u64> {
    const MEBIBYTE: u64 = 1 << 20;
    let holds = |mebibytes: u64| {
        let partition = mebibytes * MEBIBYTE;
        reservable(partition, devices) >= reserved(partition)
    };
    let mut low = super::vm::MINIMUM_POOL / MEBIBYTE;
    if holds(low) {
        return Some(low * MEBIBYTE);
    }
    // Doubled until it holds, then halved back to the least that does:
    // what a pool holds grows with its partitions.
    let mut high = low * 2;
    while !holds(high) {
        low = high;
        high = high
            .checked_mul(2)
            .filter(|high| *high <= u64::MAX / MEBIBYTE)?;
    }
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if holds(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    Some(high * MEBIBYTE)
}

/// The unit that loads the early key (Q-399) into the datasets an encrypted
/// first pool holds for what starts before the vault opens -- the runtime
/// vault's, the journal's and its sealing key's -- given to it as a credential by the early
/// unit, [`super::vault::EARLY_UNIT`].
pub const EARLY_KEY_UNIT: &str = "atomos-early-key.service";

/// The property of an encrypted first pool -- of its root dataset, which
/// holds nothing -- that keeps its early key, sealed (Q-399): the way the
/// vault opens on the machine, never in the clear. A user property, as ZFS
/// names them: a module, a colon, a name.
pub const EARLY_KEY_PROPERTY: &str = "atomos:early-key";

/// The dataset `name` of the pool `pool`, as ZFS names it.
#[must_use]
pub fn dataset(pool: &str, name: &str) -> String {
    format!("{pool}/{name}")
}

/// A dataset of a pool's that atomos mounts at boot: one the configuration
/// declares, or one of atomos's own (the journal's, PostgreSQL's).
#[derive(Debug)]
pub struct MountedDataset<'a> {
    /// The pool it is in.
    pub pool: &'a Pool,
    /// Its name inside the pool.
    pub name: &'a str,
    /// Where it is mounted.
    pub path: &'a str,
    /// Whether nothing on it is run: what atomos keeps there is read, never
    /// executed.
    pub noexec: bool,
    /// The key ZFS encrypts it with, where its pool is encrypted: the
    /// pool's own for every dataset but the journal's, which has the
    /// machine's early key (Q-399).
    pub encrypted: Option<Key>,
    /// Who its root directory belongs to on the running machine, and its
    /// mode.
    pub owner: Owner,
    /// Why it is mounted, in one line.
    pub because: String,
}

/// Who the root directory of a dataset atomos makes belongs to on the
/// running machine, and its mode: [`MADE`], as ZFS makes it for the unit
/// that makes it -- root, never a user of the moment -- unless the module
/// whose dataset it is gives it to another, as the journal's and
/// PostgreSQL's are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// The user, by name.
    pub user: &'static str,
    /// The group, by name.
    pub group: &'static str,
    /// The permission bits, the setgid bit among them.
    pub mode: u32,
}

/// A dataset atomos makes, as [`super::Config::made`] gives it.
#[derive(Debug, Clone)]
pub struct Made<'a> {
    /// The pool it is on.
    pub pool: &'a Pool,
    /// Its name, as ZFS names it: `<pool>/<name>`.
    pub name: String,
    /// Where it is mounted.
    pub path: &'a str,
    /// Who its root directory belongs to, and its mode.
    pub owner: Owner,
}

/// What a dataset's root directory is as ZFS makes it for the units that
/// make every dataset, which run as root: root's and root's group's, `0755`.
pub const MADE: Owner = Owner {
    user: "root",
    group: "root",
    mode: 0o755,
};

/// What the root directory of a dataset that holds a key of root's is:
/// root's, and nobody else's to enter.
pub const ROOT_ALONE: Owner = Owner {
    user: "root",
    group: "root",
    mode: 0o700,
};

/// The key a dataset of an encrypted pool is encrypted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// The pool's own, derived from the vault (Q-131, Q-369): given by the
    /// keyring once the vault is open.
    Pool,
    /// The machine's early key (Q-399): for the datasets of the first pool
    /// that are needed before the vault is open -- the runtime vault's,
    /// which the keyring opens the vault beside, and the journal's, which
    /// journald writes to before the keyring starts. Made with the pool,
    /// kept sealed the way the vault opens, never by the vault.
    Early,
}

impl Key {
    /// The word for it, as a step's input carries it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Pool => "pool",
            Self::Early => "early",
        }
    }
}

impl MountedDataset<'_> {
    /// Its name as ZFS says it: `<pool>/<name>`.
    #[must_use]
    pub fn zfs_name(&self) -> String {
        dataset(&self.pool.name.value, self.name)
    }
}

/// A dataset, and the path it is mounted at: where its own `path` says.
#[derive(Debug)]
pub struct Mounted<'a> {
    /// The pool it is in.
    pub pool: &'a Pool,
    /// The dataset.
    pub dataset: &'a Dataset,
    /// Where it is mounted.
    pub path: String,
    /// Where the configuration says so, in [`DATASET_PATH`].
    pub said: crate::error::Location,
}

impl super::Config {
    /// Every dataset the configuration declares, with where it is mounted.
    #[must_use]
    pub fn mounted(&self) -> Vec<Mounted<'_>> {
        self.pools
            .iter()
            .flat_map(|pool| {
                pool.datasets.iter().map(move |dataset| Mounted {
                    pool,
                    dataset,
                    path: dataset.path.value.clone(),
                    said: at(&dataset.path),
                })
            })
            .collect()
    }
}

impl super::Config {
    /// Every dataset atomos mounts at boot, pool by pool: each one the
    /// configuration declares, at its `path`; and on the first pool, the
    /// journal's (Q-136), its sealing key's where it is sealed (Q-439), each
    /// place the machine's services keep state in (decision 0094) and, where
    /// PostgreSQL runs, its databases' (Q-141), none of which anything runs
    /// from. Each encrypted where its pool is, with the pool's key -- but the
    /// journal's, its sealing key's and the places', with the early key
    /// ([`Key::Early`]): journald moves the journal onto it while the
    /// machine starts, before the keyring that gives the pool its key can,
    /// and Kea and the threat feeds' fetcher, which the vault's secrets do
    /// not concern, keep state on the other without waiting for it.
    /// Not the runtime vault's, which the keyring's unit mounts (Q-128), and
    /// which has the early key too ([`Self::early_datasets`]).
    #[must_use]
    pub fn datasets(&self) -> Vec<MountedDataset<'_>> {
        let mut out: Vec<MountedDataset<'_>> = self
            .pools
            .iter()
            .flat_map(|pool| {
                pool.datasets.iter().map(move |dataset| MountedDataset {
                    pool,
                    name: &dataset.name.value,
                    path: &dataset.path.value,
                    noexec: false,
                    encrypted: pool.is_encrypted().then_some(Key::Pool),
                    owner: MADE,
                    because: format!(
                        "The dataset {} of the pool {}",
                        dataset.name.value, pool.name.value
                    ),
                })
            })
            .collect();
        if let Some(pool) = self.journal_pool() {
            out.push(MountedDataset {
                pool,
                name: super::journal::DATASET,
                path: super::journal::DIRECTORY,
                noexec: true,
                encrypted: pool.is_encrypted().then_some(Key::Early),
                // As systemd's own rule of tmpfiles.d makes it, setgid.
                owner: Owner {
                    user: "root",
                    group: super::journal::GROUP,
                    mode: 0o2755,
                },
                because: format!(
                    "The journal, in a dataset of its own on the pool {}",
                    pool.name.value
                ),
            });
        }
        if let Some(pool) = self.journal_pool().filter(|_| self.seals_its_journal()) {
            out.push(MountedDataset {
                pool,
                name: super::journal::SEALING_DATASET,
                path: super::journal::SEALING_DIRECTORY,
                noexec: true,
                // journald reads the sealing key as it moves the journal
                // onto the pool, before the vault is open.
                encrypted: pool.is_encrypted().then_some(Key::Early),
                owner: ROOT_ALONE,
                because: format!(
                    "The journal's sealing key, in a dataset of its own on the pool {} that \
                     nothing snapshots or backs up",
                    pool.name.value
                ),
            });
        }
        if let Some(pool) = self.state_pool() {
            for place in self.state_places() {
                out.push(MountedDataset {
                    pool,
                    name: place.dataset,
                    path: place.path,
                    noexec: true,
                    // Neither Kea nor the threat feeds' fetcher waits for
                    // the vault, whose secrets are not theirs.
                    encrypted: pool.is_encrypted().then_some(Key::Early),
                    // Its service's state directory, which systemd gives
                    // the unit's account and mode as it starts it.
                    owner: Owner {
                        user: place.user,
                        group: place.group,
                        mode: place.mode,
                    },
                    because: format!(
                        "The state {} keeps, in a dataset of its own on the pool {} (decision \
                         0094)",
                        place.unit, pool.name.value
                    ),
                });
            }
        }
        if let Some(pool) = self.postgres_pool() {
            out.push(MountedDataset {
                pool,
                name: super::postgres::DATASET,
                path: super::postgres::DIRECTORY,
                noexec: true,
                encrypted: pool.is_encrypted().then_some(Key::Pool),
                // The server's state directory, which systemd gives its
                // account as it starts it, at the mode it makes one with.
                owner: Owner {
                    user: super::postgres::ACCOUNT,
                    group: super::postgres::ACCOUNT,
                    mode: 0o755,
                },
                because: format!(
                    "PostgreSQL's databases, in a dataset of their own on the pool {}",
                    pool.name.value
                ),
            });
        }
        out
    }

    /// Every dataset atomos makes, pool by pool: each of [`Self::datasets`],
    /// and the runtime vault's where the machine keeps one (Q-128), which
    /// the keyring's unit mounts, among the machine's own filesystems.
    #[must_use]
    pub fn made(&self) -> Vec<Made<'_>> {
        let mut out: Vec<Made<'_>> = self
            .datasets()
            .into_iter()
            .map(|one| Made {
                pool: one.pool,
                name: dataset(&one.pool.name.value, one.name),
                path: one.path,
                owner: one.owner,
            })
            .collect();
        if let Some(pool) = self.runtime_vault_pool() {
            out.push(Made {
                pool,
                name: dataset(&pool.name.value, super::vault::RUNTIME_DATASET),
                path: super::vault::RUNTIME_MOUNT,
                owner: MADE,
            });
        }
        out
    }

    /// The datasets of the pool `pool` its backup takes (M19.6), each with
    /// where it is mounted, in the order [`Self::datasets`] gives them:
    /// every one atomos mounts from it, and the runtime vault's where the
    /// pool keeps it (Q-128) -- every dataset atomos makes there, so that a
    /// restore gives the machine back all it kept -- but those
    /// [`Self::never_snapshotted`] names. None for a pool the configuration
    /// does not declare.
    #[must_use]
    pub fn backed_up(&self, pool: &str) -> Vec<(&str, &str)> {
        let never = self.never_snapshotted();
        let mut out: Vec<(&str, &str)> = self
            .datasets()
            .into_iter()
            .filter(|one| one.pool.name.value == pool && !never.contains(&one.zfs_name()))
            .map(|one| (one.name, one.path))
            .collect();
        if self
            .runtime_vault_pool()
            .is_some_and(|kept| kept.name.value == pool)
        {
            out.push((super::vault::RUNTIME_DATASET, super::vault::RUNTIME_MOUNT));
        }
        out
    }

    /// The datasets, as ZFS names them, that nothing atomos runs may ever
    /// snapshot, back up or send: the journal's sealing key's where the
    /// journal is sealed (Q-439). A snapshot of it keeps the sealing key of
    /// its moment, from which every later epoch's key is derived, and a root
    /// intruder who reads one seals again whatever was written since -- the
    /// very thing sealing is there to prevent. ZFS has no property that
    /// forbids a snapshot, so every snapshot and backup atomos takes is held
    /// to this list: [`Self::backed_up`] leaves them out of the backup's
    /// lists (Q-454), from which alone its snapshots, sends, delegations and
    /// restores take their datasets, and the claim
    /// `journal:sealing_key_never_snapshotted` holds the running machine to
    /// having no snapshot of them and no power over them delegated.
    #[must_use]
    pub fn never_snapshotted(&self) -> Vec<String> {
        self.journal_pool()
            .filter(|_| self.seals_its_journal())
            .map(|pool| dataset(&pool.name.value, super::journal::SEALING_DATASET))
            .into_iter()
            .collect()
    }

    /// The pool whose early key opens the datasets needed before the vault
    /// is (Q-399): the first, where it is encrypted. None where it is not,
    /// or where there is none.
    #[must_use]
    pub fn early_key_pool(&self) -> Option<&Pool> {
        self.journal_pool().filter(|pool| pool.is_encrypted())
    }

    /// The datasets of the first pool that keep room of their own (Q-287),
    /// as ZFS names them, and how much: the journal's, what `journal.size`
    /// says -- none where it says nothing, which the machine sizes as a
    /// tenth of the pool, at most [`JOURNAL_RESERVATION_MOST`] -- the
    /// runtime vault's where the machine keeps one, [`KEYRING_RESERVATION`],
    /// the journal's sealing key's where it is sealed,
    /// [`SEALING_RESERVATION`], and each place the services keep state in,
    /// its own ([`crate::state::Place::reservation`], decision 0094). None
    /// without a pool.
    #[must_use]
    pub fn reserved(&self) -> Vec<(String, Option<u64>)> {
        let Some(pool) = self.journal_pool() else {
            return Vec::new();
        };
        let name = &pool.name.value;
        let size = self
            .journal
            .as_ref()
            .and_then(|journal| journal.value.size_bytes());
        let mut out = vec![(dataset(name, super::journal::DATASET), size)];
        if self.runtime_vault_pool().is_some() {
            out.push((
                dataset(name, super::vault::RUNTIME_DATASET),
                Some(KEYRING_RESERVATION),
            ));
        }
        if self.seals_its_journal() {
            out.push((
                dataset(name, super::journal::SEALING_DATASET),
                Some(SEALING_RESERVATION),
            ));
        }
        if self.state_pool().is_some() {
            out.extend(
                self.state_places()
                    .into_iter()
                    .map(|place| (dataset(name, place.dataset), Some(place.reservation))),
            );
        }
        out
    }

    /// The bytes [`Self::reserved`] keeps on a first pool created on
    /// partitions of `partition` bytes: what each dataset is sized to, and
    /// the journal's tenth of the pool, at most [`JOURNAL_RESERVATION_MOST`],
    /// where the machine sizes it so -- as the unit that sets them works it
    /// out from `zpool get size`, [`pool_size`]. Nought without a pool.
    #[must_use]
    pub fn reserved_on(&self, partition: u64) -> u64 {
        let Some(first) = self.journal_pool() else {
            return 0;
        };
        let size = pool_size(partition, first.top_level_devices());
        let tenth = (size / 10).min(JOURNAL_RESERVATION_MOST);
        self.reserved()
            .iter()
            .map(|(_, size)| size.unwrap_or(tenth))
            .fold(0, u64::saturating_add)
    }

    /// The least partition each member of the pool `pool` is, in bytes, so
    /// that the machine can create it and keep what it reserves there
    /// (Q-287): [`super::vm::MINIMUM_POOL`] -- and of the first pool, the
    /// least whole mebibytes on which its [`reservable`] room, every member
    /// that size, holds [`Self::reserved_on`] it: a mirror's room is a
    /// member's, a stripe's the room of all its devices, each member held
    /// to its share. `None` where no partition does. What a virtual
    /// machine's partition is held to by `validate`, what `atomos install`
    /// holds every disk of the pool to, and what each disk `atomos test`
    /// stands in for a member is made.
    #[must_use]
    pub fn least_member(&self, pool: &str) -> Option<u64> {
        match self.journal_pool() {
            Some(first) if first.name.value == pool => {
                least_holding(first.top_level_devices(), |partition| {
                    self.reserved_on(partition)
                })
            }
            _ => Some(super::vm::MINIMUM_POOL),
        }
    }

    /// The datasets the early key opens (Q-399), as ZFS names them: the
    /// journal's, its sealing key's where the journal is sealed (Q-439),
    /// each place the services keep state in (decision 0094), and the
    /// runtime vault's where the machine keeps one -- each needed before the
    /// vault is open. None where no pool has an early key.
    #[must_use]
    pub fn early_datasets(&self) -> Vec<String> {
        let Some(pool) = self.early_key_pool() else {
            return Vec::new();
        };
        let name = &pool.name.value;
        let mut out = vec![dataset(name, super::journal::DATASET)];
        if self.seals_its_journal() {
            out.push(dataset(name, super::journal::SEALING_DATASET));
        }
        if self.state_pool().is_some() {
            out.extend(
                self.state_places()
                    .into_iter()
                    .map(|place| dataset(name, place.dataset)),
            );
        }
        if self.runtime_vault_pool().is_some() {
            out.push(dataset(name, super::vault::RUNTIME_DATASET));
        }
        out
    }

    /// How much of the machine's memory ZFS's cache, the ARC, may hold at
    /// most, in per cent ([`ARC_SHARE`]): half -- and where PostgreSQL runs
    /// beside it, half of what its shared buffers leave, or a quarter where
    /// they are a size rather than a share. Derived, never written (§6a).
    #[must_use]
    pub fn arc_share(&self) -> u8 {
        use super::units::Memory;
        match self
            .postgres
            .as_ref()
            .map(|postgres| postgres.value.memory())
        {
            None => ARC_SHARE,
            Some(Memory::Share(share)) => (100 - share.percent().min(100)) / 2,
            Some(Memory::Size(_)) => ARC_SHARE_BESIDE_A_SIZE,
        }
    }
}

/// The ARC's share of the machine's memory where nothing else runs that
/// keeps a cache of its own: half. OpenZFS's own default on Linux was that
/// until 2.3, which raised it to all but a gibibyte; atomos keeps the half,
/// because the ARC is not the kernel's page cache and gives memory back
/// later than the page cache does, and a machine that keeps half its memory
/// for zRAM's compressed swap (Q-229) would otherwise have its programs
/// pushed out by a cache.
pub const ARC_SHARE: u8 = 50;

/// The ARC's share where PostgreSQL runs beside it with shared buffers of a
/// size, whose share of the machine is not known before it starts: a
/// quarter.
pub const ARC_SHARE_BESIDE_A_SIZE: u8 = 25;

/// `Location::UNKNOWN` reports line 0, which is how everything downstream
/// tells a default apart from something the file actually says — and why a
/// failure derived from a default says so instead of pointing at a line.
fn default_mirrored() -> Spanned<bool> {
    Spanned::new(
        true,
        serde_saphyr::Location::UNKNOWN,
        serde_saphyr::Location::UNKNOWN,
    )
}

/// Paths the image owns, with everything inside them. The root filesystem is
/// a read-only squashfs in RAM, and mounting data over any of these hides the
/// system that is running -- dpkg's database among it, which every package's
/// record and every claim about one is read from. And the places atomos
/// mounts datasets of its own, the journal's (Q-136), its sealing key's
/// (Q-439), the runtime vault's (Q-128) and each place the services keep
/// state in (decision 0094).
const SYSTEM_PATHS: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/proc",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var/lib/atomos-journal-sealing",
    "/var/lib/atomos-keyring",
    "/var/lib/atomos-feeds",
    "/var/lib/dpkg",
    "/var/lib/kea",
    "/var/log/journal",
];

/// Directories that hold the image's own files and room for data beside
/// them: a directory below one is a place for a mount, the directory itself
/// is not. A mount at /var/lib hides dpkg's database as surely as one at
/// /var/lib/dpkg.
const SYSTEM_PARENTS: &[&str] = &["/", "/var", "/var/lib"];

/// The path of the image's a mount at `mount` would hide, and whether the
/// mount is that path itself rather than inside it; `None` for a place data
/// may be mounted.
pub(crate) fn hides_the_system(mount: &str) -> Option<(&'static str, bool)> {
    if let Some(parent) = SYSTEM_PARENTS.iter().find(|parent| **parent == mount) {
        return Some((parent, true));
    }
    SYSTEM_PATHS
        .iter()
        .find_map(|system| match mount.strip_prefix(system) {
            Some("") => Some((*system, true)),
            Some(rest) if rest.starts_with('/') => Some((*system, false)),
            _ => None,
        })
}

/// Check every pool on its own terms.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, pools: &[Pool]) -> Result<(), Error> {
    for pool in pools {
        validate_pool_name(path, &pool.name)?;
        validate_disk_count(path, pool)?;
        for dataset in &pool.datasets {
            validate_dataset_name(path, &dataset.name)?;
            let mounted_at = &dataset.path;
            super::validate_absolute_path(path, mounted_at, DATASET_PATH)?;
            super::mounts::validate_mount_point(path, mounted_at, DATASET_PATH)?;
        }
    }
    Ok(())
}

/// The name becomes the pool's, which ZFS allows more characters than this
/// grammar and 255 of them -- kept to one grammar and much shorter here so it
/// stays readable in `zpool list`, and to [`LONGEST_POOL_NAME`], so that each
/// member's partition can be named for it (Q-370). Not one of the words ZFS reads as a kind
/// of device in a pool's layout, nor a name that begins with one, nor one
/// that begins as a Solaris disk's (`c0`): `zpool create` refuses each.
fn validate_pool_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "pools.name",
        name,
        LONGEST_POOL_NAME,
        "becomes the pool's name, in zpool list, and its disks' partitions are named for it, \
         which a GPT holds 36 characters of; name the pool by what it holds",
    )?;
    let word = &name.value;
    let reserved = RESERVED_POOL_NAMES
        .iter()
        .find(|reserved| word.starts_with(**reserved))
        .map(|reserved| format!("a name ZFS keeps: it begins with {reserved:?}"))
        .or_else(|| {
            (word.len() > 1 && word.starts_with('c') && word.as_bytes()[1].is_ascii_digit()).then(
                || "a name ZFS keeps: it begins as a Solaris disk's, c and a digit".to_owned(),
            )
        })
        .or_else(|| (word == "log").then(|| "a name ZFS keeps for a pool's log".to_owned()));
    let Some(problem) = reserved else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "pools.name".to_owned(),
        problem,
        expected: "a name that is no word of a pool's layout and does not begin with one"
            .to_owned(),
        found: format!("{word:?}"),
        remedy: "zpool create refuses the words of a pool's layout as a pool's name; name the \
                 pool by what it holds"
            .to_owned(),
    }
    .at())
}

/// The words of a pool's layout, which ZFS refuses as the start of a pool's
/// name.
const RESERVED_POOL_NAMES: &[&str] = &["mirror", "raidz", "draid", "spare"];

/// A name by the one grammar, and none of atomos's own: the journal,
/// PostgreSQL and the vault's runtime half keep datasets named `atomos-` on
/// the first pool.
fn validate_dataset_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "pools.datasets.name",
        name,
        super::units::NAME,
        "names the dataset <pool>/<name>, which is mounted",
    )?;
    if !name.value.starts_with("atomos-") {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "pools.datasets.name".to_owned(),
        problem: "a name atomos keeps for its own datasets".to_owned(),
        expected: "a name that does not begin with atomos-".to_owned(),
        found: format!("{:?}", name.value),
        remedy: "atomos keeps the journal, PostgreSQL's data and the vault's runtime half in \
                 datasets named atomos- on the first pool; name this one by what it holds"
            .to_owned(),
    }
    .at())
}

/// One disk is a pool. Zero is not, and a number large enough to be a typo is
/// more likely a typo than a plan.
fn validate_disk_count(path: &str, pool: &Pool) -> Result<(), Error> {
    const MAX_DISKS: u32 = 64;
    if (1..=MAX_DISKS).contains(&pool.disks.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&pool.disks),
        field: "pools.disks".to_owned(),
        problem: if pool.disks.value == 0 {
            "a pool with no disks".to_owned()
        } else {
            "more disks than a machine plausibly has".to_owned()
        },
        expected: format!("between 1 and {MAX_DISKS}"),
        found: pool.disks.value.to_string(),
        remedy: "this is the minimum the installer will accept when assigning real disks, not \
                 a description of any particular machine"
            .to_owned(),
    }
    .at())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, proptest};

    use super::{MODELLED_OPENZFS, hides_the_system, least_holding, pool_size, reservable};

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    #[test]
    fn no_dataset_is_mounted_over_a_place_the_services_keep_state_in() {
        // Decision 0094: every place's dataset is the image's, and one a
        // configuration declares there would hide what a service keeps.
        for place in crate::state::PLACES {
            let path = place.path;
            assert!(
                hides_the_system(path).is_some_and(|(hidden, itself)| hidden == path && itself),
                "{path}"
            );
            assert!(
                hides_the_system(&format!("{path}/below")).is_some(),
                "{path}"
            );
        }
    }

    /// A machine whose first pool is `data`, of `disks` members `mirrored`
    /// or not, its journal sized `journal` where it is said, and -- where
    /// `vault` says -- encrypted with a key of the vault's, opened at boot,
    /// so that it keeps the runtime vault there too.
    fn pooled(
        (disks, mirrored): (u32, bool),
        journal: Option<&str>,
        vault: bool,
    ) -> crate::schema::Config {
        let encrypted = if vault { "    encrypted: true\n" } else { "" };
        let mut source = format!(
            "pools:\n  - name: data\n    disks: {disks}\n    \
             mirrored: {mirrored}\n{encrypted}    datasets:\n      - name: srv\n        \
             path: /srv\n  - name: tank\n    disks: 1\n    mirrored: false\n    \
             datasets:\n      - name: more\n        path: /more\n"
        );
        if let Some(size) = journal {
            source.push_str("journal:\n  size: ");
            source.push_str(size);
            source.push('\n');
        }
        if vault {
            source.push_str("vault:\n  unlock: passphrase\n");
        }
        crate::project::alone("gw.atomos.yaml", "gw", &source).expect("the fixture reads")
    }

    /// [`pooled`] of one disk.
    fn config(journal: Option<&str>, vault: bool) -> crate::schema::Config {
        pooled((1, false), journal, vault)
    }

    #[test]
    fn a_pool_s_room_is_what_openzfs_leaves_of_its_partition() {
        // Worked by hand from OpenZFS 2.4.5's arithmetic: 512 MiB less
        // 4.5 MiB of labels is thirty-one metaslabs of 16 MiB -- the
        // sixteenth's width less one -- less the slop's 128 MiB and the
        // metadata's 32 MiB.
        assert_eq!(MODELLED_OPENZFS, "2.4.5");
        assert_eq!(pool_size(512 * MIB, 1), 496 * MIB);
        assert_eq!(reservable(512 * MIB, 1), 336 * MIB);
        // A gibibyte: thirty-one of 32 MiB.
        assert_eq!(pool_size(GIB, 1), 992 * MIB);
        assert_eq!(reservable(GIB, 1), 832 * MIB);
        // The disk `atomos test` stood in for a member until now, a GiB with
        // its table: the same thirty-one, so 832 MiB -- where a journal
        // sized 1 GiB was refused its reservation (stage 3 at 6004d425).
        let stood_in = 2_095_071 * 512;
        assert_eq!(reservable(stood_in, 1), 832 * MIB);
        // 64 MiB: metaslabs of 2 MiB would make sixteen, but none is less
        // than a block of 16 MiB: three of them, half of it the slop's.
        assert_eq!(pool_size(64 * MIB, 1), 48 * MIB);
        assert_eq!(reservable(64 * MIB, 1), 0);
        // Sixty-four metaslabs of 512 MiB give the embedded log none: only
        // a device of more does. A thirty-second of the pool kept back.
        let sixty_four = 32 * GIB + 4608 * 1024;
        assert_eq!(pool_size(sixty_four, 1), 32 * GIB);
        assert_eq!(reservable(sixty_four, 1), 32 * GIB - GIB - 32 * MIB);
        // Sixty-five: one is the embedded log's, counted in the size `zpool`
        // says, no dataset's, and half the slop is given back for it.
        let sixty_five = sixty_four + 512 * MIB;
        assert_eq!(pool_size(sixty_five, 1), 32 * GIB + 512 * MIB);
        assert_eq!(
            reservable(sixty_five, 1),
            32 * GIB - (GIB - 512 * MIB) - 32 * MIB
        );
        // 100 GiB: 199 metaslabs of 512 MiB, one the embedded log's, and a
        // thirty-second of the rest kept back, less half the log's.
        assert_eq!(pool_size(100 * GIB, 1), 199 * 512 * MIB);
        assert_eq!(
            reservable(100 * GIB, 1),
            198 * 512 * MIB - (198 * 512 / 32 - 512) * MIB - 32 * MIB
        );
        // 4 PiB: past 131,072 metaslabs of 16 GiB, 131,071 of 32 GiB, one
        // the embedded log's; the slop at its most, 128 GiB, less the log.
        let large = 1u64 << 52;
        assert_eq!(pool_size(large, 1), large - 32 * GIB);
        assert_eq!(
            reservable(large, 1),
            large - 64 * GIB - (128 * GIB - 32 * GIB) - 32 * MIB
        );
        assert!(pool_size(1 << 62, 1) > (1 << 62) / 100 * 99);
        // Nothing is no pool, and a partition smaller than its labels none.
        assert_eq!(reservable(0, 1), 0);
        assert_eq!(reservable(4 * MIB, 1), 0);
    }

    #[test]
    fn a_stripe_s_room_is_all_its_devices_and_a_mirror_s_one_member_s() {
        // Two devices of 512 MiB: sixty-two metaslabs, the slop kept once.
        assert_eq!(pool_size(512 * MIB, 2), 992 * MIB);
        assert_eq!(reservable(512 * MIB, 2), 832 * MIB);
        // As `atomos-pools` lays members out: each its own device unmirrored;
        // mirrored, a mirror of each two, an odd one out a spare.
        for (disks, mirrored, devices) in [
            (1, false, 1),
            (3, false, 3),
            (2, true, 1),
            (3, true, 1),
            (4, true, 2),
            (5, true, 2),
        ] {
            let config = pooled((disks, mirrored), None, false);
            let first = config.journal_pool().expect("a pool");
            assert_eq!(first.top_level_devices(), devices, "{disks} {mirrored}");
        }
        // A journal of 1 GiB and the runtime vault's 64 MiB: a mirror's
        // member holds them all, a stripe's or a mirror of two pairs' its
        // share -- each a mebibyte less would not.
        for (layout, least) in [((2, true), 1285), ((2, false), 645), ((4, true), 645)] {
            let sized = pooled(layout, Some("1GiB"), true);
            assert_eq!(sized.least_member("data"), Some(least * MIB), "{layout:?}");
            let devices = u64::from(layout.0 / if layout.1 { 2 } else { 1 });
            let short = (least - 1) * MIB;
            assert!(reservable(short, devices) < sized.reserved_on(short));
        }
        // The size `zpool` says is every device's: the tenth with it.
        assert_eq!(
            pooled((2, false), None, false).reserved_on(512 * MIB),
            992 * MIB / 10
        );
    }

    #[test]
    fn a_journal_sized_by_hand_needs_a_partition_that_keeps_it() {
        // 1 GiB and the runtime vault's 64 MiB: twenty metaslabs of 64 MiB,
        // the least past 1 GiB of a partition, kept less 160 MiB.
        let sized = config(Some("1GiB"), true);
        assert_eq!(sized.least_member("data"), Some(1285 * MIB));
        assert!(reservable(1285 * MIB, 1) >= sized.reserved_on(1285 * MIB));
        assert!(reservable(1284 * MIB, 1) < sized.reserved_on(1284 * MIB));
        assert_eq!(sized.reserved_on(1285 * MIB), (1024 + 64) * MIB);
        // The second pool keeps nothing of the journal's.
        assert_eq!(
            sized.least_member("tank"),
            Some(crate::schema::vm::MINIMUM_POOL)
        );
        // A journal sized by the pool -- a tenth, at most 4 GiB -- fits in
        // the least partition a pool is, and with it the runtime vault's.
        let tenth = config(None, true);
        assert_eq!(
            tenth.least_member("data"),
            Some(crate::schema::vm::MINIMUM_POOL)
        );
        assert_eq!(tenth.reserved_on(512 * MIB), 496 * MIB / 10 + 64 * MIB);
        assert_eq!(tenth.reserved_on(1 << 50), 4 * GIB + 64 * MIB);
        assert_eq!(config(None, false).reserved_on(512 * MIB), 496 * MIB / 10);
        // Without a pool, nothing is reserved and any pool is the least.
        let none = crate::project::alone("gw.atomos.yaml", "gw", "").expect("reads");
        assert_eq!(none.reserved_on(GIB), 0);
        assert_eq!(
            none.least_member("data"),
            Some(crate::schema::vm::MINIMUM_POOL)
        );
        // And a reservation no partition holds is said as none.
        assert_eq!(least_holding(1, |_| u64::MAX), None);
    }

    proptest! {
        #[test]
        fn a_larger_partition_never_holds_less(
            smaller in 0u64..(1 << 44),
            more in 0u64..(1 << 44),
            devices in 1u64..=64,
        ) {
            // What the search for the least partition stands on.
            let larger = smaller + more;
            prop_assert!(pool_size(smaller, devices) <= pool_size(larger, devices));
            prop_assert!(reservable(smaller, devices) <= reservable(larger, devices));
        }

        #[test]
        fn the_least_member_keeps_the_journal_and_one_mebibyte_less_does_not(
            mebibytes in 64u64..(64 << 10),
            vault: bool,
            disks in 1u32..=8,
            mirrored: bool,
        ) {
            // A mirror of one disk is refused: it could not repair.
            let layout = (disks, mirrored && disks > 1);
            let sized = pooled(layout, Some(&format!("{mebibytes}MiB")), vault);
            let devices = sized.journal_pool().expect("a pool").top_level_devices();
            let least = sized.least_member("data").expect("a partition holds it");
            prop_assert!(least.is_multiple_of(MIB));
            prop_assert!(reservable(least, devices) >= sized.reserved_on(least));
            prop_assert!(
                least == crate::schema::vm::MINIMUM_POOL
                    || reservable(least - MIB, devices) < sized.reserved_on(least - MIB)
            );
        }
    }
}
