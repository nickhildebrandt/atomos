// SPDX-License-Identifier: Apache-2.0

//! Pools and the datasets mounted from them.
//!
//! ZFS only ([decision 0054]), and no swap. The root filesystem is a RAM
//! overlay from the UKI and is not described here at all: this block is about
//! the data that has to survive an image being replaced. What a pool holds is
//! a dataset, mounted where atomos mounts it (`mountpoint=legacy`); the
//! configuration still calls one a `subvolume`, a word that goes with Btrfs
//! (M19.12).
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

/// Everything persistent.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    /// The pools. More than one is normal: `system` and `backup`, say.
    pub pools: Vec<Pool>,
}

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

    /// The former spelling of `mirrored` (Q-337), read as it: what was
    /// asked for is a second copy, and the field says so.
    #[serde(default)]
    pub enforce_integrity: Option<Spanned<bool>>,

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
    pub subvolumes: Vec<Subvolume>,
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
}

/// One dataset of a pool and its mount point: `<pool>/<name>`, mounted at
/// `path`. Called a subvolume, as the configuration still writes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subvolume {
    /// The dataset's name inside the pool.
    pub name: Spanned<String>,

    /// Absolute path it is mounted at: `path`, as a mount's is.
    #[serde(default = "super::former::unwritten")]
    pub path: Spanned<String>,

    /// The former spelling of `path` (Q-331): read as it while the file is
    /// read, and empty after.
    #[serde(default)]
    pub mount: Option<Spanned<String>>,
}

/// The field that says where a subvolume is mounted.
pub const SUBVOLUME_PATH: &str = "storage.pools.subvolumes.path";

impl super::former::Spelled for Storage {
    fn read_former_spellings(
        &mut self,
        path: &str,
        translated: &mut Vec<super::former::Translated>,
    ) -> Result<(), Error> {
        for pool in &mut self.pools {
            super::former::read_as_successor(
                path,
                (
                    "storage.pools.enforce_integrity",
                    pool.enforce_integrity.take(),
                ),
                ("storage.pools.mirrored", &mut pool.mirrored),
                bool::clone,
                translated,
            )?;
        }
        for subvolume in self.pools.iter_mut().flat_map(|pool| &mut pool.subvolumes) {
            super::former::read_as_successor(
                path,
                ("storage.pools.subvolumes.mount", subvolume.mount.take()),
                (SUBVOLUME_PATH, &mut subvolume.path),
                String::clone,
                translated,
            )?;
            super::former::required(
                path,
                SUBVOLUME_PATH,
                &subvolume.path,
                (at(&subvolume.name), "the absolute path it is mounted at"),
            )?;
        }
        Ok(())
    }
}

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

/// The most room the journal's dataset keeps where `journal.size` is not
/// written, in bytes: journald's own most for a journal it sizes itself,
/// which is otherwise a tenth of the filesystem (Q-136).
pub const JOURNAL_RESERVATION_MOST: u64 = 4 << 30;

/// The unit that loads the early key (Q-399) into the datasets an encrypted
/// first pool holds for what starts before the vault opens -- the runtime
/// vault's and the journal's -- given to it as a credential by the early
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
pub struct Dataset<'a> {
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
    /// Why it is mounted, in one line.
    pub because: String,
}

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

impl Dataset<'_> {
    /// Its name as ZFS says it: `<pool>/<name>`.
    #[must_use]
    pub fn zfs_name(&self) -> String {
        dataset(&self.pool.name.value, self.name)
    }
}

/// A subvolume, and the path it is mounted at: where its own `path` says.
#[derive(Debug)]
pub struct Mounted<'a> {
    /// The pool it is in.
    pub pool: &'a Pool,
    /// The subvolume.
    pub subvolume: &'a Subvolume,
    /// Where it is mounted.
    pub path: String,
    /// Where the configuration says so, in [`SUBVOLUME_PATH`].
    pub said: crate::error::Location,
}

impl Storage {
    /// Every subvolume, with where it is mounted.
    #[must_use]
    pub fn mounted(&self) -> Vec<Mounted<'_>> {
        self.pools
            .iter()
            .flat_map(|pool| {
                pool.subvolumes.iter().map(move |subvolume| Mounted {
                    pool,
                    subvolume,
                    path: subvolume.path.value.clone(),
                    said: at(&subvolume.path),
                })
            })
            .collect()
    }
}

impl super::Config {
    /// Every dataset atomos mounts at boot, pool by pool: each one the
    /// configuration declares, at its `path`; and on the first pool, the
    /// journal's (Q-136) and, where PostgreSQL runs, its databases' (Q-141),
    /// neither of which anything runs from. Each encrypted where its pool
    /// is, with the pool's key -- but the journal's, with the early key
    /// ([`Key::Early`]): journald moves the journal onto it while the
    /// machine starts, before the keyring that gives the pool its key can.
    /// Not the runtime vault's, which the keyring's unit mounts (Q-128), and
    /// which has the early key too ([`Self::early_datasets`]).
    #[must_use]
    pub fn datasets(&self) -> Vec<Dataset<'_>> {
        let Some(storage) = &self.storage else {
            return Vec::new();
        };
        let mut out: Vec<Dataset<'_>> = storage
            .pools
            .iter()
            .flat_map(|pool| {
                pool.subvolumes.iter().map(move |subvolume| Dataset {
                    pool,
                    name: &subvolume.name.value,
                    path: &subvolume.path.value,
                    noexec: false,
                    encrypted: pool.is_encrypted().then_some(Key::Pool),
                    because: format!(
                        "The dataset {} of the pool {}",
                        subvolume.name.value, pool.name.value
                    ),
                })
            })
            .collect();
        if let Some(pool) = self.journal_pool() {
            out.push(Dataset {
                pool,
                name: super::journal::DATASET,
                path: super::journal::DIRECTORY,
                noexec: true,
                encrypted: pool.is_encrypted().then_some(Key::Early),
                because: format!(
                    "The journal, in a dataset of its own on the pool {}",
                    pool.name.value
                ),
            });
        }
        if let Some(pool) = self.postgres_pool() {
            out.push(Dataset {
                pool,
                name: super::postgres::DATASET,
                path: super::postgres::DIRECTORY,
                noexec: true,
                encrypted: pool.is_encrypted().then_some(Key::Pool),
                because: format!(
                    "PostgreSQL's databases, in a dataset of their own on the pool {}",
                    pool.name.value
                ),
            });
        }
        out
    }

    /// The datasets of the pool `pool` its backup takes (M19.6), each with
    /// where it is mounted, in the order [`Self::datasets`] gives them:
    /// every one atomos mounts from it, and the runtime vault's where the
    /// pool keeps it (Q-128) -- every dataset atomos makes there, so that a
    /// restore gives the machine back all it kept. None for a pool the
    /// configuration does not declare.
    #[must_use]
    pub fn backed_up(&self, pool: &str) -> Vec<(&str, &str)> {
        let mut out: Vec<(&str, &str)> = self
            .datasets()
            .into_iter()
            .filter(|one| one.pool.name.value == pool)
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
    /// tenth of the pool, at most [`JOURNAL_RESERVATION_MOST`] -- and the
    /// runtime vault's where the machine keeps one, [`KEYRING_RESERVATION`].
    /// None without a pool.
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
        out
    }

    /// The datasets the early key opens (Q-399), as ZFS names them: the
    /// journal's, and the runtime vault's where the machine keeps one --
    /// each needed before the vault is open. None where no pool has an
    /// early key.
    #[must_use]
    pub fn early_datasets(&self) -> Vec<String> {
        let Some(pool) = self.early_key_pool() else {
            return Vec::new();
        };
        let name = &pool.name.value;
        let mut out = vec![dataset(name, super::journal::DATASET)];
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
/// record and every claim about one is read from. And the two places atomos
/// mounts subvolumes of its own, the journal's (Q-136) and the runtime
/// vault's (Q-128).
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
    "/var/lib/atomos-keyring",
    "/var/lib/dpkg",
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
pub(super) fn validate(path: &str, storage: &Storage) -> Result<(), Error> {
    for pool in &storage.pools {
        validate_pool_name(path, &pool.name)?;
        validate_disk_count(path, pool)?;
        for subvolume in &pool.subvolumes {
            validate_subvolume_name(path, &subvolume.name)?;
            let mounted_at = &subvolume.path;
            super::validate_absolute_path(path, mounted_at, SUBVOLUME_PATH)?;
            super::mounts::validate_mount_point(path, mounted_at, SUBVOLUME_PATH)?;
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
        "storage.pools.name",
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
        field: "storage.pools.name".to_owned(),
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
fn validate_subvolume_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "storage.pools.subvolumes.name",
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
        field: "storage.pools.subvolumes.name".to_owned(),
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
        field: "storage.pools.disks".to_owned(),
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
