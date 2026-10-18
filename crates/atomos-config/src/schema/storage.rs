// SPDX-License-Identifier: Apache-2.0

//! Pools and the subvolumes mounted from them.
//!
//! btrfs only, and no swap. The root filesystem is a RAM overlay from the UKI
//! and is not described here at all: this block is about the data that has to
//! survive an image being replaced.
//!
//! **No device paths and no serial numbers.** A pool says how many disks it
//! needs; which disks those are is decided by the installer against the machine
//! in front of it, and recorded in the settings file on disk. A configuration
//! that named `/dev/sda` would be a configuration for one machine.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// Everything persistent.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    /// The pools. More than one is normal: `system` and `backup`, say.
    pub pools: Vec<Pool>,
}

/// A set of disks managed as one btrfs filesystem.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    /// Pool name. Becomes the filesystem label, and is how the installer and
    /// the settings file refer to it.
    pub name: Spanned<String>,

    /// How many disks this pool needs. The installer refuses an assignment
    /// with fewer.
    pub disks: Spanned<u32>,

    /// Whether a checksum error must be *repairable*, not merely detectable.
    ///
    /// Defaults to **true**, which is why a single-disk pool has to turn it
    /// off by name: btrfs can only heal from a second good copy, so one disk
    /// means errors are found and not fixed. §12 says the safe setting is the
    /// default and the unsafe one is explicit.
    #[serde(default = "default_enforce_integrity")]
    pub enforce_integrity: Spanned<bool>,

    /// Encryption, below btrfs so that checksums and self-healing survive.
    /// Off unless asked for. Kept with where it was written, so that a claim
    /// about it can point there; read it through [`Pool::is_encrypted`].
    #[serde(default)]
    pub encrypted: Option<Spanned<bool>>,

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
}

/// One subvolume and its mount point.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subvolume {
    /// Subvolume name inside the pool.
    pub name: Spanned<String>,

    /// Absolute path it is mounted at -- or nothing, for a subvolume a
    /// service names with `subvolume`: it is then mounted where that service
    /// keeps its state, and the operator never works the path out (Q-093).
    #[serde(default)]
    pub mount: Option<Spanned<String>>,
}

/// A subvolume, and the path it is mounted at: where its own `mount` says,
/// or -- for one a service names -- where that service keeps its state.
#[derive(Debug)]
pub struct Mounted<'a> {
    /// The pool it is in.
    pub pool: &'a Pool,
    /// The subvolume.
    pub subvolume: &'a Subvolume,
    /// Where it is mounted.
    pub path: String,
    /// Where the configuration says so.
    pub said: crate::error::Location,
    /// The field that says so.
    pub field: &'static str,
}

impl Storage {
    /// Every subvolume that is mounted somewhere, with the path. One with
    /// no `mount` that no service names is mounted nowhere, and the check
    /// step refuses it -- as it refuses a name two pools' subvolumes share,
    /// which no service is taken to mean either of.
    #[must_use]
    pub fn mounted<'a>(&'a self, services: &'a [super::Service]) -> Vec<Mounted<'a>> {
        let called = |name: &str| {
            self.pools
                .iter()
                .flat_map(|pool| &pool.subvolumes)
                .filter(|subvolume| subvolume.name.value == name)
                .count()
        };
        let mut out = Vec::new();
        for pool in &self.pools {
            for subvolume in &pool.subvolumes {
                if let Some(mount) = &subvolume.mount {
                    out.push(Mounted {
                        pool,
                        subvolume,
                        path: mount.value.clone(),
                        said: at(mount),
                        field: "storage.pools.subvolumes.mount",
                    });
                    continue;
                }
                for service in services {
                    let Some(named) = &service.subvolume else {
                        continue;
                    };
                    if named.value == subvolume.name.value && called(&named.value) == 1 {
                        out.push(Mounted {
                            pool,
                            subvolume,
                            path: service.state_path(),
                            said: at(named),
                            field: "services.subvolume",
                        });
                    }
                }
            }
        }
        out
    }
}

/// `Location::UNKNOWN` reports line 0, which is how everything downstream
/// tells a default apart from something the file actually says — and why a
/// failure derived from a default says so instead of pointing at a line.
fn default_enforce_integrity() -> Spanned<bool> {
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
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, storage: &Storage) -> Result<(), ConfigError> {
    for pool in &storage.pools {
        validate_pool_name(path, &pool.name)?;
        validate_disk_count(path, pool)?;
        for subvolume in &pool.subvolumes {
            validate_subvolume_name(path, &subvolume.name)?;
            if let Some(mount) = &subvolume.mount {
                super::validate_absolute_path(path, mount, "storage.pools.subvolumes.mount")?;
                super::mounts::validate_mount_point(path, mount, "storage.pools.subvolumes.mount")?;
            }
        }
    }
    Ok(())
}

/// The name becomes a filesystem label, which has its own character set and a
/// length limit of 255 -- kept much shorter here so it stays readable in
/// `lsblk` output.
fn validate_pool_name(path: &str, name: &Spanned<String>) -> Result<(), ConfigError> {
    if is_identifier(&name.value, 32) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "storage.pools.name".to_owned(),
        problem: "not a usable pool name".to_owned(),
        expected: "1 to 32 characters of a-z, 0-9 and underscore, starting with a letter"
            .to_owned(),
        found: format!("{:?}", name.value),
        remedy: "the name becomes the filesystem label and appears in lsblk; name the pool by \
                 what it holds"
            .to_owned(),
    }
    .at())
}

fn validate_subvolume_name(path: &str, name: &Spanned<String>) -> Result<(), ConfigError> {
    if is_identifier(&name.value, 64) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "storage.pools.subvolumes.name".to_owned(),
        problem: "not a usable subvolume name".to_owned(),
        expected: "1 to 64 characters of a-z, 0-9 and underscore, starting with a letter"
            .to_owned(),
        found: format!("{:?}", name.value),
        remedy: "the name appears in the mount source as subvol=<name>".to_owned(),
    }
    .at())
}

/// One disk is a pool. Zero is not, and a number large enough to be a typo is
/// more likely a typo than a plan.
fn validate_disk_count(path: &str, pool: &Pool) -> Result<(), ConfigError> {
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

fn is_identifier(value: &str, max: usize) -> bool {
    let mut chars = value.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && value.len() <= max
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}
