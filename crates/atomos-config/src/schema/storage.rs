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
    /// Off unless asked for.
    #[serde(default)]
    pub encrypted: bool,

    /// What is mounted from this pool, and where.
    #[serde(default)]
    pub subvolumes: Vec<Subvolume>,
}

/// One subvolume and its mount point.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subvolume {
    /// Subvolume name inside the pool.
    pub name: Spanned<String>,

    /// Absolute path it is mounted at.
    pub mount: Spanned<String>,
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

/// Paths the image owns. The root filesystem is a read-only squashfs in RAM,
/// and mounting data over any of these hides the system that is running.
pub(crate) const SYSTEM_PATHS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/run", "/sbin",
    "/sys", "/usr",
];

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
            validate_mount(path, &subvolume.mount)?;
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

/// An absolute, normalised path. Relative paths and `..` are rejected here
/// rather than normalised, because a mount point that needs normalising is one
/// the reader and the system may disagree about.
fn validate_mount(path: &str, mount: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &mount.value;
    let ok = value.starts_with('/')
        && !value.contains("//")
        && !value.split('/').any(|part| part == "." || part == "..")
        && (value == "/" || !value.ends_with('/'));
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(mount),
        field: "storage.pools.subvolumes.mount".to_owned(),
        problem: "not a usable mount point".to_owned(),
        expected: "an absolute, normalised path such as /srv or /var/lib/postgresql".to_owned(),
        found: format!("{value:?}"),
        remedy: "no relative paths, no `.` or `..`, no doubled or trailing slash: a path that \
                 needs normalising is one the reader and the system can disagree about"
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
