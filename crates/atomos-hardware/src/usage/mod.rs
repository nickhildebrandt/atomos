// SPDX-License-Identifier: Apache-2.0

//! What the machine's memory holds now, read so that a person understands
//! it: the memory installed and what the system can use of it, and the
//! parts of it -- reserved at the start, in use by the programs, the
//! graphics and the system, kept free, named by no counter, the cache the
//! system gives back, free -- which add up to all of it ([`breakdown`]);
//! with the swap, and how long the tasks waited for memory ([`stalled`]),
//! which says a shortage where the parts say only how the memory is used.
//!
//! | What | Where the kernel says it | Why there |
//! | --- | --- | --- |
//! | The account | `/proc/meminfo` ([`account`]), by its one parser | The kernel's own figures, every user's to read |
//! | The programs' | each group at the top of the control groups' hierarchy (`/sys/fs/cgroup/<group>`): what it holds and of that the kernel's for it, by the one reader of a group's memory (`atomos_syscall_process::control_group::Group::memory_holding`) | A group's `memory.stat` is every user's to read, while another user's processes' are not; summed over the hierarchy's top, every process's memory is counted once, the apps', the services' and the session's alike, as the test admission and the builds count a group's |
//! | The graphics drivers' | `mem_info_gtt_used` of each card in `/sys/class/drm` that has it (AMD's `amdgpu`) | The system memory a driver holds for the card outside every group, which no line of the account counts |
//! | The ZFS cache | `/proc/spl/kstat/zfs/arcstats` ([`crate::zfs`]) | What OpenZFS gives back, which `MemAvailable` does not count |
//! | The installed memory | the firmware's Memory Devices ([`crate::installed`]) | The figure on the box |
//! | The stalls | `/proc/pressure/memory` ([`PRESSURE`]), by the one reader of a pressure file (`atomos_syscall_process::control_group::pressure`) | The kernel's own measure of a shortage |
//!
//! Every file is read under a root, `/` on a machine, so that a test can
//! lay out a machine of its own; none is root's alone, so a person's
//! program reads the memory as root's does. The installed memory is read
//! once ([`crate::installed::read`]) and handed in, since no module comes
//! or goes while the machine runs.

pub mod account;
pub mod breakdown;

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall_process::control_group::{self, Group, Holding, pressure};

use self::account::{Account, Unaccounted};
use self::breakdown::{Breakdown, Readings};
use crate::inventory::{Unread, bytes, entries, malformed};

/// Where the kernel gives its account of the memory, under the root.
pub const MEMINFO: &str = "proc/meminfo";

/// Where the kernel says how long the machine's tasks waited for memory,
/// under the root.
pub const PRESSURE: &str = "proc/pressure/memory";

/// The time the tasks waited for memory since the start: the `total` of
/// each line of the pressure file, which the runtime catalogue's
/// `memory-pressure` judges by its `full`
/// (`atomos_catalogue::runtime::evaluate::memory_pressure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stalled {
    /// Any task waited (`some`).
    pub some: Duration,
    /// Every task with work waited at once (`full`).
    pub full: Duration,
}

/// Where cgroup v2's hierarchy is mounted, under the root.
const GROUPS: &str = "sys/fs/cgroup";

/// The graphics cards, under the root.
const CARDS: &str = "sys/class/drm";

/// What the machine's memory holds now; nothing, by default, as a test
/// lays a machine of no memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Memory {
    /// The readings its parts are made of.
    pub readings: Readings,
    /// How long the tasks waited for memory since the start; none where
    /// the kernel keeps no pressure stall information.
    pub stalled: Option<Stalled>,
}

impl Memory {
    /// Its parts.
    #[must_use]
    pub fn breakdown(&self) -> Breakdown {
        Breakdown::of(&self.readings)
    }
}

/// Why the memory was not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the kernel's could not be read, or says what the kernel
    /// does not write there.
    #[error(transparent)]
    Unread(#[from] Unread),
    /// The kernel's account is not one the parts can be made of.
    #[error("{} is no account of the memory", path.display())]
    Unaccounted {
        /// Where.
        path: PathBuf,
        /// Why not.
        #[source]
        source: Unaccounted,
    },
    /// A group's memory could not be read.
    #[error(transparent)]
    Group(#[from] control_group::Error),
}

/// What the memory of the machine whose root is `root` holds now, its
/// installed memory `installed` as read once ([`crate::installed::read`]).
///
/// # Errors
///
/// [`Error`] naming the file that could not be read or says what the
/// kernel does not write there: a machine's memory is never said from
/// less than its account.
pub fn read(root: &Path, installed: Option<u64>) -> Result<Memory, Error> {
    let path = root.join(MEMINFO);
    let said = bytes(&path)?.ok_or_else(|| Unread::File {
        path: path.clone(),
        source: std::io::ErrorKind::NotFound.into(),
    })?;
    let account = Account::read(&said).map_err(|source| Error::Unaccounted { path, source })?;
    Ok(Memory {
        readings: Readings {
            account,
            installed,
            groups: groups(root)?,
            graphics: graphics(root)?,
            arc: crate::zfs::of(root)?,
        },
        stalled: stalled(root)?,
    })
}

/// What the groups at the top of the hierarchy under `root` hold, summed:
/// none where none of them shows the memory controller -- no hierarchy,
/// or one not handed it. A group without the controller, or one that went
/// while it was read, holds none.
///
/// # Errors
///
/// [`control_group::Error`] where a group's memory is there and cannot be
/// read.
pub fn groups(root: &Path) -> Result<Option<Holding>, Error> {
    let top = root.join(GROUPS);
    let mut sum: Option<Holding> = None;
    for name in entries(&top, true)? {
        let at = top.join(&name);
        if !at.is_dir() {
            continue;
        }
        // A group without the controller has no files of it, as one that
        // went while it was read has none.
        let holding = match Group::at(at).memory_holding() {
            Ok(holding) => holding,
            Err(control_group::Error::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let before = sum.unwrap_or_default();
        sum = Some(Holding {
            held: before.held.saturating_add(holding.held),
            kernel: before.kernel.saturating_add(holding.kernel),
        });
    }
    Ok(sum)
}

/// What the graphics cards' drivers under `root` hold of the system's
/// memory outside the groups, in bytes: `mem_info_gtt_used` of each card
/// that has it, summed; none where no card has it.
///
/// # Errors
///
/// [`Unread`] where the cards cannot be listed, or a card's figure is
/// there and cannot be read or is no count.
pub fn graphics(root: &Path) -> Result<Option<u64>, Unread> {
    let cards = root.join(CARDS);
    let mut sum: Option<u64> = None;
    for name in entries(&cards, true)? {
        let card = name.to_str().and_then(|name| name.strip_prefix("card"));
        if !card.is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        }) {
            continue;
        }
        let path = cards.join(&name).join("device/mem_info_gtt_used");
        let Some(said) = bytes(&path)? else {
            continue;
        };
        let said = String::from_utf8_lossy(&said);
        let used = crate::sysfs::count(&said).ok_or_else(|| malformed(&path, &said))?;
        sum = Some(sum.unwrap_or(0).saturating_add(used));
    }
    Ok(sum)
}

/// How long the tasks of the machine under `root` waited for memory since
/// the start: none where the kernel keeps no pressure stall information.
///
/// # Errors
///
/// [`Unread`] where the file is there and cannot be read, is no pressure
/// file, or lacks its `some` or its `full` line.
pub fn stalled(root: &Path) -> Result<Option<Stalled>, Unread> {
    let path = root.join(PRESSURE);
    let Some(said) = bytes(&path)? else {
        return Ok(None);
    };
    let said = String::from_utf8_lossy(&said);
    let read = pressure::read(&said).map_err(|_| malformed(&path, &said))?;
    match (read.some, read.full) {
        (Some(some), Some(full)) => Ok(Some(Stalled {
            some: some.total,
            full: full.total,
        })),
        _ => Err(malformed(&path, &said)),
    }
}

#[cfg(test)]
mod tests;
