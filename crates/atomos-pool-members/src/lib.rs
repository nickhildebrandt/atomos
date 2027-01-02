// SPDX-License-Identifier: Apache-2.0

//! Which partitions are the members of a pool the machine creates at its
//! first start (Q-370), as atomos marks and lists them: the knowledge
//! `atomos-pools-model` decides a pool by, and every crate that marks a
//! member -- the build, `atomos install`, the installer -- or finds one
//! reads, without the pools' decisions.
//!
//! A partition is a member of the pool `data` only where the build or the
//! installer marked it so -- the GPT type [`MEMBER_TYPE`], atomos's own,
//! and the name `data:<n>`, its number among the pool's [`member`]s -- and
//! listed it, by its partition GUID and what carries its disk, on the ESP
//! ([`members`]). The machine shows its disks where [`Places`] says, and each
//! partition's entry is read off its disk's table ([`tables`]). The GUID of
//! each pool the machine created is kept beside the list ([`record`]), read
//! and replaced here alone.
//!
//! Which disks atomos holds whole ([`held`], roadmap M7.92) is known by the
//! same marks: the disk the machine started from and its pools' members'
//! disks, where every partition is one the installer recorded laying out
//! ([`laid`]) -- the disks atomos gives its self-tests, and no other.
//!
//! A member's name, read back as its pool and number, and the line the list
//! names it by:
//!
//! ```
//! use atomos_pool_members::{member, member_of, members};
//!
//! let name = member("data", 2);
//! assert_eq!(name, "data:2");
//! assert_eq!(member_of(&name), Some(("data", 2)));
//! let listed = members::read("data:2 3b2f8c1e-0000-4000-8000-000000000002 internal\n")?;
//! assert_eq!((listed[0].pool.as_str(), listed[0].number), ("data", 2));
//! assert_eq!(listed[0].transport, members::Transport::Internal);
//! # Ok::<(), members::Malformed>(())
//! ```

#![forbid(unsafe_code)]

pub mod held;
pub mod laid;
pub mod members;
pub mod record;
pub mod tables;

use std::path::{Path, PathBuf};

/// The GPT type of a partition that is a member of an atomos pool, created
/// on the machine at its first start (Q-370): atomos's own, drawn once.
pub const MEMBER_TYPE: &str = "a9bfc33b-a71f-4296-b2bf-445dbabb14dc";

/// [`MEMBER_TYPE`] in the order a GPT stores it: its first three groups
/// backwards.
pub const MEMBER_TYPE_STORED: [u8; 16] = [
    0x3b, 0xc3, 0xbf, 0xa9, 0x1f, 0xa7, 0x96, 0x42, 0xb2, 0xbf, 0x44, 0x5d, 0xba, 0xbb, 0x14, 0xdc,
];

/// The longest name of a pool whose members' names a GPT entry holds: an
/// entry holds 36 characters, and a member's name is the pool's, a colon and
/// its number, at most two digits.
pub const LONGEST_POOL: usize = 32;

/// The name of the `number`th member of the pool `pool`, counted from one:
/// what the build and the installer write as its partition's name.
#[must_use]
pub fn member(pool: &str, number: u32) -> String {
    format!("{pool}:{number}")
}

/// The pool and the number a partition's name says it is a member of, or
/// nothing for a name that is no member's.
#[must_use]
pub fn member_of(name: &str) -> Option<(&str, u32)> {
    let (pool, number) = name.rsplit_once(':')?;
    let number: u32 = number.parse().ok().filter(|number| *number > 0)?;
    (!pool.is_empty() && number.to_string().len() == name.len() - pool.len() - 1)
        .then_some((pool, number))
}

/// Where the machine shows its disks -- the kernel's block devices, and the
/// devices' own files -- where it keeps the list of its pools' members, the
/// GUID of each pool it created and the record of the partitions atomos
/// laid out, and where the firmware's variables say the partition it
/// started from: in one place, which a test points at a directory of its
/// own.
#[derive(Debug, Clone)]
pub struct Places {
    /// `/sys/class/block`.
    pub block: PathBuf,
    /// `/dev`.
    pub dev: PathBuf,
    /// [`members::FILE`].
    pub members: PathBuf,
    /// The ESP mounted for the running machine
    /// ([`atomos_init::esp::RUNNING_AT`]), in whose atomos directory
    /// [`record::FILE`] is kept.
    pub esp: PathBuf,
    /// [`laid::FILE`].
    pub laid: PathBuf,
    /// Where efivarfs shows the firmware's variables
    /// ([`atomos_uefi_variables::EFIVARS`]), among them the one systemd-stub
    /// names the partition the machine started from by,
    /// [`atomos_uefi_variables::Variable::LOADER_DEVICE_PART_UUID`].
    pub efivars: PathBuf,
}

impl Places {
    /// The disks of the machine this runs on.
    #[must_use]
    pub fn this() -> Self {
        Self {
            block: PathBuf::from("/sys/class/block"),
            dev: PathBuf::from("/dev"),
            members: PathBuf::from(members::FILE),
            esp: PathBuf::from(atomos_init::esp::RUNNING_AT),
            laid: PathBuf::from(laid::FILE),
            efivars: PathBuf::from(atomos_uefi_variables::EFIVARS),
        }
    }
}

/// Why the disks could not be looked at.
#[derive(Debug, thiserror::Error)]
#[error("{}", path.display())]
pub struct Unread {
    /// What could not be read or written.
    pub path: PathBuf,
    /// What the system said.
    #[source]
    pub source: std::io::Error,
}

/// `path`'s error, as [`Unread`].
pub fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Unread + '_ {
    move |source| Unread {
        path: path.to_owned(),
        source,
    }
}

/// A small file of sysfs, as a number.
#[must_use]
pub fn number_in(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests;
