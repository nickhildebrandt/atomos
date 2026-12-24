// SPDX-License-Identifier: Apache-2.0

//! Whether a home is granted a feed, and of which file systems: judged by
//! what the kernel says of the home's descriptor and of the mount table
//! the service reads once the descriptor came -- never by a name or a
//! number the person's service sends.
//!
//! **The home** is granted a feed only where its file system is the
//! person's alone, since a mark of a whole file system tells the names
//! made anywhere in it, past every permission beneath its root: a
//! directory the caller owns, the root of a mount
//! (`STATX_ATTR_MOUNT_ROOT`), a mount of the table that shows its file
//! system whole -- its root `/`, no bind mount of a part of a file system
//! that holds others' names too -- that is **a home dataset atomos made**,
//! and whose place in the table, opened without following a symbolic
//! link, is that very directory. A home dataset is a ZFS file system
//! named `<pool>/atomos-homes/<name>`: the name the home module gives a
//! person's home, under a parent no configuration can name, since a name
//! beginning `atomos-` is atomos's own. Only root names a dataset -- or
//! an account root lets create, rename or receive one (`zfs allow`),
//! which atomos lets none beneath `atomos-homes` -- and only root gives
//! its root an owner: so the name says the dataset is a home, and the
//! owner of its root whose. A snapshot of a home is no home. Owning a mount's root says neither: a
//! FAT stick mapped to the person, a file system another account writes
//! too, a volume an administrator handed over by its root -- each is
//! refused ([`Refusal::NotAHome`]) rather than marked whole. Both are read
//! from the one line of the table that is the home's mount; the type is
//! the kernel's, and a FUSE mount, whose source its user names as they
//! like, is `fuse` or `fuse.<subtype>`, never ZFS.
//!
//! **The datasets beneath it** -- each file system mounted beneath the
//! home -- are marked with it where each is the caller's alone by the same
//! rules: a file system of the home's own kind and a child dataset of the
//! home's by its name (`<pool>/atomos-homes/<name>/...`), the mount's root
//! `/`, its place reached beneath the home following no symbolic link and
//! found to be that mount's root, and the directory the caller's. One that
//! is not -- a stick, a FUSE mount, another dataset or a snapshot mounted
//! there -- is
//! left out, and the index holds its place closed. A dataset is named by
//! its path beneath the home; one whose path is no UTF-8, which the
//! protocol cannot name, is left out too.

use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_mounts::Mount;
use atomos_syscall::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags,
};
use atomos_syscall_process::Errno;
use atomos_varlink::message::Reply;
use serde_json::{Map, Value, json};

use crate::INTERFACE;

/// The parent of every person's home dataset on a pool: the home module
/// names a person's home `<pool>/atomos-homes/<name>`.
pub const HOMES: &str = "atomos-homes";

/// The file systems a home dataset is one of: ZFS's, which names its
/// datasets in the mount table's source.
const HOME_FILE_SYSTEMS: &[&str] = &["zfs"];

/// Why the feed was refused, as the service's reply names it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The call passed no descriptor, or more than one.
    #[error("the call passed {passed} descriptors, and one home is asked for")]
    NoHome {
        /// How many it passed.
        passed: usize,
    },
    /// The call did not ask to upgrade the connection to the feed.
    #[error("the call did not ask to upgrade the connection to the feed")]
    ExpectedUpgrade,
    /// What was passed is no directory.
    #[error("what was passed is no directory")]
    NoDirectory,
    /// The directory is another's.
    #[error("the directory belongs to user {owner}, not to user {peer}, who asked")]
    Foreign {
        /// Who owns it.
        owner: u32,
        /// Who asked.
        peer: u32,
    },
    /// The directory is no mount's root: its file system holds more.
    #[error("the directory is no mount's root, so its file system holds more than the home")]
    NoMountRoot,
    /// The mount is not in the service's table: another namespace's.
    #[error("the directory's mount {id} is not one of the service's mounts")]
    Unmounted {
        /// The mount's identifier.
        id: u64,
    },
    /// The mount shows a part of a file system, which holds more.
    #[error("the mount shows {} of its file system, which holds more than the home", root.display())]
    Part {
        /// The part it shows.
        root: PathBuf,
    },
    /// The mount is no home dataset atomos made: another file system than
    /// ZFS, or a dataset not named as a person's home. The directory is
    /// the caller's, but its file system may hold what is not.
    #[error("the mount is {kind:?} from {origin:?}, no home dataset atomos made")]
    NotAHome {
        /// Its file system's type.
        kind: String,
        /// Its source, as the mount table names it, any byte that is no
        /// text replaced.
        origin: String,
    },
    /// The mount's place in the table is another directory than the one
    /// passed: something is mounted over it, or the table was not the
    /// home's.
    #[error("the mount's place {} is another directory than the one passed", point.display())]
    Elsewhere {
        /// The place the table names.
        point: PathBuf,
    },
    /// The service could not read its mount table.
    #[error("the service could not read its mount table")]
    MountsUnreadable,
    /// The kernel refused to tell or to mark.
    #[error("the kernel refused it")]
    Kernel(#[from] Errno),
    /// An error the service answered that this side does not name: one of
    /// the Varlink service interface's, as a rule.
    #[error("the service answered {error}")]
    Other {
        /// The error's name.
        error: String,
    },
}

impl Refusal {
    /// The error's name, as the interface declares it.
    #[must_use]
    pub fn word(&self) -> String {
        let name = match self {
            Self::NoHome { .. } => "NoHome",
            Self::ExpectedUpgrade => "ExpectedUpgrade",
            Self::NoDirectory => "NoDirectory",
            Self::Foreign { .. } => "Foreign",
            Self::NoMountRoot => "NoMountRoot",
            Self::Unmounted { .. } => "Unmounted",
            Self::Part { .. } => "Part",
            Self::NotAHome { .. } => "NotAHome",
            Self::Elsewhere { .. } => "Elsewhere",
            Self::MountsUnreadable => "MountsUnreadable",
            Self::Kernel(_) => "Kernel",
            Self::Other { error } => return error.clone(),
        };
        format!("{INTERFACE}.{name}")
    }

    /// The refusal as the service's reply.
    #[must_use]
    pub fn reply(&self) -> Reply {
        let parameters: Vec<(&str, Value)> = match self {
            Self::NoHome { passed } => vec![("passed", json!(passed))],
            Self::Foreign { owner, peer } => vec![("owner", json!(owner)), ("peer", json!(peer))],
            Self::Unmounted { id } => vec![("id", json!(id))],
            Self::Part { root } => vec![("root", json!(root.to_string_lossy()))],
            Self::NotAHome { kind, origin } => {
                vec![("kind", json!(kind)), ("origin", json!(origin))]
            }
            Self::Elsewhere { point } => vec![("point", json!(point.to_string_lossy()))],
            Self::Kernel(errno) => vec![("errno", json!(errno.raw_os_error()))],
            Self::ExpectedUpgrade
            | Self::NoDirectory
            | Self::NoMountRoot
            | Self::MountsUnreadable
            | Self::Other { .. } => Vec::new(),
        };
        let parameters: Map<String, Value> = parameters
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect();
        Reply::failed(&self.word(), parameters)
    }

    /// The refusal a reply that failed says: one this side names, with
    /// what it names, or [`Refusal::Other`] -- a name it does not know, or
    /// one whose parameters are not as the interface declares them.
    #[must_use]
    pub fn of(reply: &Reply) -> Self {
        let error = reply.error.clone().unwrap_or_default();
        let other = || Self::Other {
            error: error.clone(),
        };
        let number = |key: &str| reply.parameters.get(key).and_then(Value::as_u64);
        let text = |key: &str| reply.parameters.get(key).and_then(Value::as_str);
        let Some(name) = error
            .strip_prefix(INTERFACE)
            .and_then(|name| name.strip_prefix('.'))
        else {
            return other();
        };
        let refusal = match name {
            "NoHome" => number("passed")
                .and_then(|passed| usize::try_from(passed).ok())
                .map(|passed| Self::NoHome { passed }),
            "ExpectedUpgrade" => Some(Self::ExpectedUpgrade),
            "NoDirectory" => Some(Self::NoDirectory),
            "Foreign" => number("owner")
                .and_then(|owner| u32::try_from(owner).ok())
                .zip(number("peer").and_then(|peer| u32::try_from(peer).ok()))
                .map(|(owner, peer)| Self::Foreign { owner, peer }),
            "NoMountRoot" => Some(Self::NoMountRoot),
            "Unmounted" => number("id").map(|id| Self::Unmounted { id }),
            "Part" => text("root").map(|root| Self::Part { root: root.into() }),
            "NotAHome" => text("kind")
                .zip(text("origin"))
                .map(|(kind, origin)| Self::NotAHome {
                    kind: kind.to_owned(),
                    origin: origin.to_owned(),
                }),
            "Elsewhere" => text("point").map(|point| Self::Elsewhere {
                point: point.into(),
            }),
            "MountsUnreadable" => Some(Self::MountsUnreadable),
            "Kernel" => number("errno")
                .and_then(|errno| i32::try_from(errno).ok())
                .map(|errno| Self::Kernel(Errno::from_raw_os_error(errno))),
            _ => None,
        };
        refusal.unwrap_or_else(other)
    }
}

/// A file system beneath the home that is granted with it: its path
/// beneath the home, and its root, open.
#[derive(Debug)]
pub struct Dataset {
    /// Its path beneath the home, its names parted by `/`.
    pub path: String,
    /// Its root.
    pub root: OwnedFd,
}

/// The home `home` of the user `peer` judged against `mounts`, the
/// service's mount table read while `home` was held: the datasets beneath
/// it that are granted with it, in the order of their paths.
///
/// # Errors
///
/// [`Refusal`]: the home's file system is not the user's alone, or the
/// kernel refused.
pub fn granted(peer: u32, home: &OwnedFd, mounts: &[Mount]) -> Result<Vec<Dataset>, Refusal> {
    let status = atomos_syscall::fs::fstat(home)?;
    if FileType::from_raw_mode(status.st_mode) != FileType::Directory {
        return Err(Refusal::NoDirectory);
    }
    if status.st_uid != peer {
        return Err(Refusal::Foreign {
            owner: status.st_uid,
            peer,
        });
    }
    let id = mount_root(home)?.ok_or(Refusal::NoMountRoot)?;
    // A mount's identifier is unique among the mounts there are, and the
    // home's is held while this runs: the table's mount of that identifier
    // is the home's own.
    let mount = mounts
        .iter()
        .find(|mount| mount.id == id)
        .ok_or(Refusal::Unmounted { id })?;
    if mount.root != Path::new("/") {
        return Err(Refusal::Part {
            root: mount.root.clone(),
        });
    }
    if !is_home(mount) {
        return Err(Refusal::NotAHome {
            kind: mount.kind.clone(),
            origin: mount.source.to_string_lossy().into_owned(),
        });
    }
    // The table's place for the mount, opened as it names it: an absolute
    // path, no symbolic link followed on the way.
    let place = atomos_syscall::fs::openat2(
        atomos_syscall::fs::CWD,
        &mount.point,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let there = atomos_syscall::fs::fstat(&place)?;
    if (there.st_dev, there.st_ino) != (status.st_dev, status.st_ino) {
        return Err(Refusal::Elsewhere {
            point: mount.point.clone(),
        });
    }
    let mut datasets: Vec<Dataset> = mounts
        .iter()
        .filter_map(|beneath| dataset(peer, home, mount, beneath))
        .collect();
    datasets.sort_by(|one, other| one.path.cmp(&other.path));
    datasets.dedup_by(|one, other| one.path == other.path);
    Ok(datasets)
}

/// Whether `mount` is a person's home dataset as the home module makes
/// one: ZFS, named `<pool>/atomos-homes/<name>` -- a file system, no
/// snapshot of one (`<dataset>@<snapshot>`, which ZFS mounts beneath
/// `.zfs/snapshot` as it is looked into).
fn is_home(mount: &Mount) -> bool {
    let named = mount.source.as_bytes();
    let parts = named.split(|byte| *byte == b'/').collect::<Vec<_>>();
    HOME_FILE_SYSTEMS.contains(&mount.kind.as_str())
        && !named.contains(&b'@')
        && matches!(
            parts.as_slice(),
            [pool, homes, name] if *homes == HOMES.as_bytes() && !pool.is_empty() && !name.is_empty()
        )
}

/// The identifier of the mount `file` is the root of; none where it is no
/// mount's root.
fn mount_root(file: &OwnedFd) -> Result<Option<u64>, Errno> {
    let asked = atomos_syscall::fs::statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    let root = StatxAttributes::MOUNT_ROOT.bits();
    Ok(
        (asked.stx_attributes_mask & root != 0 && asked.stx_attributes & root != 0)
            .then_some(asked.stx_mnt_id),
    )
}

/// The mount `mount` as a dataset of the home `home`, whose own mount is
/// `homes`: where it lies beneath the home, is a file system of the home's
/// kind and a child dataset of the home's by its name -- a stick, a FUSE
/// mount or another dataset beneath the home is none, nor opened at all
/// -- shows its file system whole, is reached there as that mount's root,
/// and is the user `peer`'s.
fn dataset(peer: u32, home: &OwnedFd, homes: &Mount, mount: &Mount) -> Option<Dataset> {
    let path = mount.point.strip_prefix(&homes.point).ok()?.to_str()?;
    let child = mount
        .source
        .as_bytes()
        .strip_prefix(homes.source.as_bytes())
        .and_then(|name| name.strip_prefix(b"/"))
        .is_some_and(|name| !name.is_empty() && !name.contains(&b'@'));
    if path.is_empty() || mount.kind != homes.kind || !child || mount.root != Path::new("/") {
        return None;
    }
    let root = atomos_syscall::fs::openat2(
        home,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .ok()?;
    if mount_root(&root).ok()?? != mount.id {
        return None;
    }
    let status = atomos_syscall::fs::fstat(&root).ok()?;
    (status.st_uid == peer).then(|| Dataset {
        path: path.to_owned(),
        root,
    })
}

#[cfg(test)]
mod tests {
    use atomos_varlink::message::Reply;
    use proptest::prelude::{any, proptest};
    use serde_json::{Map, Value};

    use super::Refusal;
    use crate::INTERFACE;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_reply_is_read_as_a_refusal_that_is_written_as_it(
            name in "[A-Za-z]{0,12}",
            key in "(passed|owner|peer|id|root|kind|origin|point|errno)",
            number in any::<i64>(),
            text in ".{0,8}",
            as_text in any::<bool>(),
        ) {
            let value = if as_text {
                Value::String(text)
            } else {
                Value::from(number)
            };
            let mut parameters = Map::new();
            parameters.insert(key, value);
            let reply = Reply::failed(&format!("{INTERFACE}.{name}"), parameters);
            let refusal = Refusal::of(&reply);
            assert_eq!(Refusal::of(&refusal.reply()), refusal);
        }
    }
}
