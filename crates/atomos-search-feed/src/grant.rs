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
//! link, is that very directory. The table's mount is found by the home's
//! file system -- its device, the same in every mount namespace -- never
//! by a mount's identifier, which a namespace of the service's own, as
//! its unit gives it, numbers anew. A home dataset is a ZFS file system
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
//! found to be a mount's root of that file system, and the directory the
//! caller's. One that
//! is not -- a stick, a FUSE mount, another dataset or a snapshot mounted
//! there -- is
//! left out, and the index holds its place closed. A dataset is named by
//! its path beneath the home; one whose path is no UTF-8, which the
//! protocol cannot name, is left out too.

use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_json::{Map, Value, json};
use atomos_mounts::Mount;
use atomos_syscall::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags,
};
use atomos_syscall_process::Errno;
use atomos_varlink::message::Reply;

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
    /// No mount of the service's table shows the directory's file system.
    #[error("no mount of the service's shows the directory's file system, device {device}")]
    Unmounted {
        /// The file system's device numbers, `major:minor`, as the mount
        /// table writes them.
        device: String,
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
    /// The kernel would not tell what was passed: its file system refused
    /// to say -- one of the caller's own (FUSE) may refuse every other
    /// user, or be gone.
    #[error("the kernel would not tell what was passed")]
    Unexamined(#[source] Errno),
    /// The service could not read its mount table.
    #[error("the service could not read its mount table")]
    MountsUnreadable,
    /// The kernel refused the service a step of its own: to open a mount's
    /// place, or to make or mark the group.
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

impl atomos_error::Sided for Refusal {
    /// The peer's where what it passed or asked is no home of its own to
    /// feed (decision 0205 point 6) -- any person may ask it -- or where
    /// the kernel would not tell what it passed, which its own file system
    /// decides; the service's own where it could not read its mount table
    /// or the kernel refused it a step of its own, the mark among them. As
    /// the feed's service sees it: an error of the service's that this
    /// side does not name is the service's, its peer.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::MountsUnreadable | Self::Kernel(_) => atomos_error::Side::Own,
            Self::NoHome { .. }
            | Self::ExpectedUpgrade
            | Self::NoDirectory
            | Self::Foreign { .. }
            | Self::NoMountRoot
            | Self::Unmounted { .. }
            | Self::Part { .. }
            | Self::NotAHome { .. }
            | Self::Elsewhere { .. }
            | Self::Unexamined(_)
            | Self::Other { .. } => atomos_error::Side::Peer,
        }
    }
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
            Self::Unexamined(_) => "Unexamined",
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
            Self::Unmounted { device } => vec![("device", json!(device))],
            Self::Part { root } => vec![("root", json!(root.to_string_lossy()))],
            Self::NotAHome { kind, origin } => {
                vec![("kind", json!(kind)), ("origin", json!(origin))]
            }
            Self::Elsewhere { point } => vec![("point", json!(point.to_string_lossy()))],
            Self::Unexamined(errno) | Self::Kernel(errno) => {
                vec![("errno", json!(errno.raw_os_error()))]
            }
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
            "Unmounted" => text("device").map(|device| Self::Unmounted {
                device: device.to_owned(),
            }),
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
            "Unexamined" => number("errno")
                .and_then(|errno| i32::try_from(errno).ok())
                .map(|errno| Self::Unexamined(Errno::from_raw_os_error(errno))),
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
    // What the caller passed, asked of its own file system, which may
    // refuse to say: the caller's to answer for.
    let status = atomos_syscall::fs::fstat(home).map_err(Refusal::Unexamined)?;
    if FileType::from_raw_mode(status.st_mode) != FileType::Directory {
        return Err(Refusal::NoDirectory);
    }
    if status.st_uid != peer {
        return Err(Refusal::Foreign {
            owner: status.st_uid,
            peer,
        });
    }
    if !is_mount_root(home).map_err(Refusal::Unexamined)? {
        return Err(Refusal::NoMountRoot);
    }
    // The home's mount found by its file system, never by a mount's
    // identifier: the service's table is its own mount namespace's, whose
    // copies of the person's mounts bear identifiers of their own, while a
    // file system's device is the same in every namespace -- and it is
    // the home's for as long as the home is held open, as it is here.
    let device = device_of(&status);
    let shown: Vec<&Mount> = mounts
        .iter()
        .filter(|mount| mount.device == device)
        .collect();
    let first = shown.first().ok_or_else(|| Refusal::Unmounted {
        device: device.clone(),
    })?;
    let whole: Vec<&Mount> = shown
        .iter()
        .copied()
        .filter(|mount| mount.root == Path::new("/"))
        .collect();
    let some_whole = whole.first().ok_or_else(|| Refusal::Part {
        root: first.root.clone(),
    })?;
    let homes: Vec<&Mount> = whole
        .iter()
        .copied()
        .filter(|mount| is_home(mount))
        .collect();
    let some_home = homes.first().ok_or_else(|| Refusal::NotAHome {
        kind: some_whole.kind.clone(),
        origin: some_whole.source.to_string_lossy().into_owned(),
    })?;
    for &mount in &homes {
        // The table's place for the mount, opened as it names it: an
        // absolute path, no symbolic link followed on the way.
        let place = atomos_syscall::fs::openat2(
            atomos_syscall::fs::CWD,
            &mount.point,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let there = atomos_syscall::fs::fstat(&place)?;
        if (there.st_dev, there.st_ino) == (status.st_dev, status.st_ino) {
            let mut datasets: Vec<Dataset> = mounts
                .iter()
                .filter_map(|beneath| dataset(peer, home, mount, beneath))
                .collect();
            datasets.sort_by(|one, other| one.path.cmp(&other.path));
            datasets.dedup_by(|one, other| one.path == other.path);
            return Ok(datasets);
        }
    }
    Err(Refusal::Elsewhere {
        point: some_home.point.clone(),
    })
}

/// The device numbers of the file system `status` is of, `major:minor`,
/// as the mount table writes them.
fn device_of(status: &atomos_syscall::fs::Stat) -> String {
    format!(
        "{}:{}",
        atomos_syscall::fs::major(status.st_dev),
        atomos_syscall::fs::minor(status.st_dev)
    )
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

/// Whether `file` is the root of a mount.
fn is_mount_root(file: &OwnedFd) -> Result<bool, Errno> {
    let asked = atomos_syscall::fs::statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
    let root = StatxAttributes::MOUNT_ROOT.bits();
    Ok(asked.stx_attributes_mask & root != 0 && asked.stx_attributes & root != 0)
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
    let status = atomos_syscall::fs::fstat(&root).ok()?;
    // That mount's root: a root of a mount, of the file system the table
    // says is mounted there.
    if !is_mount_root(&root).ok()? || device_of(&status) != mount.device {
        return None;
    }
    (status.st_uid == peer).then(|| Dataset {
        path: path.to_owned(),
        root,
    })
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value};
    use atomos_varlink::message::Reply;
    use proptest::prelude::{any, proptest};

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
