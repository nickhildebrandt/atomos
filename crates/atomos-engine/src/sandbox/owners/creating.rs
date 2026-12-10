// SPDX-License-Identifier: Apache-2.0

//! Something made new by a process that is somebody else, or in a set-group-ID
//! directory: the owner it takes, written on it once it is made.

use std::ffi::OsStr;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;

use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;

use super::asked::led_to;
use super::{
    AT_EMPTY_PATH, AT_SYMLINK_FOLLOW, Answer, Answering, Asked, Pending, S_ISGID, owner_of,
    readlink,
};

impl Answering {
    /// Something made by a process that is somebody else, or in a directory
    /// that gives what is made in it its group: its owner written down once
    /// it is there. The kernel makes it; this only says whose it is.
    pub(super) fn create(
        &mut self,
        asked: &Asked<'_>,
        dirfd: i32,
        path: u64,
    ) -> Result<Answer, Errno> {
        self.create_resolved(asked, dirfd, path, false, false)
    }

    /// The same, for an open that `follows` a link it names to make what the
    /// link leads to, and a path that may be looked up `in_root`: with the
    /// directory it starts from as its root (openat2(2), `RESOLVE_IN_ROOT`).
    pub(super) fn create_resolved(
        &mut self,
        asked: &Asked<'_>,
        dirfd: i32,
        path: u64,
        follows: bool,
        in_root: bool,
    ) -> Result<Answer, Errno> {
        let who = self.credentials(asked.request.pid);
        let name = asked.string(path)?;
        let Some((directory, leaf)) = split_leaf(&name) else {
            return Ok(Answer::Continue);
        };
        // The kernel says why it cannot be made.
        let parent = if in_root {
            asked.base(dirfd).and_then(|base| {
                rustix::fs::openat2(
                    &base,
                    directory,
                    OFlags::PATH | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
                )
            })
        } else {
            asked.object_at(dirfd, directory, true, false)
        };
        let Ok(parent) = parent else {
            return Ok(Answer::Continue);
        };
        let (parent, leaf) = if follows && !in_root && !asked.elsewhere() {
            match led_to(parent, leaf) {
                Some(found) => found,
                None => return Ok(Answer::Continue),
            }
        } else {
            (parent, leaf.to_owned())
        };
        let leaf = leaf.as_os_str();
        let Ok(found) = rustix::fs::statx(&parent, "", AtFlags::EMPTY_PATH, StatxFlags::MODE)
        else {
            return Ok(Answer::Continue);
        };
        // A directory with set-group-ID gives what is made in it its own
        // group -- the group written down, which the kernel cannot see.
        let place = format!("/proc/self/fd/{}", parent.as_raw_fd());
        let group = if u32::from(found.stx_mode) & S_ISGID != 0 {
            owner_of(&place).map_or(who.gid.fs, |(_, gid)| gid)
        } else {
            who.gid.fs
        };
        let owner = (who.uid.fs, group);
        if owner == (0, 0) {
            return Ok(Answer::Continue);
        }
        // What is there already keeps its owner: O_CREAT opens it.
        if rustix::fs::statx(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE).is_ok() {
            return Ok(Answer::Continue);
        }
        self.pending.push(Pending {
            parent,
            leaf: leaf.to_owned(),
            owner,
            by: asked.request.pid,
            call: i32::from(asked.request.data.syscall),
        });
        Ok(Answer::Continue)
    }

    /// `link(2)` of a file made without a name (`O_TMPFILE`), which no
    /// `open` with `O_CREAT` announced: it is its maker's from here.
    pub(super) fn name_unnamed(
        &mut self,
        asked: &Asked<'_>,
        dirfd: i32,
        path: u64,
        flags: u64,
    ) -> Answer {
        if self.who.is_empty() {
            return Answer::Continue;
        }
        let who = self.credentials(asked.request.pid);
        let owner = (who.uid.fs, who.gid.fs);
        if owner == (0, 0) {
            return Answer::Continue;
        }
        let Ok(object) = asked.object(
            dirfd,
            Some(path),
            flags & AT_SYMLINK_FOLLOW != 0,
            flags & AT_EMPTY_PATH != 0,
        ) else {
            return Answer::Continue;
        };
        if let Ok(found) =
            rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)
            && found.stx_nlink == 0
        {
            // Made in a set-group-ID directory, it is the directory's group's,
            // as the kernel gives it when it makes the file (`inode_init_owner`).
            let group = made_in(&object).unwrap_or(owner.1);
            self.own_new(&object, (owner.0, group));
        }
        Answer::Continue
    }
}

/// The directory and the name of what a path makes, or nothing for a path
/// that makes nothing by its name (`/`, `.`, `..`).
pub(super) fn split_leaf(path: &OsStr) -> Option<(&OsStr, &OsStr)> {
    let mut bytes = path.as_bytes();
    while let [rest @ .., b'/'] = bytes {
        bytes = rest;
    }
    let (directory, leaf): (&[u8], &[u8]) = match bytes.iter().rposition(|byte| *byte == b'/') {
        Some(0) => (b"/", &bytes[1..]),
        Some(at) => (&bytes[..at], &bytes[at + 1..]),
        None => (b".", bytes),
    };
    if leaf.is_empty() || leaf == b"." || leaf == b".." {
        return None;
    }
    Some((OsStr::from_bytes(directory), OsStr::from_bytes(leaf)))
}

/// The group an unnamed file (`O_TMPFILE`) takes from the directory it was
/// made in, where that directory is set-group-ID. Its descriptor names it as
/// `<directory>/#<inode> (deleted)`.
fn made_in(unnamed: &OwnedFd) -> Option<u32> {
    let named = readlink(&format!("/proc/self/fd/{}", unnamed.as_raw_fd())).ok()?;
    let (directory, _) = named.strip_suffix(" (deleted)")?.rsplit_once("/#")?;
    group_of_set_group_id(&format!("/{directory}"))
}

/// The group a set-group-ID directory gives what is made in it, from its
/// record; none where it is not set-group-ID.
fn group_of_set_group_id(directory: &str) -> Option<u32> {
    let found =
        rustix::fs::statx(CWD, directory, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MODE).ok()?;
    if u32::from(found.stx_mode) & S_ISGID == 0 {
        return None;
    }
    // A directory nobody gave away is root's, as it was in the image.
    Some(owner_of(directory).map_or(0, |(_, gid)| gid))
}

#[cfg(test)]
mod tests {
    use super::split_leaf;
    use crate::sandbox::owners::asked::names;

    #[test]
    fn what_a_path_makes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let split = |path: &str| {
            split_leaf(OsStr::new(path)).map(|(directory, leaf)| {
                (
                    directory.to_string_lossy().into_owned(),
                    leaf.to_string_lossy().into_owned(),
                )
            })
        };
        let pair = |directory: &str, leaf: &str| Some((directory.to_owned(), leaf.to_owned()));
        assert_eq!(split("a"), pair(".", "a"));
        assert_eq!(split("/a"), pair("/", "a"));
        assert_eq!(split("x/y/"), pair("x", "y"));
        assert_eq!(split("/"), None);
        assert_eq!(split("x/.."), None);
        assert_eq!(names(b"/a//./b/../c/"), ["a", "b", "..", "c"]);
        // A name is bytes, whatever they spell.
        let latin = OsStr::from_bytes(b"/d/caf\xe9");
        assert_eq!(
            split_leaf(latin).map(|(_, leaf)| leaf.as_bytes().to_vec()),
            Some(b"caf\xe9".to_vec())
        );
    }
}
