// SPDX-License-Identifier: Apache-2.0

//! The root of a tree, and the mounts a walk of it may enter.
//!
//! A directory beneath the root is opened by its path from the root's
//! descriptor, name by name, following no symbolic link
//! ([`open_beneath`](atomos_syscall::fs::open_beneath), atomos's one opener
//! beneath a directory), and kept only where it lies on a mount the walk
//! may enter -- the mount `statx(2)` names it on: the root's own, and the
//! mounts it was given ([`Root::with_mounts_at`]), or every mount
//! ([`Root::crossing`]). A directory on another mount is refused as
//! [`Errno::XDEV`], so that a walk holds it closed. A mount is known by its
//! identifier, not by its path, so that a directory above it renamed --
//! which moves the mount with it -- leaves it one the walk enters where it
//! went.
//!
//! **Why name by name, and not `openat2(2)`** (measurement 0538): systemd's
//! `RestrictSUIDSGID=`, which every unit's baseline holds and Files' and
//! its thumbnailer's units keep, cannot read the flags `openat2` holds in a
//! struct, so its seccomp rule answers the call `ENOSYS` as a whole
//! (systemd.exec(5)); a walk by `openat2` read nothing in such a unit.
//! [`Root::opened`] reaches a directory from the root again, name by name,
//! holding two descriptors at most: the way for a directory asked by its
//! path alone. A walk opens through a [`Descent`], one for each reading
//! thread, which keeps the directories on its way down ([`KEPT`] at most)
//! and opens the next directory by the names that differ alone -- one
//! `openat(2)` for a sibling of the last -- which brings a walk by one
//! thread to `openat2`'s time, where opening each directory from the
//! root took twice it (measurement 0538). A kept directory is the one its
//! name named when it was opened, so no link put in its place is walked
//! through; one renamed out of the tree while it is kept leads the descent
//! on where it went, until the descent leaves its path -- as a descriptor
//! held does, and as the coordinator ruled acceptable for the walk
//! (2026-12-29).

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall::fs::{AtFlags, Mode, OFlags, StatxAttributes, StatxFlags};
use atomos_syscall_process::Errno;

/// The root of a tree a walk is held beneath.
#[derive(Debug)]
pub struct Root {
    /// The root's own directory.
    directory: OwnedFd,
    /// The mounts a directory beneath it may lie on: the root's own first,
    /// then each given; none for every mount.
    mounts: Option<Vec<u64>>,
}

/// The mount a file lies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mount {
    /// Its identifier, as `statx(2)` names it (`stx_mnt_id`).
    pub id: u64,
    /// Whether the file is the mount's root.
    pub is_root: bool,
}

impl Root {
    /// The tree of `directory`, walked on the mount `directory` lies on
    /// alone.
    ///
    /// # Errors
    ///
    /// What the kernel answered, asked for the directory's mount.
    pub fn new(directory: OwnedFd) -> Result<Self, Errno> {
        let own = mount_of(&directory)?.id;
        Ok(Self {
            directory,
            mounts: Some(vec![own]),
        })
    }

    /// The tree of `directory`, walked across every mount beneath it.
    #[must_use]
    pub fn crossing(directory: OwnedFd) -> Self {
        Self {
            directory,
            mounts: None,
        }
    }

    /// The tree of `directory`, walked on its own mount and on each mount
    /// whose root lies at a path of `beneath` -- each opened beneath
    /// `directory` name by name, following no link, and kept where it is a
    /// mount's root now; a path that leads nowhere, or to no mount's root,
    /// is passed over. A root whose own mount cannot be asked enters no
    /// mount but those.
    #[must_use]
    pub fn with_mounts_at<P: AsRef<[u8]>>(directory: OwnedFd, beneath: &[P]) -> Self {
        let mut mounts: Vec<u64> = mount_of(&directory)
            .map(|mount| mount.id)
            .into_iter()
            .collect();
        mounts.extend(beneath.iter().filter_map(|path| {
            let opened = atomos_syscall::fs::open_beneath(
                &directory,
                path.as_ref(),
                OFlags::PATH | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .ok()?;
            mount_of(&opened)
                .ok()
                .filter(|mount| mount.is_root)
                .map(|mount| mount.id)
        }));
        Self {
            directory,
            mounts: Some(mounts),
        }
    }

    /// The root's own directory.
    #[must_use]
    pub fn directory(&self) -> &OwnedFd {
        &self.directory
    }

    /// The mounts a walk may enter beside the root's own; none where it
    /// may enter every mount.
    #[must_use]
    pub fn other_mounts(&self) -> usize {
        self.mounts
            .as_ref()
            .map_or(0, |mounts| mounts.len().saturating_sub(1))
    }

    /// The directory at `path` beneath the root, its names parted by `/`,
    /// opened to be read: the root itself for an empty path; beneath it
    /// name by name, following no link, on a mount the walk may enter.
    ///
    /// # Errors
    ///
    /// [`Errno::XDEV`] for a path that would leave the root (a name `..`)
    /// and for a directory on a mount the walk may not enter;
    /// [`Errno::INVAL`] for a name that is empty or `.`, or holds a NUL;
    /// [`Errno::NAMETOOLONG`] for a path of
    /// [`PATH_MAX`](atomos_syscall::fs::PATH_MAX) bytes or more;
    /// and what the kernel answered -- [`Errno::NOTDIR`] for a name that is
    /// a link or a file that is no directory, [`Errno::NOENT`] for one that
    /// is not there.
    pub fn opened(&self, path: &[u8]) -> Result<OwnedFd, Errno> {
        if path.is_empty() {
            return self.itself();
        }
        let directory = atomos_syscall::fs::open_beneath(
            &self.directory,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        self.entered(directory)
    }

    /// A descent from the root for one thread of a walk: the directories
    /// it opens kept on the way down ([`Descent`]).
    #[must_use]
    pub fn descent(&self) -> Descent<'_> {
        Descent {
            root: self,
            kept: Vec::new(),
        }
    }

    /// The root's own directory opened again to be read, with an offset of
    /// its own.
    fn itself(&self) -> Result<OwnedFd, Errno> {
        atomos_syscall::fs::openat(
            &self.directory,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    }

    /// `directory`, where it lies on a mount the walk may enter.
    fn entered(&self, directory: OwnedFd) -> Result<OwnedFd, Errno> {
        if let Some(mounts) = &self.mounts
            && !mounts.contains(&mount_of(&directory)?.id)
        {
            return Err(Errno::XDEV);
        }
        Ok(directory)
    }
}

/// The directories a descent keeps open on its way down, at most: a
/// directory deeper than this is opened name by name from the deepest one
/// kept.
pub const KEPT: usize = 32;

/// One thread's descent through a walk's tree: the directories on the way
/// to the last one it opened, each kept open by its name, so that the next
/// directory -- most often a sibling or a cousin of the last, as a walk
/// reads a directory's directories together -- is opened from the deepest
/// one its path shares, by the names that differ alone. At most [`KEPT`]
/// are kept, opened only to be searched (`O_PATH`); every name is opened by
/// [`open_beneath`](atomos_syscall::fs::open_beneath)'s rules, following no
/// link. A descent is one thread's, and its descriptors are gone with it
/// (made for each reading thread by [`walk()`](crate::walk)'s `state`).
///
/// What it gives beyond [`Root::opened`]: one `openat(2)` for a directory
/// beside the last rather than one for each name of its path (measurement
/// 0538). What it gives less: a directory kept is the one its name named
/// when it was opened -- a held descriptor no link can be put in place of
/// -- so one renamed out of the tree while it is kept leads the descent on
/// where it went, until the descent leaves its path.
#[derive(Debug)]
pub struct Descent<'root> {
    /// The tree's root.
    root: &'root Root,
    /// The directories on the way to the last one opened, from the root's
    /// first: each name, and the directory opened by it.
    kept: Vec<(Vec<u8>, OwnedFd)>,
}

impl Descent<'_> {
    /// The directory at `path` beneath the root, as [`Root::opened`] opens
    /// it and with its errors, opened from the deepest directory kept that
    /// its path shares.
    ///
    /// # Errors
    ///
    /// As [`Root::opened`]'s.
    pub fn opened(&mut self, path: &[u8]) -> Result<OwnedFd, Errno> {
        if path.is_empty() {
            return self.root.itself();
        }
        if path.len() >= atomos_syscall::fs::PATH_MAX {
            return Err(Errno::NAMETOOLONG);
        }
        let mut names = path.split(|byte| *byte == b'/');
        let last = names.next_back().unwrap_or_default();
        let before: Vec<&[u8]> = names.collect();
        let shared = self
            .kept
            .iter()
            .zip(&before)
            .take_while(|((kept, _), name)| kept.as_slice() == **name)
            .count();
        self.kept.truncate(shared);
        let mut beyond: Option<OwnedFd> = None;
        for name in before.iter().skip(shared) {
            let parent = beyond
                .as_ref()
                .or_else(|| self.kept.last().map(|(_, kept)| kept))
                .map_or(self.root.directory.as_fd(), AsFd::as_fd);
            let opened = atomos_syscall::fs::open_beneath(
                parent,
                name,
                OFlags::PATH | OFlags::DIRECTORY,
                Mode::empty(),
            )?;
            if beyond.is_none() && self.kept.len() < KEPT {
                self.kept.push((name.to_vec(), opened));
            } else {
                beyond = Some(opened);
            }
        }
        let parent = beyond
            .as_ref()
            .or_else(|| self.kept.last().map(|(_, kept)| kept))
            .map_or(self.root.directory.as_fd(), AsFd::as_fd);
        let directory = atomos_syscall::fs::open_beneath(
            parent,
            last,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        self.root.entered(directory)
    }
}

/// The mount `file` lies on, and whether it is that mount's root.
///
/// # Errors
///
/// What the kernel answered. Every kernel atomos runs (6.12) says a
/// file's mount (since 5.8).
pub fn mount_of(file: impl AsFd) -> Result<Mount, Errno> {
    let asked =
        atomos_syscall::fs::statx(file.as_fd(), "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    let root = StatxAttributes::MOUNT_ROOT.bits();
    Ok(Mount {
        id: asked.stx_mnt_id,
        is_root: asked.stx_attributes_mask & root != 0 && asked.stx_attributes & root != 0,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{Root, mount_of};

    /// `path` opened as a directory.
    fn opened(path: &Path) -> OwnedFd {
        OwnedFd::from(fs::File::open(path).expect("opened"))
    }

    /// Verifies: R18.2. Technique: partition. Oracle: observation.
    ///
    /// A directory beneath the root is reached name by name, never through
    /// a link and never above the root (the opener's every case is
    /// `atomos_syscall::fs::open_beneath`'s tests'). Inputs: equivalence
    /// partitioning -- a directory one and two names down, the root, `..`
    /// alone and inside a path, a link to a directory last and in the
    /// middle, a file, a name not there. Judged by: openat(2)'s `O_NOFOLLOW
    /// | O_DIRECTORY` answers (`ENOTDIR` for a link and for a file).
    #[test]
    fn a_path_through_a_link_or_above_the_root_is_refused() {
        let tree = tempfile::tempdir().expect("a tree");
        fs::create_dir_all(tree.path().join("plain/inner")).expect("a directory");
        fs::write(tree.path().join("file"), b"").expect("a file");
        std::os::unix::fs::symlink("plain", tree.path().join("link")).expect("a link");
        let root = Root::new(opened(tree.path())).expect("a root");
        root.opened(b"plain").expect("beneath the root");
        root.opened(b"plain/inner")
            .expect("two names beneath the root");
        root.opened(b"").expect("the root itself");
        assert_eq!(root.opened(b"..").map(drop), Err(Errno::XDEV));
        assert_eq!(root.opened(b"plain/../plain").map(drop), Err(Errno::XDEV));
        assert_eq!(root.opened(b"link").map(drop), Err(Errno::NOTDIR));
        assert_eq!(root.opened(b"link/inner").map(drop), Err(Errno::NOTDIR));
        assert_eq!(root.opened(b"file").map(drop), Err(Errno::NOTDIR));
        assert_eq!(root.opened(b"plain/none").map(drop), Err(Errno::NOENT));
        assert_eq!(root.other_mounts(), 0);
    }

    /// Verifies: R18.2. Technique: partition. Oracle: differential.
    ///
    /// A descent opens what the root opens and refuses what it refuses,
    /// whatever it kept before. Inputs: equivalence partitioning -- the root,
    /// a directory one and three names down, its sibling, a cousin, a path
    /// back up, `..`, a link last and in the middle, a file, a name not
    /// there, an empty name, and a path of `PATH_MAX` bytes -- each asked in
    /// turn of one descent, so that each is opened from what the ones before
    /// it kept. Judged by: [`Root::opened`]'s answer to the same path, the
    /// directory reached told by its device and inode.
    #[test]
    fn a_descent_opens_what_the_root_opens() {
        let tree = tempfile::tempdir().expect("a tree");
        for made in ["a/b/c", "a/b/d", "a/e/f"] {
            fs::create_dir_all(tree.path().join(made)).expect("a directory");
        }
        fs::write(tree.path().join("a/file"), b"").expect("a file");
        std::os::unix::fs::symlink("b", tree.path().join("a/link")).expect("a link");
        let root = Root::new(opened(tree.path())).expect("a root");
        let identity = |opened: Result<OwnedFd, Errno>| {
            opened.map(|directory| {
                let status = atomos_syscall::fs::fstat(&directory).expect("its status");
                (status.st_dev, status.st_ino)
            })
        };
        let longest = vec!["n"; atomos_syscall::fs::PATH_MAX / 2 + 1].join("/");
        let mut descent = root.descent();
        for path in [
            &b"a/b/c"[..],
            b"a/b/d",
            b"a/e/f",
            b"a",
            b"",
            b"a/b/c",
            b"a/../a",
            b"a/link",
            b"a/link/c",
            b"a/file",
            b"a/none/c",
            b"a//b",
            longest.as_bytes(),
        ] {
            assert_eq!(
                identity(descent.opened(path)),
                identity(root.opened(path)),
                "{:?}",
                String::from_utf8_lossy(path)
            );
        }
        assert_eq!(
            descent.opened(longest.as_bytes()).map(drop),
            Err(Errno::NAMETOOLONG)
        );
    }

    /// Verifies: R18.2. Technique: partition. Oracle: observation.
    ///
    /// A walk enters the mounts it is held to alone; a mount is given by its
    /// root's path and taken only where that is a mount's root. The mount of
    /// the directory opened is judged, so a path that ends on a mount the
    /// walk may not enter is refused, however it got there; a walk goes down
    /// from the root and never passes a directory it refused. Inputs:
    /// equivalence partitioning over `/` as a root, whose `/proc` is a mount
    /// of its own -- held to its own mount (`proc` and a path through it),
    /// given `proc`, given a path that is no mount's root, one through a link
    /// and `..`, and crossing -- each asked of the root, and of a descent of
    /// it, the way a walk opens, over `proc/sys`, `proc` and
    /// `proc/sys/kernel` in turn, so that each is opened from what the ones
    /// before it kept. Judged by: `EXDEV`, and statx(2)'s
    /// `STATX_ATTR_MOUNT_ROOT`.
    #[test]
    fn a_walk_enters_the_mounts_it_is_held_to_alone() {
        let root = || opened(Path::new("/"));
        let alone = Root::new(root()).expect("a root");
        assert_eq!(alone.opened(b"proc").map(drop), Err(Errno::XDEV));
        assert_eq!(alone.opened(b"proc/sys").map(drop), Err(Errno::XDEV));
        let given = Root::with_mounts_at(root(), &["proc", "none", "..", "proc/self"]);
        assert_eq!(given.other_mounts(), 1, "proc alone is a mount's root");
        given.opened(b"proc").expect("a mount's root given");
        given.opened(b"proc/sys").expect("beneath it");
        let crossing = Root::crossing(root());
        crossing.opened(b"proc").expect("every mount");
        crossing.opened(b"proc/sys").expect("every mount");
        assert_eq!(crossing.other_mounts(), 0);
        assert!(mount_of(crossing.directory()).expect("its mount").is_root);
        // The walk's own way, a descent: the same answers, whatever it kept
        // of `proc` and `proc/sys` on its way before.
        for (walked, answered) in [
            (&alone, Err(Errno::XDEV)),
            (&given, Ok(())),
            (&crossing, Ok(())),
        ] {
            let mut descent = walked.descent();
            for path in [&b"proc/sys"[..], b"proc", b"proc/sys/kernel", b"proc/sys"] {
                assert_eq!(
                    descent.opened(path).map(drop),
                    answered,
                    "{:?}",
                    String::from_utf8_lossy(path)
                );
            }
        }
    }
}
