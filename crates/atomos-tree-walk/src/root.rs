// SPDX-License-Identifier: Apache-2.0

//! The root of a tree, and the mounts a walk of it may enter.
//!
//! A directory beneath the root is opened by its path from the root's
//! descriptor with `openat2(2)`, beneath it and following no symbolic link
//! (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), and kept only where it lies on
//! a mount the walk may enter -- the mount `statx(2)` names it on: the
//! root's own, and the mounts it was given ([`Root::with_mounts_at`]), or
//! every mount ([`Root::crossing`]). A directory on another mount is
//! refused as `RESOLVE_NO_XDEV` would refuse it, [`Errno::XDEV`], so that
//! a walk holds it closed. A mount is known by its identifier, not by its
//! path, so that a directory above it renamed -- which moves the mount
//! with it -- leaves it one the walk enters where it went.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall::fs::{AtFlags, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags};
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
    /// `directory`, following no link, and kept where it is a mount's root
    /// now; a path that leads nowhere, or to no mount's root, is passed
    /// over. A root whose own mount cannot be asked enters no mount but
    /// those.
    #[must_use]
    pub fn with_mounts_at<P: AsRef<[u8]>>(directory: OwnedFd, beneath: &[P]) -> Self {
        let mut mounts: Vec<u64> = mount_of(&directory)
            .map(|mount| mount.id)
            .into_iter()
            .collect();
        mounts.extend(beneath.iter().filter_map(|path| {
            let opened = atomos_syscall::fs::openat2(
                &directory,
                path.as_ref(),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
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
    /// opened to be read: the root itself for an empty path; beneath it,
    /// following no link, on a mount the walk may enter.
    ///
    /// # Errors
    ///
    /// What the kernel answered -- [`Errno::XDEV`] for a path that leaves
    /// the root (`..`), [`Errno::LOOP`] or [`Errno::NOTDIR`] for one
    /// through a link, [`Errno::NOTDIR`] for a file that is no directory
    /// -- and [`Errno::XDEV`] for a directory on a mount the walk may not
    /// enter.
    pub fn opened(&self, path: &[u8]) -> Result<OwnedFd, Errno> {
        if path.is_empty() {
            return atomos_syscall::fs::openat(
                &self.directory,
                c".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            );
        }
        let directory = atomos_syscall::fs::openat2(
            &self.directory,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )?;
        if let Some(mounts) = &self.mounts
            && !mounts.contains(&mount_of(&directory)?.id)
        {
            return Err(Errno::XDEV);
        }
        Ok(directory)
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
    /// A directory beneath the root is reached by its path, never through a
    /// link and never above the root. Inputs: equivalence partitioning -- a
    /// directory, `..`, a link to a directory, a file. Judged by: openat2(2)'s
    /// `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`.
    #[test]
    fn a_path_through_a_link_or_above_the_root_is_refused() {
        let tree = tempfile::tempdir().expect("a tree");
        fs::create_dir_all(tree.path().join("plain/inner")).expect("a directory");
        fs::write(tree.path().join("file"), b"").expect("a file");
        std::os::unix::fs::symlink("plain", tree.path().join("link")).expect("a link");
        let root = Root::new(opened(tree.path())).expect("a root");
        root.opened(b"plain").expect("beneath the root");
        root.opened(b"").expect("the root itself");
        assert_eq!(root.opened(b"..").map(drop), Err(Errno::XDEV));
        assert_eq!(root.opened(b"link").map(drop), Err(Errno::NOTDIR));
        assert_eq!(root.opened(b"link/inner").map(drop), Err(Errno::LOOP));
        assert_eq!(root.opened(b"file").map(drop), Err(Errno::NOTDIR));
        assert_eq!(root.other_mounts(), 0);
    }

    /// Verifies: R18.2. Technique: partition. Oracle: observation.
    ///
    /// A walk enters the mounts it is held to alone; a mount is given by its
    /// root's path and taken only where that is a mount's root. Inputs:
    /// equivalence partitioning over `/` as a root, whose `/proc` is a mount of
    /// its own -- held to its own mount, given `proc`, given a path that is no
    /// mount's root, and crossing. Judged by: `RESOLVE_NO_XDEV`'s refusal,
    /// `EXDEV`, and statx(2)'s `STATX_ATTR_MOUNT_ROOT`.
    #[test]
    fn a_walk_enters_the_mounts_it_is_held_to_alone() {
        let root = || opened(Path::new("/"));
        let alone = Root::new(root()).expect("a root");
        assert_eq!(alone.opened(b"proc").map(drop), Err(Errno::XDEV));
        let given = Root::with_mounts_at(root(), &["proc", "none", ".."]);
        assert_eq!(given.other_mounts(), 1, "proc alone is a mount's root");
        given.opened(b"proc").expect("a mount's root given");
        given.opened(b"proc/sys").expect("beneath it");
        let crossing = Root::crossing(root());
        crossing.opened(b"proc").expect("every mount");
        assert_eq!(crossing.other_mounts(), 0);
        assert!(mount_of(crossing.directory()).expect("its mount").is_root);
    }
}
