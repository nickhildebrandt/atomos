// SPDX-License-Identifier: Apache-2.0

//! The home as the index reaches it: the home's own directory, and the
//! datasets beneath it that the feed was granted for too -- the home
//! dataset's child datasets mounted beneath it that are the person's
//! (decision 0205).
//!
//! A directory is opened by its path from the home with `openat2(2)`,
//! beneath it (`RESOLVE_BENEATH`) and following no symbolic link
//! (`RESOLVE_NO_SYMLINKS`), and kept only where it lies on the home's own
//! mount or a granted dataset's -- the mount `statx(2)` names it on: so a
//! dataset is walked into, and any other file system mounted beneath the
//! home is not, and is held closed, as `RESOLVE_NO_XDEV` would refuse it.
//! A dataset is known by its mount, not by its path, so that a directory
//! above it renamed -- which moves the mount with it -- leaves it a dataset
//! where it went. A dataset's root is opened once, beneath the home, and
//! its mount kept only where it is a mount's root: a name the feed's service
//! gave that is no mount's root now is passed over.

use std::os::fd::OwnedFd;

use atomos_syscall::fs::{
    AtFlags, FileHandle, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags,
};
use atomos_syscall_process::Errno;

use crate::names::Identity;

/// The home and the datasets beneath it.
#[derive(Debug)]
pub struct Home {
    /// The home's own directory.
    home: OwnedFd,
    /// The mounts a directory of the home may lie on: the home's own, then
    /// each dataset's.
    mounts: Vec<u64>,
}

impl Home {
    /// The home `home` alone.
    #[must_use]
    pub fn new(home: OwnedFd) -> Self {
        Self::with_datasets(home, &[])
    }

    /// The home `home` and the datasets beneath it at `datasets`, their
    /// paths beneath it: each opened beneath the home and kept where it is
    /// a mount's root.
    #[must_use]
    pub fn with_datasets(home: OwnedFd, datasets: &[String]) -> Self {
        let mut mounts: Vec<u64> = mount_of(&home).map(|(id, _)| id).into_iter().collect();
        mounts.extend(datasets.iter().filter_map(|path| {
            let root = atomos_syscall::fs::openat2(
                &home,
                path.as_str(),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
            )
            .ok()?;
            match mount_of(&root) {
                Ok((id, true)) => Some(id),
                _ => None,
            }
        }));
        Self { home, mounts }
    }

    /// The home's own directory.
    #[must_use]
    pub fn directory(&self) -> &OwnedFd {
        &self.home
    }

    /// How many datasets are kept.
    #[must_use]
    pub fn datasets(&self) -> usize {
        self.mounts.len().saturating_sub(1)
    }

    /// The directory at `path` beneath the home opened: beneath it,
    /// following no link, on the home's mount or a dataset's.
    ///
    /// # Errors
    ///
    /// What the kernel answered, and [`Errno::XDEV`] for a directory on
    /// another mount than the home's or a dataset's.
    pub fn opened(&self, path: &[u8]) -> Result<OwnedFd, Errno> {
        if path.is_empty() {
            return atomos_syscall::fs::openat(
                &self.home,
                c".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            );
        }
        let directory = atomos_syscall::fs::openat2(
            &self.home,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )?;
        let (mount, _) = mount_of(&directory)?;
        if !self.mounts.contains(&mount) {
            return Err(Errno::XDEV);
        }
        Ok(directory)
    }
}

/// The mount `file` lies on, and whether it is that mount's root.
fn mount_of(file: &OwnedFd) -> Result<(u64, bool), Errno> {
    // Every kernel atomos runs (6.12) says a file's mount (since 5.8).
    let asked = atomos_syscall::fs::statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    let root = StatxAttributes::MOUNT_ROOT.bits();
    Ok((
        asked.stx_mnt_id,
        asked.stx_attributes_mask & root != 0 && asked.stx_attributes & root != 0,
    ))
}

/// The identity of the open file `file`: its file system's identifier and
/// its handle there.
///
/// # Errors
///
/// What the kernel answered.
pub fn identity(file: &OwnedFd) -> Result<Identity, Errno> {
    let filesystem = atomos_syscall::fs::fstatfs(file)?.f_fsid;
    let (handle, _) = FileHandle::of(file)?;
    Ok(Identity { filesystem, handle })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{Home, identity};

    #[test]
    fn a_name_that_is_no_mount_s_root_or_not_there_is_no_dataset() {
        let home = tempfile::tempdir().expect("a home");
        fs::create_dir(home.path().join("plain")).expect("a directory");
        let opened = OwnedFd::from(fs::File::open(home.path()).expect("the home"));
        let names = ["plain".to_owned(), "none".to_owned(), "..".to_owned()];
        let kept = Home::with_datasets(opened, &names);
        assert_eq!(kept.datasets(), 0);
        // A directory beneath it is opened from the home, on its file
        // system; `..` and a link lead nowhere.
        let plain = kept.opened(b"plain").expect("opened");
        assert_eq!(
            identity(&plain).expect("its identity").filesystem,
            identity(kept.directory()).expect("the home's").filesystem
        );
        assert_eq!(kept.opened(b"..").map(drop), Err(Errno::XDEV));
        std::os::unix::fs::symlink("plain", home.path().join("link")).expect("a link");
        assert_eq!(kept.opened(b"link").map(drop), Err(Errno::NOTDIR));
    }

    #[test]
    fn a_mount_beneath_the_home_that_is_no_dataset_is_another_mount() {
        // `/` as a home: `/proc` is beneath it, a mount of its own, and no
        // dataset until it is granted as one.
        let root = || OwnedFd::from(fs::File::open(Path::new("/")).expect("/"));
        let alone = Home::new(root());
        assert_eq!(alone.opened(b"proc").map(drop), Err(Errno::XDEV));
        let granted = Home::with_datasets(root(), &["proc".to_owned()]);
        assert_eq!(granted.datasets(), 1);
        granted.opened(b"proc").expect("a dataset's root");
        granted.opened(b"proc/sys").expect("beneath it");
    }
}
