// SPDX-License-Identifier: Apache-2.0

//! The Trash portal, `org.freedesktop.portal.Trash` version 1: a file an
//! app hands over by its descriptor, moved to the person's trash as the
//! freedesktop.org Trash specification (1.0) lays it out, so that the
//! person can restore it from Files.
//!
//! **The file is the descriptor, never a name the caller says.** The
//! portal learns where the file is from the kernel (`/proc/self/fd/N`),
//! opens its directory by that path with no symbolic link followed
//! anywhere on the way -- one name at a time from `/`, each `O_NOFOLLOW`,
//! for `openat2`'s resolution is refused (`ENOSYS`) under the
//! `RestrictSUIDSGID=` a person's unit carries -- and moves it
//! only where the name in that directory is still the very file handed
//! over (its device and inode). The trash itself -- `Trash`, its `files`
//! and its `info` -- is opened below the data directory with no link
//! followed either. The trash's record of where it came from is written
//! first, exclusively and with no link followed, and the file is moved
//! without replacing anything (`RENAME_NOREPLACE`). So the classes of
//! xdg-desktop-portal's Trash faults are closed by construction: a
//! symbolic link planted in the file's path or as the trash, a name
//! swapped for another file, and a trash record written through a link
//! (CVE-2026-40354's class). The data directory is the person's, its path
//! taken as the session says it.
//!
//! **Who may trash what** (decision 0227). Trashing is removing, so the
//! caller must be able to write the file: an unconfined process of the
//! person ([`App::Host`]) may trash what the person may, as xdg-desktop-
//! portal lets the host; a confined app only a file it opened for reading
//! and writing, or one it holds by `O_PATH` that the kernel says it may
//! write through that descriptor -- which carries the app's own view, a
//! file its sandbox binds read-only being unwritable through it. A
//! descriptor opened for writing alone, or `O_PATH` with `O_NOFOLLOW` (a
//! link itself), is refused as xdg-desktop-portal refuses it.
//!
//! **Where it goes** is the desktop's one trash's ([`atomos_trash`]), as
//! Files puts a file there: the person's own trash, `$XDG_DATA_HOME/Trash`,
//! for a file on the data directory's file system; else the trash of the
//! file's own file system at its top directory (`.Trash/$uid` or
//! `.Trash-$uid`); none on a file system of the system's own, where the
//! file is not trashed. The trash's record is written first, exclusively,
//! with no link followed, and synced; the file is then moved without
//! replacing anything (`RENAME_NOREPLACE`), from the directory opened
//! above, so the name moved is the one judged.

use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::path::{Component, Path, PathBuf};

use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::fs::{
    Access, AtFlags, CWD, Mode, OFlags, Stat, accessat, fcntl_getfl, fstat, openat, statat,
};
use atomos_syscall_process::Errno;
use atomos_trash::Trash;

use crate::caller::App;

/// The interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Trash");

/// Its version.
pub const VERSION: u32 = 1;

/// Why a file was not trashed. What it says names no file of the
/// person's: a path below their home is held as a person's content,
/// for the caller to compare, and its text says which step failed
/// (CONTRIBUTING §12d, "No entry holds a person's content").
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The call carries no descriptor of the index it names.
    #[error("the call carries no descriptor of the index it names")]
    Undescribed,
    /// The descriptor's flags or status could not be read.
    #[error("the descriptor could not be looked at")]
    Descriptor(#[source] Errno),
    /// `O_PATH` with `O_NOFOLLOW`: a link itself.
    #[error("the descriptor is a link itself (O_PATH with O_NOFOLLOW)")]
    Link,
    /// Opened for writing alone.
    #[error("the descriptor is opened for writing alone")]
    WriteOnly,
    /// The caller may not write the file.
    #[error("{0} may not write the file it handed over")]
    Unwritable(App),
    /// The kernel names no path of the file the portal can reach.
    #[error("the file has no path the portal reaches")]
    Unresolved,
    /// The file's directory could not be opened, or its name there is no
    /// longer the file: said without the path, a person's file (§12d).
    #[error("the file's name is no longer the file handed over, or its directory cannot be opened")]
    Moved(PathBuf),
    /// The trash did not take the file: its file system keeps none, the
    /// trash is unusable, or the record or the move failed.
    #[error("the trash did not take the file")]
    Trash(#[source] atomos_trash::Error),
}

/// `file` -- where the call carried one -- moved to the person's `trash`
/// for `app`: the name it has there.
///
/// # Errors
///
/// [`Error`] for a file the caller may not remove, that cannot be told
/// apart from another, or that cannot be moved.
pub fn trashed(file: Option<&OwnedFd>, app: &App, trash: &Trash) -> Result<String, Error> {
    let file = file.ok_or(Error::Undescribed)?;
    let flags = fcntl_getfl(file).map_err(Error::Descriptor)?;
    let status = fstat(file).map_err(Error::Descriptor)?;
    let writable = if flags.contains(OFlags::PATH) {
        if flags.contains(OFlags::NOFOLLOW) {
            return Err(Error::Link);
        }
        *app == App::Host || accessat(file, "", Access::WRITE_OK, AtFlags::EMPTY_PATH).is_ok()
    } else if flags.contains(OFlags::WRONLY) {
        return Err(Error::WriteOnly);
    } else {
        *app == App::Host || flags.contains(OFlags::RDWR)
    };
    if !writable {
        return Err(Error::Unwritable(app.clone()));
    }
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let path = std::fs::read_link(link).map_err(|_| Error::Unresolved)?;
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Unresolved);
    };
    let moved = || Error::Moved(path.clone());
    let directory = through_no_link(directory).map_err(|_| moved())?;
    let named = statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| moved())?;
    if !same(&named, &status) {
        return Err(moved());
    }
    let trash = trash.for_file(&path, status.st_dev).map_err(Error::Trash)?;
    let deleted = jiff::ZonedDateTime::now().datetime();
    let put = trash
        .put_at(directory.as_fd(), name, &path, &deleted)
        .map_err(Error::Trash)?;
    Ok(put.name.to_string_lossy().into_owned())
}

/// The directory at the absolute `path`, opened as `O_PATH` one name at a
/// time from `/`, each through no link: a link anywhere on the way, or a
/// `..`, is refused.
fn through_no_link(path: &Path) -> Result<OwnedFd, Errno> {
    let flags = OFlags::PATH | OFlags::DIRECTORY;
    let mut directory = openat(CWD, "/", flags, Mode::empty())?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                directory = openat(&directory, name, flags | OFlags::NOFOLLOW, Mode::empty())?;
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(Errno::INVAL);
            }
        }
    }
    Ok(directory)
}

/// Whether two statuses are of one file.
const fn same(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_trash::Trash;

    use super::{Error, through_no_link, trashed};
    use crate::caller::App;

    #[test]
    fn a_call_without_its_descriptor_trashes_nothing() {
        let data = tempfile::tempdir().expect("a directory");
        let trash = Trash::new(data.path(), 1000, &data.path().join("mountinfo"));
        assert!(matches!(
            trashed(None, &App::Host, &trash),
            Err(Error::Undescribed)
        ));
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- each refusal that
    /// holds the file's path. Oracle: the journal's content rule
    /// (D-20261225-0413 as the coordinator reads it): what a refusal says,
    /// with every cause under it, names which step failed and no file of the
    /// person's, while the path stays the caller's to compare.
    #[test]
    fn a_refusal_says_which_step_failed_and_names_no_file_of_the_person_s() {
        let path = || PathBuf::from("/home/ada/Letters/to Bea.txt");
        let said: Vec<String> = [
            Error::Moved(path()),
            Error::Trash(atomos_trash::Error::NoFreeName { path: path() }),
        ]
        .iter()
        .map(|error| atomos_error::said(error))
        .collect();
        assert_eq!(
            said,
            [
                "the file's name is no longer the file handed over, or its directory cannot be opened",
                "the trash did not take the file: no free name was found in the trash",
            ]
        );
    }

    /// Verifies: decision 0227 as amended 2026-12-26 -- the file's
    /// directory reached through no link, without `openat2`.
    /// Technique: equivalence partitioning -- the root, a directory, a
    /// link to it, a path that climbs. Oracle: open(2)'s `O_NOFOLLOW`.
    #[test]
    fn a_directory_is_reached_through_no_link_and_no_climb() {
        assert!(through_no_link(Path::new("/")).is_ok());
        let place = tempfile::tempdir().expect("a directory");
        // The temporary directory's own path, any link on it resolved.
        let place = std::fs::canonicalize(place.path()).expect("its path");
        std::fs::create_dir(place.join("real")).expect("a directory");
        std::os::unix::fs::symlink("real", place.join("link")).expect("a link");
        assert!(through_no_link(&place.join("real")).is_ok());
        assert!(through_no_link(&place.join("link")).is_err());
        assert!(through_no_link(&place.join("real/../real")).is_err());
    }
}
