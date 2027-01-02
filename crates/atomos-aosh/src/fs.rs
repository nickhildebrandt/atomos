// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/fs.rs`; the message catalogue's look-up and the
//! Cygwin lock cut; its names, errors and documentation by atomos's rules.
//!
//! A file read and rewritten by several shells at once: a lock on its
//! directory, a load that sees one consistent state of the file, and a
//! rewrite through a temporary file renamed into place, each with a
//! fallback where the file system has no locks.

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd as _,
        unix::{ffi::OsStringExt as _, fs::MetadataExt as _},
    },
    path::PathBuf,
};

use atomos_aosh_tempfile::random_filename;
use atomos_aosh_widestring::{osstr2wcstring, wcs2bytes, wcs2osstring};
use libc::{LOCK_EX, LOCK_SH, c_int};
use nix::{errno::Errno, fcntl::OFlag, sys::stat::Mode};

use crate::{
    fds::wopen_cloexec,
    flog, flogf,
    path::{DirRemoteness, path_remoteness},
    prelude::*,
    wutil::{FileId, file_id_for_file, file_id_for_path, wdirname, wunlink},
};

/// Creates a temporary file in the same directory as as `original_path`, meaning `original_path`
/// must be a valid file path. The filename will be created by appending random alphanumeric ASCII
/// chars to the `original_filename`.
fn create_temporary_file(original_path: &wstr) -> Result<(File, WString), io::Error> {
    let original_path = PathBuf::from(OsString::from_vec(wcs2bytes(original_path)));
    // The original path must be a valid file path: a name in a directory.
    let (Some(prefix), Some(directory)) = (original_path.file_name(), original_path.parent())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a temporary file is made beside a file, and the path names no file in a directory",
        ));
    };
    let prefix = prefix.to_owned();
    let (path, result) = atomos_aosh_tempfile::create_file_with_retry(|| {
        directory.join(random_filename(prefix.clone()))
    });
    match result {
        Ok(file) => Ok((file, osstr2wcstring(path))),
        Err(error) => {
            flog!(
                error,
                sprintf!(
                    "Unable to create temporary file '%s': %s",
                    path.to_wstring(),
                    error
                )
            );
            Err(error)
        }
    }
}

/// Use this struct for all accesses to file which need mutual exclusion.
/// Otherwise, races on the file are possible.
/// The lock is released when this struct is dropped.
#[derive(Debug)]
pub struct LockedFile {
    /// This is the file which requires mutual exclusion.
    /// It should only be accessed through this struct,
    /// because the locks used here do not protect from other accesses to the file.
    data_file: File,
    /// The parent directory, opened and locked in place of the data file.
    /// The lock is not placed on the data file directly due to issues with renaming.
    /// If the data file is renamed after opening and before locking it,
    /// There are two independent files around, whose locks do not interact.
    /// In some cases this can be identified by checking file identifiers and timestamps,
    /// but even with such checks races and corresponding file corruption can occur.
    /// It is simpler to lock a different path, which does not change.
    ///
    /// We may fail to lock (e.g. on lockless NFS - see fish-shell issue 685.
    /// In that case, we proceed as if locking succeeded.
    /// This might result in corruption,
    /// but the alternative of not being able to access the file at all is not desirable either.
    locked_directory: File,
}

/// The mode a file guarded by a [`LockedFile`] is created with: readable and writable by its owner
/// alone, as the history and the universal variables are a person's own.
pub const LOCKED_FILE_MODE: Mode = Mode::from_bits_truncate(0o600);

/// How a [`LockedFile`] is held: shared by readers, or exclusive for a writer.
#[derive(Debug, Clone, Copy)]
pub enum LockingMode {
    /// A shared lock, for reading the file.
    Shared,
    /// An exclusive lock, for changing the file in the way named.
    Exclusive(WriteMethod),
}

/// How a writer holding an exclusive [`LockedFile`] changes its file.
#[derive(Debug, Clone, Copy)]
pub enum WriteMethod {
    /// Data is appended to the file, which is made if missing.
    Append,
    /// A temporary file is written and then renamed into the file's place.
    RenameIntoPlace,
}

impl LockingMode {
    /// The operation `flock` takes for this mode on the file's directory.
    #[must_use]
    pub fn flock_op(self) -> c_int {
        match self {
            Self::Shared => LOCK_SH,
            Self::Exclusive(_) => LOCK_EX,
        }
    }

    /// The flags the data file is opened with in this mode.
    #[must_use]
    pub fn file_flags(self) -> OFlag {
        match self {
            Self::Shared => OFlag::O_RDONLY,
            Self::Exclusive(WriteMethod::Append) => {
                OFlag::O_WRONLY | OFlag::O_APPEND | OFlag::O_CREAT
            }
            Self::Exclusive(WriteMethod::RenameIntoPlace) => OFlag::O_RDWR | OFlag::O_CREAT,
        }
    }
}

impl LockedFile {
    /// Creates a [`LockedFile`].
    /// Use this for any access to a which requires mutual exclusion, as it ensures correct locking.
    /// Use [`LockingMode::Exclusive`] if you want to modify the file in any way.
    /// Otherwise you should use [`LockingMode::Shared`].
    /// Two modes of modification are supported:
    /// - Appending
    /// - Writing to a temporary file which is then renamed into place.
    ///   File flags are derived from the [`LockingMode`].
    ///   `file_path` is the file's path; the directory it names is the one locked.
    ///
    /// # Errors
    ///
    /// The directory is on a remote file system (locking is disabled there), the directory or
    /// the file cannot be opened, or the lock cannot be taken for another reason than an
    /// interruption.
    pub fn new(locking_mode: LockingMode, file_path: &wstr) -> Result<Self, io::Error> {
        let dir_path = wdirname(file_path);

        if path_remoteness(dir_path) == DirRemoteness::Remote {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Directory considered remote. Locking is disabled on remote file systems.",
            ));
        }

        // We start by locking the directory.
        // This is required to avoid racing modifications by other threads/processes.
        let dir_fd = wopen_cloexec(dir_path, OFlag::O_RDONLY, Mode::empty())?;

        // Try locking the directory. Retry if locking was interrupted.
        while unsafe { libc::flock(dir_fd.as_raw_fd(), locking_mode.flock_op()) } == -1 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }

        // Open the data file
        let data_file = wopen_cloexec(file_path, locking_mode.file_flags(), LOCKED_FILE_MODE)?;

        Ok(Self {
            data_file,
            locked_directory: dir_fd,
        })
    }

    /// The data file, for reading or writing it while the lock is held.
    #[must_use]
    pub fn get(&self) -> &File {
        &self.data_file
    }

    /// The data file, mutably, for writing it while the lock is held.
    pub fn get_mut(&mut self) -> &mut File {
        &mut self.data_file
    }

    /// Calling `fsync` and then closing the file is required for correctness on some file systems
    /// before renaming the file.
    /// <https://www.comp.nus.edu.sg/~lijl/papers/ferrite-asplos16.pdf>
    /// <https://archive.kernel.org/oldwiki/btrfs.wiki.kernel.org/index.php/FAQ.html#What_are_the_crash_guarantees_of_overwrite-by-rename.3F>
    /// Returns the lock file so that the lock can be kept.
    ///
    /// # Errors
    ///
    /// The data file's `fsync` fails (see [`fsync`]).
    pub fn fsync_close_and_keep_lock(self) -> Result<File, io::Error> {
        fsync(&self.data_file)?;
        Ok(self.locked_directory)
    }
}

/// Reimplementation of `std::sys::fs::unix::File::fsync` using publicly accessible functionality.
/// This function is used instead of `sync_all` due to concerns of that being too slow on macOS,
/// since there `libc::fcntl(fd, libc::F_FULLFSYNC)` is used internally.
/// This weakens our guarantees on macOS.
///
/// # Errors
///
/// `fsync` fails with another error than an interruption, which is retried.
pub fn fsync(file: &File) -> Result<(), io::Error> {
    loop {
        match nix::unistd::fsync(file) {
            Ok(()) => return Ok(()),
            Err(Errno::EINTR) => {}
            Err(error) => {
                let os_error = io::Error::from(error);
                flogf!(synced_file_access, "fsync failed: %s", os_error);
                return Err(os_error);
            }
        }
    }
}

/// Runs the `load` function, which should see a consistent state of the file at `path`.
/// To ensure a consistent state, we use locks to prevent modifications by others.
/// If locking is unavailable, the `load` function might be executed multiple times,
/// until it manages a run without the file being modified in the meantime, or until the maximum
/// number of allowed attempts is reached.
/// If the file does not exist this function will return an error.
///
/// # Errors
///
/// The file does not exist or cannot be opened or read, `load` fails while the lock is held, or,
/// without a lock, no attempt of the allowed number saw the file unchanged.
pub fn lock_and_load<F, UserData>(path: &wstr, load: F) -> Result<(FileId, UserData), io::Error>
where
    F: Fn(&File, FileId) -> Result<UserData, io::Error>,
{
    match LockedFile::new(LockingMode::Shared, path) {
        Ok(locked_file) => {
            let file_id = file_id_for_file(locked_file.get())?;
            let user_data = load(locked_file.get(), file_id.clone())?;
            return Ok((file_id, user_data));
        }
        Err(error) => {
            flogf!(
                synced_file_access,
                "Error acquiring shared lock on the directory of '%s': %s",
                path,
                error,
            );
            // This function might be called when the file does not exist.
            if error.kind() == io::ErrorKind::NotFound {
                // There is no point in continuing in this function if the file does not
                // exist.
                return Err(error);
            }
        }
    }

    flog!(
        synced_file_access,
        "flock-based locking is disabled. Using fallback implementation."
    );

    // Fallback implementation for situations where locking is unavailable.
    let max_attempts = 1000;
    for _ in 0..max_attempts {
        // If we cannot open the file, there is nothing we can do,
        // so just return immediately.
        let file = wopen_cloexec(path, OFlag::O_RDONLY, Mode::empty())?;
        let initial_file_id = file_id_for_file(&file)?;
        let Ok(loaded_data) = load(&file, initial_file_id.clone()) else {
            // Retry if load function failed. Because we do not hold a lock, this might be
            // caused by concurrent modifications.
            continue;
        };

        let final_file_id = file_id_for_path(path)?;
        if initial_file_id != final_file_id {
            continue;
        }
        // If the file id did not change, we assume that we loaded a consistent state.
        return Ok((final_file_id, loaded_data));
    }
    Err(io::Error::other(
        "Failed to update the file. Locking is disabled, and the fallback code did not succeed within the permissible number of attempts.",
    ))
}

/// What a rewrite of [`rewrite_via_temporary_file`] made: whether the temporary file is to replace
/// the file, and what the rewrite found for its caller.
#[derive(Debug)]
pub struct PotentialUpdate<UserData> {
    /// Whether the temporary file is renamed into the file's place; when not, the file stays as
    /// it was and the temporary file is removed.
    pub do_save: bool,
    /// What the rewrite returns to its caller.
    pub data: UserData,
}

/// Use this function for updating a file based on its current content,
/// for files which might be accessed at the same time by other threads/processes.
/// The basic principle is to create a temporary file, take a lock on the file to be rewritten,
/// do the rewrite (which might involve reading the old file contents),
/// and finally release the lock.
/// Error handling (especially the case where locking is not possible) makes the implementation
/// non-straightforward.
///
/// # Arguments
///
/// - `path`: The path to the file which should be updated.
/// - `rewrite`: The function which handles reading from the file and writing to a temporary file.
///   The first argument is for the file to read from, the second for the temporary file to
///   write to.  On success, the value returned by `rewrite` is included in this functions
///   return value. Be careful about side effects of `rewrite`. It might get executed multiple
///   times. Try to avoid side effects and instead extract any data you might need and return
///   them on success.  Then, apply the desired side effects once this function has returned
///   successfully.
///
/// # Return value
///
/// On success, the [`FileId`] of the rewritten file is returned, alongside the value returned by
/// `rewrite`. Note that if locking is unavailable, the [`FileId`] might be the id of a different
/// version of the file, which was written after this function renamed the temporary file to `path`
/// but before we obtained the [`FileId`] from `path`. This is a race condition we do not detect.
///
/// # Errors
///
/// The temporary file cannot be made or reopened, the file cannot be opened, read, synced or
/// renamed into place, `rewrite` fails while the lock is held, or, without a lock, no attempt of
/// the allowed number saw the file unchanged.
pub fn rewrite_via_temporary_file<F, UserData>(
    path: &wstr,
    rewrite: F,
) -> Result<(FileId, PotentialUpdate<UserData>), io::Error>
where
    F: Fn(&File, &mut File) -> Result<PotentialUpdate<UserData>, io::Error>,
{
    let (temporary_file, temporary_name) = create_temporary_file(path)?;
    let result = try_rewriting(path, rewrite, &temporary_name, temporary_file);
    // Do not leave the tmpfile around.
    // Note that we do not unlink when renaming succeeded.
    // In that case, it would be unnecessary, because the file will no longer exist at the path,
    // but it also enables a race condition, where after renaming succeeded, a different fish
    // instance creates a tmpfile with the same name (unlikely but possible), which we would then
    // delete here.
    if result.is_err()
        || result
            .as_ref()
            .is_ok_and(|(_file_id, potential_update)| !potential_update.do_save)
    {
        _ = wunlink(&temporary_name);
    }
    result
}

/// Updates the metadata of the `new_file` to match the `old_file`.
/// Also updates the mtime of the `new_file` to the current time manually, to work around
/// operating systems which do not update the internal time used for such time stamps
/// frequently enough. This is important for [`FileId`] comparisons.
fn update_metadata(old_file: &File, new_file: &File) {
    use nix::{
        sys::{stat::futimens, time::TimeSpec},
        time::{ClockId, clock_gettime},
    };

    // Ensure we maintain the ownership and permissions of the original (fish-shell issue
    // 2355). If the stat fails, we assume (hope) our default permissions are correct. This
    // corresponds to e.g. someone running sudo -E as the very first command. If they
    // did, it would be tricky to set the permissions correctly. (bash doesn't get this
    // case right either).
    if let Ok(metadata) = old_file.metadata() {
        if let Err(error) =
            std::os::unix::fs::fchown(new_file, Some(metadata.uid()), Some(metadata.gid()))
        {
            flog!(
                synced_file_access,
                "Error when changing ownership of file:",
                error
            );
        }
        if let Err(error) = new_file.set_permissions(metadata.permissions()) {
            flog!(
                synced_file_access,
                "Error when changing mode of file:",
                error
            );
        }
    } else {
        flog!(synced_file_access, "Could not get metadata for file");
    }
    // Linux by default stores the mtime with low precision, low enough that updates that occur
    // in quick succession may result in the same mtime (even the nanoseconds field). So
    // manually set the mtime of the new file to a high-precision clock. Note that this is only
    // necessary because Linux aggressively reuses inodes, causing the ABA problem; on other
    // platforms we tend to notice the file has changed due to a different inode.
    //
    // The current time within the Linux kernel is cached, and generally only updated on a timer
    // interrupt. So if the timer interrupt is running at 10 milliseconds, the cached time will
    // only be updated once every 10 milliseconds.
    if let Ok(now) = clock_gettime(ClockId::CLOCK_REALTIME) {
        // Don't change atime.
        _ = futimens(new_file, &TimeSpec::UTIME_OMIT, &now);
    }
}

/// Renames a file from `old_name` to `new_name`.
fn rename_file(old_name: &wstr, new_name: &wstr) -> Result<(), io::Error> {
    if let Err(error) = std::fs::rename(wcs2osstring(old_name), wcs2osstring(new_name)) {
        flog!(
            error,
            sprintf!("Error when renaming file: %s", error.to_string())
        );
        return Err(error);
    }
    Ok(())
}

/// The main body of [`rewrite_via_temporary_file`], a function of its own so that the temporary
/// file is unlinked reliably whatever it returns.
// This can be achieved more concisely using a `ScopeGuard` which unlinks the file when it is
// closed, but this does not work if the file should be closed before renaming, which is
// necessary for the whole process to work reliably on some filesystems.
fn try_rewriting<F, UserData>(
    path: &wstr,
    rewrite: F,
    temporary_name: &wstr,
    mut temporary_file: File,
) -> Result<(FileId, PotentialUpdate<UserData>), io::Error>
where
    F: Fn(&File, &mut File) -> Result<PotentialUpdate<UserData>, io::Error>,
{
    // We want to rewrite the file.
    // To avoid issues with crashes during writing,
    // we write to a temporary file and once we are done, this file is renamed such that it
    // replaces the original file.
    // To avoid races, we need to have exclusive access to the file for the entire
    // duration, which we get via an exclusive lock on the parent directory.
    // Taking a shared lock first and later upgrading to an exclusive one could result in a
    // deadlock, so we take an exclusive one immediately.
    match LockedFile::new(LockingMode::Exclusive(WriteMethod::RenameIntoPlace), path) {
        Ok(locked_file) => {
            let potential_update = rewrite(locked_file.get(), &mut temporary_file)?;
            // In case the `LockedFile` is destroyed, this variable keeps the lock file in
            // scope, to prevent releasing the lock too early.
            let mut _lock_file = None;
            if potential_update.do_save {
                update_metadata(locked_file.get(), &temporary_file);
                _lock_file = Some(locked_file.fsync_close_and_keep_lock()?);
                rename_file(temporary_name, path)?;
            }
            return Ok((file_id_for_path(path)?, potential_update));
        }
        Err(error) => {
            flogf!(
                synced_file_access,
                "Error acquiring exclusive lock on the directory of '%s': %s",
                path,
                error,
            );
        }
    }

    // If this is reached, we assume that locking is not available so we use a fallback
    // implementation which tries to avoid race conditions, but in the case of contention it is
    // possible that some writes are lost.

    flog!(
        synced_file_access,
        "flock-based locking is disabled. Using fallback implementation."
    );

    // Give up after this many unsuccessful attempts.
    // TODO: which value, should this be a constant shared with other retrying logic?
    let max_attempts = 1000;
    for _ in 0..max_attempts {
        // Reopen the tmpfile. This is important because it might have been closed by
        // explicitly dropping it.
        temporary_file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(wcs2osstring(temporary_name))?;

        // The file may not exist yet.
        let initial_file_id = match file_id_for_path(path) {
            Ok(file_id) => Some(file_id),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        // If we cannot open the file, there is nothing we can do,
        // so just return immediately.
        let old_file = wopen_cloexec(path, OFlag::O_RDONLY | OFlag::O_CREAT, LOCKED_FILE_MODE)?;
        let opened_file_id = file_id_for_file(&old_file)?;
        if initial_file_id.is_some() && initial_file_id.as_ref() != Some(&opened_file_id) {
            // File ID changed (and not just because the file was created by us).
            continue;
        }
        let Ok(potential_update) = rewrite(&old_file, &mut temporary_file) else {
            // Retry if rewrite function failed. Because we do not hold a lock, this might be
            // caused by concurrent modifications.
            continue;
        };

        if potential_update.do_save {
            update_metadata(&old_file, &temporary_file);
            // fsync + close as described in
            // https://archive.kernel.org/oldwiki/btrfs.wiki.kernel.org/index.php/FAQ.html#What_are_the_crash_guarantees_of_overwrite-by-rename.3F
            fsync(&temporary_file)?;
            std::mem::drop(temporary_file);
        }

        let mut final_file_id = file_id_for_path(path)?;
        if opened_file_id != final_file_id {
            continue;
        }

        // If we reach this point, the file ID did not change while we read the old file and wrote
        // to `temporary_file`. Now we replace the old file with the `temporary_file`.
        // Note that we cannot prevent races here.
        // If the file is modified by someone else between the syscall for determining the [`FileId`]
        // and the rename syscall, these modifications will be lost.

        if potential_update.do_save {
            // Do not retry on rename failures, as it is unlikely that these will disappear if we retry.
            rename_file(temporary_name, path)?;
            final_file_id = file_id_for_path(path)?;
        }
        // Note that this might not match the version of the file we just wrote.
        // (If we did write.)
        return Ok((final_file_id, potential_update));
    }
    Err(io::Error::other(
        "Failed to update the file. Locking is disabled, and the fallback code did not succeed within the permissible number of attempts.",
    ))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::Path;

    use super::{PotentialUpdate, rewrite_via_temporary_file};
    use crate::prelude::*;

    /// The names of the entries of `directory`, sorted.
    fn entries(directory: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = std::fs::read_dir(directory)
            .expect("the directory is read")
            .map(|entry| entry.expect("the entry is read").file_name())
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-SHELL-467. Technique: boundary. Oracle: specification.
    ///
    /// A path that names no file in a directory -- the root, or one that
    /// ends in `..` -- is refused as invalid input before any rewrite, and
    /// no temporary file is left beside it.
    #[test]
    fn a_path_naming_no_file_in_a_directory_is_refused_as_invalid_input() {
        let directory = Path::new(crate::common::BUILD_DIR).join("fs-tests");
        _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(directory.join("inner")).expect("the test's directory");
        let before = entries(&directory);
        let beyond = format!("{}/inner/..", directory.display());
        for path in [L!("/"), &WString::from_str(&beyond)] {
            let refused =
                rewrite_via_temporary_file(path, |_, _| -> io::Result<PotentialUpdate<()>> {
                    panic!("the rewrite of {path} is not run")
                })
                .expect_err("the path is refused");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{path}");
        }
        assert_eq!(entries(&directory), before);
        std::fs::remove_dir_all(&directory).expect("the test's directory removed");
    }
}
