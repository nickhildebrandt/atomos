// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/fs.rs`; the message catalogue's look-up and the
//! Cygwin lock cut; the lock taken by atomos's one lock (`Locked`), the rewrite's
//! temporary file, its rename and its sync by atomos's one replacement
//! (`atomos_syscall_process::replacement`); its names, errors and
//! documentation by atomos's rules.
//!
//! A file read and rewritten by several shells at once: a lock on its
//! directory, a load that sees one consistent state of the file, and a
//! rewrite whose new content takes the file's name by atomos's one
//! replacement, each with a fallback where the file system has no locks.

use std::{
    fs::File,
    io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    time::SystemTime,
};

use atomos_aosh_widestring::wcs2osstring;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Owner, Permissions, Replacement, Unflushed,
};

use crate::{
    fds::wopen_cloexec,
    flog, flogf,
    path::{DirRemoteness, path_remoteness},
    prelude::*,
    wutil::{FileId, file_id_for_file, file_id_for_path, said_whole, wdirname},
};

/// The path of the file a rewrite replaces, which must name a file in a directory: the root, or a
/// path that ends in `..`, names none.
fn rewritten_path(path: &wstr) -> Result<PathBuf, io::Error> {
    let target = PathBuf::from(wcs2osstring(path));
    if target.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a file is rewritten through a new content beside it, and the path names no file in a \
             directory",
        ));
    }
    Ok(target)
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
    #[expect(
        dead_code,
        reason = "held, never read: the directory's lock lasts as long as this value, and is let \
                  go by name when it is dropped"
    )]
    locked_directory: Locked,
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
    /// A new content is written beside the file and then takes the file's name.
    RenameIntoPlace,
}

impl LockingMode {
    /// Takes this mode's lock on `directory`, the file's directory (`flock(2)`, by atomos's one
    /// lock, [`Locked`], which lets it go by name when it is dropped), waiting while another
    /// holds one that excludes it.
    fn lock(self, directory: File) -> Result<Locked, io::Error> {
        match self {
            Self::Shared => Locked::shared(directory),
            Self::Exclusive(_) => Locked::exclusive(directory),
        }
    }

    /// The flags the data file is opened with in this mode.
    #[must_use]
    pub fn file_flags(self) -> OFlags {
        match self {
            Self::Shared => OFlags::RDONLY,
            Self::Exclusive(WriteMethod::Append) => {
                OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE
            }
            Self::Exclusive(WriteMethod::RenameIntoPlace) => OFlags::RDWR | OFlags::CREATE,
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
    /// - Writing a new content beside the file, which then takes its name.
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

        lockable(path_remoteness(dir_path))?;

        // We start by locking the directory.
        // This is required to avoid racing modifications by other threads/processes.
        let locked_directory = locked_anew(
            || wopen_cloexec(dir_path, OFlags::RDONLY, Mode::empty()).map_err(io::Error::from),
            |directory| locking_mode.lock(directory),
        )?;

        // Open the data file
        let data_file = wopen_cloexec(file_path, locking_mode.file_flags(), LOCKED_FILE_MODE)?;

        Ok(Self {
            data_file,
            locked_directory,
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
}

/// Refuses a lock on a directory whose file system is remote: locking is disabled there.
///
/// # Errors
///
/// `remoteness` is [`DirRemoteness::Remote`].
fn lockable(remoteness: DirRemoteness) -> Result<(), io::Error> {
    if remoteness == DirRemoteness::Remote {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Directory considered remote. Locking is disabled on remote file systems.",
        ));
    }
    Ok(())
}

/// The lock `lock` takes on the directory `open` opens, retried while an attempt is interrupted:
/// the lock takes the directory's descriptor, which an interrupted attempt closes, so each
/// attempt opens it anew.
///
/// # Errors
///
/// The directory cannot be opened, or the lock cannot be taken for another reason than an
/// interruption.
fn locked_anew(
    open: impl Fn() -> Result<File, io::Error>,
    lock: impl Fn(File) -> Result<Locked, io::Error>,
) -> Result<Locked, io::Error> {
    loop {
        match lock(open()?) {
            Ok(locked) => return Ok(locked),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Puts what was written to `file` on the disk (`fsync(2)`, by the standard library's
/// [`File::sync_all`], which makes the call again where a signal interrupted it).
///
/// # Errors
///
/// `fsync` fails with another error than an interruption; the failure is logged.
pub fn fsync(file: &File) -> Result<(), io::Error> {
    file.sync_all().inspect_err(|error| {
        flogf!(synced_file_access, "fsync failed: %s", error);
    })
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
    loaded_without_lock(path, &load)
}

/// [`lock_and_load`] where no lock can be taken: `load` is run until it sees the file at `path`
/// unchanged from its open to its end, or the allowed attempts are spent.
///
/// # Errors
///
/// The file cannot be opened or its id read, or no attempt of the allowed number saw the file
/// unchanged.
fn loaded_without_lock<F, UserData>(path: &wstr, load: &F) -> Result<(FileId, UserData), io::Error>
where
    F: Fn(&File, FileId) -> Result<UserData, io::Error>,
{
    flog!(
        synced_file_access,
        "flock-based locking is disabled. Using fallback implementation."
    );

    // Fallback implementation for situations where locking is unavailable.
    let max_attempts = 1000;
    for _ in 0..max_attempts {
        // If we cannot open the file, there is nothing we can do,
        // so just return immediately.
        let file = wopen_cloexec(path, OFlags::RDONLY, Mode::empty())?;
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

/// What a rewrite of [`rewrite_via_temporary_file`] made: whether the new content is to replace
/// the file, and what the rewrite found for its caller.
#[derive(Debug)]
pub struct PotentialUpdate<UserData> {
    /// Whether the new content takes the file's name; when not, the file stays as it was and the
    /// new content goes.
    pub do_save: bool,
    /// What the rewrite returns to its caller.
    pub data: UserData,
}

/// Use this function for updating a file based on its current content,
/// for files which might be accessed at the same time by other threads/processes.
/// The basic principle is to take a lock on the file to be rewritten, write its new content
/// beside it (which might involve reading the old file contents), put the new content in its
/// place, and finally release the lock. The new content is atomos's one replacement
/// (`atomos_syscall_process::replacement`): synced before it takes the file's name, its
/// directory synced after, so that a reader meets the old content or the new, whole.
/// Error handling (especially the case where locking is not possible) makes the implementation
/// non-straightforward.
///
/// # Arguments
///
/// - `path`: The path to the file which should be updated.
/// - `rewrite`: The function which handles reading from the file and writing the new content.
///   The first argument is for the file to read from, the second for the new content to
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
/// version of the file, which was written after this function put the new content in place
/// but before we obtained the [`FileId`] from `path`. This is a race condition we do not detect.
///
/// # Errors
///
/// The path names no file in a directory, the new content cannot be made, the file cannot be
/// opened or read, the new content cannot be synced or put in place, `rewrite` fails while the
/// lock is held, or, without a lock, no attempt of the allowed number saw the file unchanged.
pub fn rewrite_via_temporary_file<F, UserData>(
    path: &wstr,
    rewrite: F,
) -> Result<(FileId, PotentialUpdate<UserData>), io::Error>
where
    F: Fn(&File, &mut File) -> Result<PotentialUpdate<UserData>, io::Error>,
{
    let target = rewritten_path(path)?;
    // We want to rewrite the file.
    // To avoid issues with crashes during writing, the new content is written beside the file
    // and then takes its name.
    // To avoid races, we need to have exclusive access to the file for the entire
    // duration, which we get via an exclusive lock on the parent directory.
    // Taking a shared lock first and later upgrading to an exclusive one could result in a
    // deadlock, so we take an exclusive one immediately.
    match LockedFile::new(LockingMode::Exclusive(WriteMethod::RenameIntoPlace), path) {
        Ok(locked_file) => {
            let replacement = replacement_of(&target, locked_file.get())?;
            let potential_update = rewritten(&replacement, locked_file.get(), &rewrite)?;
            // The lock is held until the new content has its name and its id is read:
            // `locked_file` lives to the end of this arm.
            if potential_update.do_save {
                put_in_place(replacement)?;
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
    rewritten_without_lock(path, &target, &rewrite)
}

/// [`rewrite_via_temporary_file`] where no lock can be taken: the file at `path` is rewritten
/// into a new content for `target` until the rewrite sees the file unchanged from its open to its
/// end, or the allowed attempts are spent. This tries to avoid races, but where another process
/// writes the file meanwhile, some writes may be lost.
///
/// # Errors
///
/// The file cannot be opened or its id read, the new content cannot be made, synced or put in
/// place, or no attempt of the allowed number saw the file unchanged.
fn rewritten_without_lock<F, UserData>(
    path: &wstr,
    target: &Path,
    rewrite: &F,
) -> Result<(FileId, PotentialUpdate<UserData>), io::Error>
where
    F: Fn(&File, &mut File) -> Result<PotentialUpdate<UserData>, io::Error>,
{
    flog!(
        synced_file_access,
        "flock-based locking is disabled. Using fallback implementation."
    );

    // Give up after this many unsuccessful attempts.
    // TODO: which value, should this be a constant shared with other retrying logic?
    let max_attempts = 1000;
    for _ in 0..max_attempts {
        // The file may not exist yet.
        let initial_file_id = match file_id_for_path(path) {
            Ok(file_id) => Some(file_id),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        // If we cannot open the file, there is nothing we can do,
        // so just return immediately.
        let old_file = wopen_cloexec(path, OFlags::RDONLY | OFlags::CREATE, LOCKED_FILE_MODE)?;
        let opened_file_id = file_id_for_file(&old_file)?;
        match initial_file_id {
            // File ID changed (and not just because the file was created by us).
            Some(initial_file_id) if initial_file_id != opened_file_id => continue,
            _ => {}
        }
        // A new content that cannot be made is no race: it is returned at once.
        let replacement = replacement_of(target, &old_file)?;
        let Ok(potential_update) = rewritten(&replacement, &old_file, rewrite) else {
            // Retry if rewrite function failed. Because we do not hold a lock, this might be
            // caused by concurrent modifications. Its new content goes with it.
            continue;
        };

        // The new content is synced before the file's id is looked at a last time, as fish
        // synced its temporary file there, so that the rename follows the look at once.
        if potential_update.do_save {
            fsync(replacement.file())?;
        }
        let mut final_file_id = file_id_for_path(path)?;
        if opened_file_id != final_file_id {
            continue;
        }

        // If we reach this point, the file ID did not change while we read the old file and wrote
        // the new content. Now the new content takes the old file's name.
        // Note that we cannot prevent races here.
        // If the file is modified by someone else between the syscall for determining the [`FileId`]
        // and the rename syscall, these modifications will be lost.

        if potential_update.do_save {
            // Do not retry on rename failures, as it is unlikely that these will disappear if we retry.
            put_in_place(replacement)?;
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

/// A new content for the file at `target`, beside it, given `old_file`'s permissions
/// (`fish-shell` issue 2355) -- or, where they cannot be read, the mode a guarded file is made
/// with -- and owned by the writer until [`rewritten`] gives it the old file's owner.
///
/// # Errors
///
/// The new content cannot be made in the file's directory; the failure is logged.
fn replacement_of(target: &Path, old_file: &File) -> Result<Replacement, io::Error> {
    let permissions = old_file
        .metadata()
        .map_or(LOCKED_FILE_MODE.bits(), |metadata| metadata.mode() & 0o7777);
    let attributes = Attributes {
        permissions: Permissions::Exactly(permissions),
        owner: Owner::Writer,
    };
    Replacement::beside(target, attributes, Existing::Replaced).inspect_err(|error| {
        flog!(
            error,
            sprintf!(
                "Unable to create temporary file '%s': %s",
                target.to_wstring(),
                said_whole(error)
            )
        );
    })
}

/// What `rewrite` makes of `old_file` in `replacement`'s file; where it is to be saved, the file
/// is given the old file's owner and the time now as its modification time.
///
/// # Errors
///
/// The new content's file cannot be lent to `rewrite`, or `rewrite` fails.
fn rewritten<F, UserData>(
    replacement: &Replacement,
    old_file: &File,
    rewrite: &F,
) -> Result<PotentialUpdate<UserData>, io::Error>
where
    F: Fn(&File, &mut File) -> Result<PotentialUpdate<UserData>, io::Error>,
{
    // The rewrite writes through a descriptor of its own of the new content's file: its callers
    // take the file mutably.
    let mut new_file = replacement.file().try_clone()?;
    let potential_update = rewrite(old_file, &mut new_file)?;
    if potential_update.do_save {
        keep_owner(old_file, replacement.file());
        // Linux by default stores the mtime with low precision, low enough that updates that
        // occur in quick succession may result in the same mtime (even the nanoseconds field). So
        // manually set the mtime of the new file to a high-precision clock, the access time left
        // as it is. Note that this is only necessary because Linux aggressively reuses inodes,
        // causing the ABA problem.
        //
        // The current time within the Linux kernel is cached, and generally only updated on a
        // timer interrupt. So if the timer interrupt is running at 10 milliseconds, the cached
        // time will only be updated once every 10 milliseconds.
        _ = replacement.file().set_modified(SystemTime::now());
    }
    Ok(potential_update)
}

/// Gives `new_file` `old_file`'s owner where the process may (`fish-shell` issue 2355): where it
/// may not -- someone ran the Shell by `sudo -E` as the very first command -- or the owner cannot
/// be read, the failure is logged and the new content stays the writer's, as fish keeps it (bash
/// does not get this case right either). A replacement that names its owner fails as a whole
/// where the owner cannot be given, so the owner is given here rather than by the replacement.
fn keep_owner(old_file: &File, new_file: &File) {
    let given = old_file.metadata().and_then(|metadata| {
        std::os::unix::fs::fchown(new_file, Some(metadata.uid()), Some(metadata.gid()))
    });
    if let Err(error) = given {
        flog!(
            synced_file_access,
            "Error when changing ownership of file:",
            error
        );
    }
}

/// `replacement` put in place: synced, given the file's name, and its directory synced. A
/// directory whose sync failed after the name was given leaves the new content in place, which
/// every reader meets: logged and taken as done, as fish, which synced no directory, took it.
///
/// # Errors
///
/// The new content could not be synced or given the file's name; the failure is logged.
fn put_in_place(replacement: Replacement) -> Result<(), io::Error> {
    committed(replacement.commit())
}

/// What a replacement's commit answered, as [`put_in_place`] takes it: a directory not synced
/// after the name was given is logged and taken as done; any other failure is logged and
/// returned.
///
/// # Errors
///
/// `answer` is a failure other than [`Unflushed`].
fn committed(answer: Result<(), io::Error>) -> Result<(), io::Error> {
    match answer {
        Ok(()) => Ok(()),
        Err(error) if Unflushed::is(&error) => {
            flog!(
                synced_file_access,
                "The file's directory was not synced:",
                error
            );
            Ok(())
        }
        Err(error) => {
            flog!(
                error,
                sprintf!("Error when renaming file: %s", said_whole(&error))
            );
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        fs::{self, File, Permissions},
        io::{self, Read as _, Write as _},
        os::unix::fs::{MetadataExt as _, PermissionsExt as _},
        path::{Path, PathBuf},
        time::SystemTime,
    };

    use atomos_syscall_process::{
        Errno,
        locked::Locked,
        replacement::{Attributes, Existing, Owner, Replacement, Unflushed},
    };

    use super::{
        PotentialUpdate, committed, fsync, keep_owner, loaded_without_lock, lock_and_load,
        lockable, locked_anew, rewrite_via_temporary_file, rewritten_without_lock,
    };
    use crate::{
        flog::categories, path::DirRemoteness, prelude::*, tests::prelude::serial, wutil::FileId,
    };

    /// The log of the guarded files' access on while this lives, so that each line it would
    /// write is made, and as it was again after: whether it was on.
    struct AccessLogged(bool);

    impl AccessLogged {
        /// Turns the log on.
        fn start() -> Self {
            Self(
                categories::synced_file_access
                    .enabled
                    .swap(true, std::sync::atomic::Ordering::Relaxed),
            )
        }
    }

    impl Drop for AccessLogged {
        fn drop(&mut self) {
            categories::synced_file_access
                .enabled
                .store(self.0, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A rewrite that fails at once, as a rewrite that is not to run would be refused by its
    /// caller had it run.
    fn failing_rewrite(_: &File, _: &mut File) -> io::Result<PotentialUpdate<()>> {
        Err(io::Error::other("the rewrite fails"))
    }

    /// The Shell's text of `path`, as its callers name a file.
    fn wide(path: &Path) -> WString {
        WString::from_str(path.to_str().expect("the test's path is text"))
    }

    /// A directory of the test's own named `name`, made anew.
    fn directory_of_its_own(name: &str) -> PathBuf {
        let directory = Path::new(crate::common::BUILD_DIR).join(format!("fs-tests-{name}"));
        // A directory an earlier run left, its permissions perhaps taken away, goes first.
        _ = fs::set_permissions(&directory, Permissions::from_mode(0o700));
        _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("the test's directory");
        directory
    }

    /// Another file holding `content` put under the name `target`, as another process would.
    fn put_under_the_name(target: &Path, content: &str) {
        let attributes = Attributes {
            permissions: atomos_syscall_process::replacement::Permissions::Exactly(0o644),
            owner: Owner::Writer,
        };
        let replacement = Replacement::beside(target, attributes, Existing::Replaced)
            .expect("another's file is made");
        replacement
            .file()
            .write_all(content.as_bytes())
            .expect("another's content");
        replacement.commit().expect("another's file under the name");
    }

    /// A file of the test's own named `name`, alone in a directory made for it anew, holding
    /// `old`, with the permission bits 0o640 and the epoch as its modification time.
    fn old_file(name: &str) -> (PathBuf, PathBuf) {
        let directory = Path::new(crate::common::BUILD_DIR).join(format!("fs-tests-{name}"));
        _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("the test's directory");
        let target = directory.join(name);
        let file = fs::File::create(&target).expect("the old file is made");
        (&file)
            .write_all(b"old")
            .expect("the old content is written");
        file.set_permissions(Permissions::from_mode(0o640))
            .expect("the old file's permissions");
        file.set_modified(SystemTime::UNIX_EPOCH)
            .expect("the old file's modification time");
        (directory, target)
    }

    /// Rewrites `target` with `new` after the old content, which the rewrite reads, saving it
    /// where `do_save` says.
    fn rewrite(target: &Path, new: &'static str, do_save: bool) -> String {
        let path = WString::from_str(target.to_str().expect("the test's path is text"));
        let (_, update) = rewrite_via_temporary_file(&path, |old_file, new_file| {
            let mut old = String::new();
            let mut reader = old_file;
            reader.read_to_string(&mut old)?;
            new_file.write_all(new.as_bytes())?;
            Ok(PotentialUpdate { do_save, data: old })
        })
        .expect("the rewrite runs");
        assert_eq!(update.do_save, do_save);
        update.data
    }

    /// The names of the entries of `directory`, sorted.
    fn entries(directory: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = fs::read_dir(directory)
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
        _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("inner")).expect("the test's directory");
        let before = entries(&directory);
        let beyond = format!("{}/inner/..", directory.display());
        for path in [L!("/"), &WString::from_str(&beyond)] {
            // A rewrite that ran would be refused as other, not as invalid input.
            let refused =
                rewrite_via_temporary_file(path, failing_rewrite).expect_err("the path is refused");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{path}");
        }
        assert_eq!(entries(&directory), before);
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-490. Technique: partition (a rewrite that saves). Oracle:
    /// specification (the old file's permission bits and owner, a modification time of the
    /// rewrite's, the new content under the old name and nothing else beside it).
    #[test]
    fn a_saved_rewrite_keeps_the_permissions_and_owner_and_takes_a_fresh_time() {
        let (directory, target) = old_file("saved");
        let before = fs::metadata(&target).expect("the old file's metadata");
        let started = SystemTime::now();
        assert_eq!(rewrite(&target, "new", true), "old");
        let after = fs::metadata(&target).expect("the new file's metadata");
        assert_eq!(fs::read_to_string(&target).expect("the new content"), "new");
        assert_ne!(after.ino(), before.ino(), "a new file took the name");
        assert_eq!(after.mode() & 0o7777, 0o640);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert!(after.modified().expect("a modification time") >= started);
        assert_eq!(entries(&directory), [std::ffi::OsString::from("saved")]);
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-490. Technique: partition (a rewrite that saves nothing). Oracle:
    /// specification (the old file as it was, and nothing beside it).
    #[test]
    fn an_unsaved_rewrite_leaves_the_file_as_it_was_and_nothing_beside_it() {
        let (directory, target) = old_file("unsaved");
        let before = fs::metadata(&target).expect("the old file's metadata");
        assert_eq!(rewrite(&target, "discarded", false), "old");
        let after = fs::metadata(&target).expect("the file's metadata");
        assert_eq!(fs::read_to_string(&target).expect("the content"), "old");
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.mode(), before.mode());
        assert_eq!(after.modified().ok(), before.modified().ok());
        assert_eq!(entries(&directory), [std::ffi::OsString::from("unsaved")]);
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-490. Technique: partition (a rewrite where no lock is taken: one that
    /// fails once, then one that meets another file put under the name meanwhile, then one that
    /// saves). Oracle: specification (each attempt that failed or met a changed file is made
    /// again; the last saves the new content under the name, and nothing is left beside it).
    #[test]
    fn a_rewrite_without_a_lock_is_made_again_until_it_meets_the_file_unchanged() {
        let _serial = serial();
        let _logged = AccessLogged::start();
        let directory = directory_of_its_own("unlocked-rewrite");
        let target = directory.join("file");
        fs::write(&target, "old").expect("the old file");
        let attempts = Cell::new(0);
        let rewrite = |old_file: &File, new_file: &mut File| {
            attempts.set(attempts.get() + 1);
            match attempts.get() {
                1 => return Err(io::Error::other("a failure the next attempt does not meet")),
                2 => {
                    put_under_the_name(&target, "another's");
                }
                _ => {}
            }
            let mut old = String::new();
            let mut reader = old_file;
            reader.read_to_string(&mut old)?;
            new_file.write_all(b"new")?;
            Ok(PotentialUpdate {
                do_save: true,
                data: old,
            })
        };
        let (_, update) =
            rewritten_without_lock(&wide(&target), &target, &rewrite).expect("the rewrite runs");
        assert_eq!(attempts.get(), 3);
        assert_eq!(update.data, "another's");
        assert_eq!(fs::read_to_string(&target).expect("the new content"), "new");
        assert_eq!(entries(&directory), [std::ffi::OsString::from("file")]);

        // A rewrite without a lock that saves nothing leaves the file as it was.
        let discarding = |_: &File, new_file: &mut File| {
            new_file.write_all(b"discarded")?;
            Ok(PotentialUpdate {
                do_save: false,
                data: (),
            })
        };
        let (_, update) =
            rewritten_without_lock(&wide(&target), &target, &discarding).expect("the rewrite runs");
        assert!(!update.do_save);
        assert_eq!(fs::read_to_string(&target).expect("the content"), "new");
        assert_eq!(entries(&directory), [std::ffi::OsString::from("file")]);
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-490. Technique: boundary (a rewrite without a lock that fails at
    /// every allowed attempt). Oracle: specification (the rewrite fails, and the file is left as
    /// it was with nothing beside it).
    #[test]
    fn a_rewrite_without_a_lock_that_always_fails_gives_up_and_leaves_the_file() {
        let directory = directory_of_its_own("failing-rewrite");
        let target = directory.join("file");
        fs::write(&target, "old").expect("the old file");
        let failed = rewritten_without_lock(&wide(&target), &target, &failing_rewrite)
            .expect_err("no attempt succeeds");
        assert_eq!(failed.kind(), io::ErrorKind::Other);
        assert_eq!(fs::read_to_string(&target).expect("the old content"), "old");
        assert_eq!(entries(&directory), [std::ffi::OsString::from("file")]);
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-490. Technique: error guessing (a path under a file rather than a
    /// directory; a file whose directory takes no new file, as procfs's does not, whoever asks).
    /// Oracle: specification (POSIX.1-2024 XSH `open`: `ENOTDIR`; the rewrite refused before it
    /// runs, and the file left as it was).
    #[test]
    fn a_rewrite_whose_new_content_cannot_be_made_fails_and_leaves_the_file() {
        let directory = directory_of_its_own("refused-rewrite");
        let not_a_directory = directory.join("plain");
        fs::write(&not_a_directory, "plain").expect("a plain file");
        let _serial = serial();
        let _logged = AccessLogged::start();
        let refused =
            rewrite_via_temporary_file(&wide(&not_a_directory.join("file")), failing_rewrite)
                .expect_err("a path under a plain file is refused");
        assert_eq!(refused.kind(), io::ErrorKind::NotADirectory);

        // The rewrite's own failure is `Other`; the refusal of the new content is the system's.
        let refused = rewrite_via_temporary_file(L!("/proc/self/status"), failing_rewrite)
            .expect_err("no new content can be made in procfs");
        assert_ne!(
            refused.kind(),
            io::ErrorKind::Other,
            "the rewrite never runs"
        );
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-302. Technique: partition (a file read under the lock, a missing
    /// file, a path under a plain file, a file read without a lock whose load fails once and then
    /// meets another file put under the name, and one whose load always fails). Oracle:
    /// specification (what the load returned for the file as it last was; `ENOENT` for the
    /// missing one and `ENOTDIR` for the path under a plain file, the latter after the lock's
    /// refusal; a failure after the allowed attempts).
    #[test]
    fn a_load_sees_the_file_whole_with_or_without_a_lock() {
        let _serial = serial();
        let _logged = AccessLogged::start();
        let directory = directory_of_its_own("load");
        let target = directory.join("file");
        fs::write(&target, "first").expect("the file");
        let read = |file: &File, _: FileId| -> io::Result<String> {
            let mut text = String::new();
            let mut reader = file;
            reader.read_to_string(&mut text)?;
            Ok(text)
        };
        let (_, text) = lock_and_load(&wide(&target), read).expect("read under the lock");
        assert_eq!(text, "first");
        let missing = lock_and_load(&wide(&directory.join("missing")), read)
            .expect_err("a missing file is not read");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let under_plain = lock_and_load(&wide(&target.join("inner")), read)
            .expect_err("a path under a plain file is not read");
        assert_eq!(under_plain.kind(), io::ErrorKind::NotADirectory);

        // Where no lock is taken.
        let attempts = Cell::new(0);
        let changing = |file: &File, file_id: FileId| {
            attempts.set(attempts.get() + 1);
            match attempts.get() {
                1 => return Err(io::Error::other("a failure the next attempt does not meet")),
                2 => put_under_the_name(&target, "second"),
                _ => {}
            }
            read(file, file_id)
        };
        let loaded = loaded_without_lock(&wide(&target), &changing);
        let always =
            loaded_without_lock(&wide(&target), &|_: &File, _: FileId| -> io::Result<()> {
                Err(io::Error::other("always"))
            });
        let (_, text) = loaded.expect("read without the lock");
        assert_eq!((attempts.get(), text.as_str()), (3, "second"));
        assert_eq!(
            always.expect_err("no attempt succeeds").kind(),
            io::ErrorKind::Other
        );
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-304. Technique: state transition (a lock attempt interrupted, then
    /// one that takes the lock; an attempt refused). Oracle: specification (an interrupted
    /// attempt is made again on the directory opened anew; a refusal is returned; a remote
    /// directory is never locked).
    #[test]
    fn a_lock_is_taken_again_after_an_interruption_and_never_on_a_remote_directory() {
        let directory = directory_of_its_own("lock");
        let opened = Cell::new(0);
        let open = || {
            opened.set(opened.get() + 1);
            File::open(&directory)
        };
        let locked = locked_anew(open, |file| {
            if opened.get() == 1 {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            Locked::shared(file)
        });
        assert!(locked.is_ok());
        assert_eq!(opened.get(), 2);
        let refused = locked_anew(open, |_| Err(io::Error::from(Errno::BADF)))
            .expect_err("the refusal is returned");
        assert_eq!(refused.raw_os_error(), Some(Errno::BADF.raw_os_error()));
        assert_eq!(
            lockable(DirRemoteness::Remote).map_err(|error| error.kind()),
            Err(io::ErrorKind::Unsupported)
        );
        assert!(lockable(DirRemoteness::Local).is_ok());
        drop(locked);
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }

    /// Verifies: REQ-SHELL-490. Technique: error guessing (a commit whose directory was not
    /// synced, one that failed, a sync of a pipe, an owner the process may not give). Oracle:
    /// specification (the content in place is taken as saved, a failure is returned; POSIX.1-2024
    /// XSH `fsync`: `EINVAL` for a pipe; XSH `fchown`: `EPERM`).
    #[test]
    fn a_failure_after_the_new_content_is_in_place_is_taken_as_saved() {
        let _serial = serial();
        let _logged = AccessLogged::start();
        let unflushed = io::Error::other(Unflushed {
            source: io::Error::from(Errno::IO),
        });
        assert!(committed(Ok(())).is_ok());
        assert!(committed(Err(unflushed)).is_ok());
        let failed = committed(Err(io::Error::from(Errno::ACCESS))).expect_err("returned");
        assert_eq!(failed.kind(), io::ErrorKind::PermissionDenied);

        let (reader, _writer) = io::pipe().expect("a pipe");
        let pipe = File::from(std::os::fd::OwnedFd::from(reader));
        assert_eq!(
            fsync(&pipe).map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
        let directory = directory_of_its_own("owner");
        let file = File::create(directory.join("file")).expect("a file of the test's own");
        assert!(fsync(&file).is_ok());
        // The root directory is root's: a process that is not root may not give its owner away.
        keep_owner(&File::open("/").expect("the root directory"), &file);
        assert_eq!(
            file.metadata().expect("its metadata").uid(),
            fs::metadata(&directory).expect("the directory's").uid()
        );
        fs::remove_dir_all(&directory).expect("the test's directory removed");
    }
}
