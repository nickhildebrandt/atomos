// SPDX-License-Identifier: Apache-2.0

//! A file's content replaced whole, and a name moved: the one way atomos
//! gives a name new content or another place (CONTRIBUTING §5d rule 52).
//! It is here, beneath atomos-syscall, so that every program of atomos --
//! the CI's driver among them, which builds while atomos-syscall does not
//! (decision 0200, its amendment of 2026-12-24) -- replaces and moves the
//! same way.
//!
//! The new content is written into a file of the target's own directory
//! that no name reaches -- `O_TMPFILE`, where the file system has it --
//! given the permissions and the owner its caller states, put on the disk,
//! and only then given the target's name: by `linkat(2)` where nothing may
//! be replaced, by a name of its own and `renameat2(2)` over the target
//! where the old content is to go. The directory is synced last, so that
//! once the call returns the new content survives a power cut. A file
//! system without `O_TMPFILE`, or a process without `/proc` to link the
//! file by, writes it under a name of its own instead -- [`STAGING_PREFIX`]
//! and 64 random bits, or a prefix its caller sweeps by -- removed again
//! where it is not put in place.
//!
//! **Durability.** A replacement is [`Durability::Synced`] by itself: its
//! file is synced before it is named and its directory after. One of a
//! [`Batch`] is [`Durability::Batched`]: one `syncfs(2)` of each file
//! system the batch wrote on puts every file's data on the disk before the
//! first of them is named ([`Batch::synced`]; each file's own `fsync(2)`
//! on FUSE, whose `syncfs` may do nothing), and its owner syncs each
//! directory once after the batch is named. A reader meets the old content
//! or the new, whole, either way; what differs is only when a name is on
//! the disk.
//!
//! **A name taken.** Where nothing may be replaced ([`Existing::Refused`]),
//! a name is given by `RENAME_NOREPLACE`. A file system that refuses the
//! flag (NFS, 9p, FUSE) is answered by the one fallback ([`moved`]): a file
//! or a link takes the name by `linkat(2)`, which a name taken in between
//! refuses as well, and then loses its old one -- so a crash in between
//! leaves both names of the one file; a directory takes it by `mkdirat(2)`,
//! which a name taken in between refuses, and then by `rename(2)` over the
//! empty directory it made, which fails rather than replace one that was
//! filled or put there in its place meanwhile.
//!
//! What a reader of the target meets, at every point a writer may stop --
//! an error, a crash, a power cut -- is the old content or the new, whole;
//! never a mixture and never a file cut short (REQ-FILE-1). What a writer
//! that stopped can leave in the directory is at most the file of its own
//! name: where it was killed between its two names, on any file system.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::Errno;
use crate::file::{At, fstatfs, linkat, mkdirat, openat, renameat2, syncfs, unlinkat};

/// The prefix of the name a new content is written under before it takes
/// its target's, where it is written under one and its caller names none.
pub const STAGING_PREFIX: &str = ".replacing-";

/// The prefix of the name a file holds in its target's directory while it
/// is moved there from another ([`moved_across`]): this module's own, which
/// the next move to the same target takes away where an earlier one
/// stopped between its calls.
pub const MOVING_PREFIX: &str = ".moving-";

/// The magic number of a FUSE file system (`statfs(2)`), whose `syncfs(2)`
/// may put nothing on the disk.
const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// Who owns the file that takes a target's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The process that writes it, as the kernel makes a new file: its
    /// effective user, and its effective group or the directory's.
    Writer,
    /// The user and the group named: given to the file before it takes
    /// the name where they are not what the kernel made it with, which
    /// needs the privilege to give a file away ([`Unowned`] otherwise).
    Of {
        /// The user.
        user: u32,
        /// The group.
        group: u32,
    },
}

/// The permission bits of the file that takes a target's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permissions {
    /// These, whatever the process's umask: what the program itself keeps.
    Exactly(u32),
    /// These less the process's umask, as `open(2)` makes a new file: a
    /// person's document, whose umask says who else may read it.
    Masked(u32),
}

/// What happens where the target's name holds a file already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// The file there is replaced.
    Replaced,
    /// The replacement is refused, [`io::ErrorKind::AlreadyExists`], and
    /// the file there stays as it is.
    Refused,
}

/// When a replacement's content and name are on the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// By itself: the file synced before it is named, the directory after.
    Synced,
    /// With its [`Batch`]: its data by the batch's one `syncfs(2)` before
    /// its name is given ([`Batch::synced`]), its name once its owner syncs
    /// the directory after the batch.
    Batched,
}

/// What the file that takes the target's name is given, as its caller
/// states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attributes {
    /// Its permission bits.
    pub permissions: Permissions,
    /// Its owner.
    pub owner: Owner,
}

impl Attributes {
    /// Exactly `mode`, owned by the writer.
    #[must_use]
    pub const fn mode(mode: u32) -> Self {
        Self {
            permissions: Permissions::Exactly(mode),
            owner: Owner::Writer,
        }
    }

    /// `mode` less the process's umask, owned by the writer: as a program
    /// that makes a person's document makes it.
    #[must_use]
    pub const fn masked(mode: u32) -> Self {
        Self {
            permissions: Permissions::Masked(mode),
            owner: Owner::Writer,
        }
    }
}

/// The owner [`Owner::Of`] named could not be given to the new content:
/// the writer lacks the privilege to give a file away.
#[derive(Debug, thiserror::Error)]
#[error("the new content could not be given to user {user} and group {group}")]
pub struct Unowned {
    /// The user.
    pub user: u32,
    /// The group.
    pub group: u32,
    /// What the kernel answered.
    #[source]
    pub source: io::Error,
}

/// The new content in place under its name, and the sync of its directory
/// failed after: every reader meets the new content, but a power cut before
/// the system syncs the directory may undo the name. What a commit answers
/// then, inside its [`io::Error`] ([`Unflushed::is`]), so that a caller
/// whose own state follows the file -- the keyring's device vault -- holds
/// the new content as written; a caller that does not ask takes it as the
/// failure it was before.
#[derive(Debug, thiserror::Error)]
#[error(
    "the new content is in place, and its directory could not be synced: a power cut before the \
     system syncs it may undo that"
)]
pub struct Unflushed {
    /// What the directory's sync answered.
    #[source]
    pub source: io::Error,
}

impl Unflushed {
    /// Whether `error`, what a commit answered, says the new content is in
    /// place with its directory not synced.
    #[must_use]
    pub fn is(error: &io::Error) -> bool {
        matches!(error.get_ref(), Some(inner) if inner.is::<Self>())
    }
}

/// A directory not synced ([`directory_synced`]): a name given, taken or
/// moved in it may not survive a power cut.
#[derive(Debug, thiserror::Error)]
#[error("the directory {} could not be synced", .directory.display())]
pub struct Unsynced {
    /// The directory, as the kernel names its descriptor.
    pub directory: PathBuf,
    /// What the kernel answered.
    #[source]
    pub source: io::Error,
}

/// A replacement not put in place by [`Replacement::commit_as`].
#[derive(Debug)]
pub enum Uncommitted {
    /// The name holds a file and nothing may be replaced: the replacement,
    /// whole, to be given another.
    Taken(Box<Replacement>),
    /// What the kernel answered at any other step.
    Failed(io::Error),
}

/// The new content of a file, written beside it, before it takes the
/// file's name.
///
/// Write to [`file`](Self::file), then [`commit`](Self::commit). Dropped
/// without the commit, the content goes and the target is as it was.
#[derive(Debug)]
pub struct Replacement {
    /// The target's directory.
    directory: File,
    /// The target's name in it.
    name: OsString,
    /// The new content.
    file: File,
    /// What it asks of the kernel.
    kernel: Kernel,
    /// How it is reached until it takes the name.
    staging: Staging,
    /// How a name of its own begins.
    prefix: String,
    /// What it is given.
    attributes: Attributes,
    /// What happens to a file at the name.
    existing: Existing,
    /// Whether its file is synced by itself before it is named: a
    /// [`Durability::Synced`] one's, and a batched one's on FUSE.
    sync_alone: bool,
    /// Whether its directory is synced once it is named.
    sync_directory: bool,
}

/// How a replacement is reached until it takes its target's name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Staging {
    /// By its descriptor alone, an `O_TMPFILE`: the kernel removes it with
    /// its last descriptor.
    Unnamed,
    /// By a name of its own in the directory, removed unless it is put in
    /// place.
    Named(OsString),
    /// Nothing of it is left to remove: put in place, or left as a
    /// crash leaves it.
    Settled,
}

/// What a replacement and a move ask of the kernel where a test answers in
/// its place: the seam their fault injection and their order of syncs are
/// tested at.
#[derive(Debug, Clone, Copy)]
struct Kernel {
    /// An unnamed file in the directory, `O_TMPFILE`, made with the mode.
    unnamed: fn(&File, u32) -> Result<OwnedFd, Errno>,
    /// Where the process's descriptors have names, which an unnamed file
    /// is linked by.
    descriptors: &'static str,
    /// A name given another, `renameat2(2)`.
    renamed: for<'a, 'b> fn(At<'a>, &CStr, At<'b>, &CStr, u32) -> Result<(), Errno>,
    /// A file, or the directory, synced: `fsync(2)`.
    synced: fn(&File) -> Result<(), io::Error>,
    /// The file system a directory is on synced: `syncfs(2)`.
    synced_whole: fn(BorrowedFd<'_>) -> Result<(), Errno>,
    /// The magic number of the file system a directory is on: `statfs(2)`.
    file_system: fn(BorrowedFd<'_>) -> Result<i64, Errno>,
    /// A file given a user and a group: `fchown(2)`.
    owned: fn(&File, u32, u32) -> Result<(), io::Error>,
}

/// The kernel as it answers.
const KERNEL: Kernel = Kernel {
    unnamed: unnamed_in,
    // The calling thread's own: a process whose first thread has ended
    // has no `/proc/self/fd` to name a descriptor by.
    descriptors: "/proc/thread-self/fd",
    renamed: renameat2,
    synced: File::sync_all,
    synced_whole: syncfs,
    file_system: |directory| Ok(fstatfs(directory)?.f_type),
    owned: |file, user, group| std::os::unix::fs::fchown(file, Some(user), Some(group)),
};

/// An unnamed file in `directory`, made with `mode` less the umask
/// (`O_TMPFILE`).
fn unnamed_in(directory: &File, mode: u32) -> Result<OwnedFd, Errno> {
    openat(
        At::Directory(directory.as_fd()),
        c".",
        flags(libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC),
        mode,
    )
}

/// The kernel's open flags as the call takes them.
const fn flags(flags: libc::c_int) -> u32 {
    flags.cast_unsigned()
}

/// `name` as the kernel reads it.
fn c(name: &OsStr) -> Result<CString, io::Error> {
    Ok(CString::new(name.as_bytes())?)
}

/// The names in the open `directory` put on the disk: `fsync(2)` of the
/// directory, through a duplicate of its descriptor, so that a name given,
/// taken or moved in it survives a power cut. The one way atomos syncs a
/// directory it named in (CONTRIBUTING §5d rule 52), a replacement's own
/// sync of its directory among them.
///
/// # Errors
///
/// The descriptor cannot be duplicated, or the sync fails: an [`Unsynced`]
/// naming the directory, inside an [`io::Error`] of the kernel's kind.
pub fn directory_synced(directory: BorrowedFd<'_>) -> Result<(), io::Error> {
    let file = directory
        .try_clone_to_owned()
        .map_err(|source| unsynced(KERNEL.descriptors, &directory, source))?;
    synced_by(&KERNEL, &File::from(file))
}

/// The open `directory` synced by `kernel`, an error naming it.
fn synced_by(kernel: &Kernel, directory: &File) -> Result<(), io::Error> {
    (kernel.synced)(directory).map_err(|source| unsynced(kernel.descriptors, directory, source))
}

/// `source`, what syncing `directory` answered, as an [`Unsynced`] of its
/// kind: the directory named by its descriptor's link in `descriptors`, or
/// by that descriptor's name where the link cannot be read.
fn unsynced(descriptors: &str, directory: &impl AsFd, source: io::Error) -> io::Error {
    let named = descriptor_path(descriptors, directory);
    let descriptor = Path::new(OsStr::from_bytes(named.to_bytes()));
    let directory = std::fs::read_link(descriptor).unwrap_or_else(|_| descriptor.to_path_buf());
    io::Error::new(source.kind(), Unsynced { directory, source })
}

/// The directory `path` names a file in: the working directory for a
/// bare name.
#[must_use]
pub fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

impl Replacement {
    /// A new content for the file at `path`: an unnamed file in its
    /// directory where the file system has one, else one under a name of
    /// its own there ([`STAGING_PREFIX`]), its writer's alone until it is
    /// committed -- or, for [`Permissions::Masked`], as the umask leaves
    /// it. [`Durability::Synced`].
    ///
    /// # Errors
    ///
    /// `path` names no file in a directory -- it ends in `..` or is the
    /// root -- or the directory cannot be opened or written in.
    pub fn beside(
        path: &Path,
        attributes: Attributes,
        existing: Existing,
    ) -> Result<Self, io::Error> {
        Self::beside_with_prefix(path, attributes, existing, STAGING_PREFIX)
    }

    /// [`beside`](Self::beside), a name of its own, where it is given one,
    /// beginning with `prefix`: one its caller recognises and sweeps where
    /// a killed writer left it.
    ///
    /// # Errors
    ///
    /// Those of [`beside`](Self::beside).
    pub fn beside_with_prefix(
        path: &Path,
        attributes: Attributes,
        existing: Existing,
        prefix: &str,
    ) -> Result<Self, io::Error> {
        Self::staged(path, attributes, existing, (KERNEL, prefix))
    }

    /// [`beside`](Self::beside), the kernel asked as `kernel` does and a
    /// name of its own beginning with `prefix`.
    fn staged(
        path: &Path,
        attributes: Attributes,
        existing: Existing,
        (kernel, prefix): (Kernel, &str),
    ) -> Result<Self, io::Error> {
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} names no file in a directory", path.display()),
            )
        })?;
        let directory = File::from(openat(
            At::WorkingDirectory,
            &c(directory_of(path).as_os_str())?,
            flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC),
            0,
        )?);
        Self::made_in(directory, name, (attributes, existing), (kernel, prefix))
    }

    /// A new content for the file `name` in the open `directory`, the rest
    /// as [`beside_with_prefix`](Self::beside_with_prefix): for a writer
    /// that reaches every name from its folder's descriptor.
    ///
    /// # Errors
    ///
    /// The directory cannot be written in.
    pub fn in_directory(
        directory: BorrowedFd<'_>,
        name: &OsStr,
        (attributes, existing): (Attributes, Existing),
        prefix: &str,
    ) -> Result<Self, io::Error> {
        let directory = File::from(directory.try_clone_to_owned()?);
        Self::made_in(directory, name, (attributes, existing), (KERNEL, prefix))
    }

    /// The replacement of `name` in `directory`, staged there.
    fn made_in(
        directory: File,
        name: &OsStr,
        (attributes, existing): (Attributes, Existing),
        (kernel, prefix): (Kernel, &str),
    ) -> Result<Self, io::Error> {
        let made = match attributes.permissions {
            // Its writer's alone until its commit gives it its mode.
            Permissions::Exactly(_) => 0o600,
            Permissions::Masked(mode) => mode,
        };
        let (file, staging) = staged_in(&directory, kernel, (made, prefix))?;
        Ok(Self {
            directory,
            name: name.to_owned(),
            file,
            kernel,
            staging,
            prefix: prefix.to_owned(),
            attributes,
            existing,
            sync_alone: true,
            sync_directory: true,
        })
    }

    /// The new content's file, open for reading and writing at its start.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// The new content put in place: given its owner and mode, synced,
    /// given the target's name, and the directory synced -- a batched
    /// one's as one of [`Durability::Synced`], where its batch was not
    /// synced ([`commit_in`](Self::commit_in)).
    ///
    /// # Errors
    ///
    /// What the kernel answered at any step, the target as it was --
    /// [`io::ErrorKind::AlreadyExists`] where the name holds a file and
    /// [`Existing::Refused`] was asked, an [`Unowned`] where the owner
    /// could not be given -- or, after the name was given, an [`Unflushed`]:
    /// the new content is in place, but may not survive a power cut.
    pub fn commit(self) -> Result<(), io::Error> {
        self.commit_observed(&mut Unobserved)
    }

    /// [`commit`](Self::commit), `observer` told before each step.
    fn commit_observed(self, observer: &mut impl Observer) -> Result<(), io::Error> {
        let name = self.name.clone();
        self.committed(&name, observer)
    }

    /// The new content put in place under `name` in its directory rather
    /// than the target's, as [`commit`](Self::commit) does: for a writer
    /// that chooses the name once the content is whole.
    ///
    /// # Errors
    ///
    /// [`Uncommitted::Taken`], the replacement handed back whole, where the
    /// name holds a file and nothing may be replaced; else those of
    /// [`commit`](Self::commit).
    pub fn commit_as(self, name: &OsStr) -> Result<(), Uncommitted> {
        self.committed_or_handed_back(name)
    }

    /// A batched replacement put in place under `name`, once `synced`
    /// proves its batch's data on the disk: its file not synced again but
    /// on FUSE, and its directory left to its owner to sync after the
    /// batch ([`Durability::Batched`]).
    ///
    /// # Errors
    ///
    /// Those of [`commit_as`](Self::commit_as).
    pub fn commit_in(mut self, synced: &Synced<'_>, name: &OsStr) -> Result<(), Uncommitted> {
        let Synced { batch } = synced;
        self.sync_alone = batch.fuse_of(&self.file).unwrap_or(true);
        self.sync_directory = false;
        self.committed_or_handed_back(name)
    }

    /// [`committed`](Self::committed), the replacement handed back where
    /// the name is taken.
    fn committed_or_handed_back(self, name: &OsStr) -> Result<(), Uncommitted> {
        let mut refused = Refusal::default();
        match self.committed(name, &mut refused) {
            Ok(()) => Ok(()),
            Err(error) => match refused.handed_back.take() {
                Some(replacement) => Err(Uncommitted::Taken(replacement)),
                None => Err(Uncommitted::Failed(error)),
            },
        }
    }

    /// The new content put in place under `name`, `observer` told before
    /// each step.
    fn committed(mut self, name: &OsStr, observer: &mut impl Observer) -> Result<(), io::Error> {
        observer.before(Step::Own, &mut self)?;
        if let Owner::Of { user, group } = self.attributes.owner {
            self.owned(user, group)?;
        }
        // After the owner: a change of owner clears the set-ID bits.
        observer.before(Step::Mode, &mut self)?;
        if let Permissions::Exactly(mode) = self.attributes.permissions {
            #[expect(
                clippy::disallowed_methods,
                reason = "the replacement's mode, the one its writer asked for: the one place a product's file is given its mode"
            )]
            self.file
                .set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        observer.before(Step::SyncFile, &mut self)?;
        if self.sync_alone {
            (self.kernel.synced)(&self.file)?;
        }
        let target = c(name)?;
        let staged = match &self.staging {
            Staging::Named(staged) => c(staged)?,
            // Unnamed: settled only by what follows.
            _ => match self.existing {
                // Linked under the target's name at once: a name that is
                // taken refuses it, and nothing else was ever named.
                Existing::Refused => {
                    observer.before(Step::Place, &mut self)?;
                    if let Err(errno) = self.linked(&target) {
                        return Err(observer.refused(self, errno));
                    }
                    self.staging = Staging::Settled;
                    return self.directory_synced(observer);
                }
                Existing::Replaced => {
                    observer.before(Step::Link, &mut self)?;
                    let own = own_name(&self.prefix)?;
                    self.linked(&c(&own)?)?;
                    self.staging = Staging::Named(own.clone());
                    c(&own)?
                }
            },
        };
        observer.before(Step::Place, &mut self)?;
        let directory = At::Directory(self.directory.as_fd());
        let placed = match self.existing {
            Existing::Replaced => (self.kernel.renamed)(directory, &staged, directory, &target, 0),
            Existing::Refused => named_without_replacing(
                self.kernel,
                (directory, &staged),
                (directory, &target),
                false,
            ),
        };
        if let Err(errno) = placed {
            return Err(observer.refused(self, errno));
        }
        // The name of its own gone with the rename, or with the fallback's
        // second name; its removal on the disk with the directory's sync.
        self.staging = Staging::Settled;
        self.directory_synced(observer)
    }

    /// The new content given `user` and `group`, where it has not got
    /// them already.
    fn owned(&self, user: u32, group: u32) -> Result<(), io::Error> {
        let status = self.file.metadata()?;
        if (status.uid(), status.gid()) == (user, group) {
            return Ok(());
        }
        (self.kernel.owned)(&self.file, user, group).map_err(|source| {
            io::Error::new(
                source.kind(),
                Unowned {
                    user,
                    group,
                    source,
                },
            )
        })
    }

    /// The directory synced, after the name was given, where it is synced
    /// by itself.
    fn directory_synced(mut self, observer: &mut impl Observer) -> Result<(), io::Error> {
        observer.before(Step::SyncDirectory, &mut self)?;
        if self.sync_directory {
            synced_by(&self.kernel, &self.directory)
                .map_err(|source| io::Error::new(source.kind(), Unflushed { source }))?;
        }
        Ok(())
    }

    /// The unnamed file linked under `name`, through its descriptor's
    /// name in `/proc`: `AT_EMPTY_PATH` would ask a privilege of the
    /// writer.
    fn linked(&self, name: &CStr) -> Result<(), Errno> {
        linkat(
            At::WorkingDirectory,
            &descriptor_path(self.kernel.descriptors, &self.file),
            At::Directory(self.directory.as_fd()),
            name,
            flags(libc::AT_SYMLINK_FOLLOW),
        )
    }
}

impl Drop for Replacement {
    fn drop(&mut self) {
        // The unnamed file goes with its descriptor; a named one is
        // removed, the target untouched. Where it cannot be, it stays as a
        // crash would leave it: a file of the writer's own name.
        if let Staging::Named(name) = &self.staging
            && let Ok(name) = c(name)
        {
            let _ = unlinkat(At::Directory(self.directory.as_fd()), &name, 0);
        }
    }
}

/// `contents` written as the new content of the file at `path`, given
/// `attributes`, put in place as `existing` says, and synced with its
/// directory before this returns ([`Replacement`]).
///
/// # Errors
///
/// Those of [`Replacement::beside`], what `contents` answered, and those
/// of [`Replacement::commit`]; the target as it was in each case but a
/// failed sync of the directory after the name was given.
pub fn replace(
    path: &Path,
    attributes: Attributes,
    existing: Existing,
    contents: impl FnOnce(&File) -> Result<(), io::Error>,
) -> Result<(), io::Error> {
    let replacement = Replacement::beside(path, attributes, existing)?;
    contents(replacement.file())?;
    replacement.commit()
}

/// A name as a move takes it: a path, or a name in an open directory.
#[derive(Debug, Clone, Copy)]
pub struct Name<'a> {
    /// Where the path is looked up.
    at: At<'a>,
    /// The path.
    path: &'a OsStr,
}

impl<'a> Name<'a> {
    /// `path`, from the working directory where it does not start at the
    /// root.
    #[must_use]
    pub fn path(path: &'a (impl AsRef<Path> + ?Sized)) -> Self {
        Self {
            at: At::WorkingDirectory,
            path: path.as_ref().as_os_str(),
        }
    }

    /// `name` in the open `directory`.
    #[must_use]
    pub fn in_directory(directory: BorrowedFd<'a>, name: &'a (impl AsRef<OsStr> + ?Sized)) -> Self {
        Self {
            at: At::Directory(directory),
            path: name.as_ref(),
        }
    }
}

/// What exists at `from` moved to `to` -- a file renamed by a person, a
/// directory into the trash, a laid tree into its name: over what is at
/// `to` where `existing` is [`Existing::Replaced`], as `rename(2)` moves
/// (a directory only over an empty one), and never over anything where it
/// is [`Existing::Refused`], on a file system without `RENAME_NOREPLACE`
/// by the one fallback (the module's words). Not synced: a mover that
/// needs the name on the disk syncs its directories.
///
/// # Errors
///
/// What the kernel answered: [`io::ErrorKind::AlreadyExists`] where the
/// name is taken and nothing may be replaced, `what` as it was.
pub fn moved(from: Name<'_>, to: Name<'_>, existing: Existing) -> Result<(), io::Error> {
    moved_with(KERNEL, from, to, existing)
}

/// What `one` and `other` hold swapped, at once (`RENAME_EXCHANGE`): what
/// was at `one` is at `other` and the other way round, a file and a
/// directory alike, full or not, and at no moment is either name without
/// one of the two -- how a tree laid under a name of its own takes the
/// place of what holds the other name where something else may write that
/// place meanwhile, which a removal and a new name after it would leave
/// empty between them; what was there stays whole under the laid one's
/// name until its owner takes it away. Both must exist. There is no
/// fallback, as no pair of other calls swaps two names at once: a file
/// system that knows no such rename (NFS, 9p, FUSE) refuses it. Not synced,
/// as [`moved`] is not.
///
/// # Errors
///
/// What the kernel answered: [`io::ErrorKind::NotFound`] where either name
/// holds nothing, `InvalidInput` (`EINVAL`) where the file system cannot
/// swap, both as they were.
pub fn exchanged(one: Name<'_>, other: Name<'_>) -> Result<(), io::Error> {
    let (first, second) = (c(one.path)?, c(other.path)?);
    (KERNEL.renamed)(one.at, &first, other.at, &second, libc::RENAME_EXCHANGE)
        .map_err(io::Error::from)
}

/// What exists at `from` -- a file or a link, never a directory -- moved to
/// `to` in another directory of the same file system, over what is there,
/// by no rename from one directory into another: linked into `to`'s
/// directory under [`MOVING_PREFIX`] and `to`'s name, renamed within that
/// directory over `to`, and its name at `from` taken away. A rename across
/// directories takes its file system's one lock for such renames (Linux's
/// `s_vfs_rename_mutex`, `lock_rename`), so that every process moving files
/// across directories of one file system moves them one at a time; a link
/// and a rename within one directory lock only the directory each changes
/// (measurement 0476). For a mover that moves many files where others move
/// theirs on the same file system -- the build sandbox's kept tree. A name
/// of [`MOVING_PREFIX`] an earlier move left is taken away first; one this
/// move made is taken away again where the rename fails. Not synced, as
/// [`moved`]; a crash between the rename and the unlink leaves both names
/// of the one file.
///
/// # Errors
///
/// What the kernel answered: `from` not there, `to` a directory, a name of
/// [`MOVING_PREFIX`] that cannot be taken away (a directory); `from` and
/// `to` as they were in each case.
pub fn moved_across(from: &Path, to: &Path) -> Result<(), io::Error> {
    moved_across_with(KERNEL, from, to)
}

/// [`moved_across`], the kernel asked as `kernel` does.
fn moved_across_with(kernel: Kernel, from: &Path, to: &Path) -> Result<(), io::Error> {
    let mut moving = OsString::from(MOVING_PREFIX);
    moving.push(to.file_name().unwrap_or_default());
    let here = At::WorkingDirectory;
    let (source, staged, target) = (
        c(from.as_os_str())?,
        c(to.with_file_name(moving).as_os_str())?,
        c(to.as_os_str())?,
    );
    match unlinkat(here, &staged, 0) {
        Err(errno) if errno != Errno::NOENT => return Err(errno.into()),
        _ => {}
    }
    linkat(here, &source, here, &staged, 0)?;
    (kernel.renamed)(here, &staged, here, &target, 0).map_err(|errno| {
        let _ = unlinkat(here, &staged, 0);
        io::Error::from(errno)
    })?;
    Ok(unlinkat(here, &source, 0)?)
}

/// [`moved`], the kernel asked as `kernel` does.
fn moved_with(
    kernel: Kernel,
    from: Name<'_>,
    to: Name<'_>,
    existing: Existing,
) -> Result<(), io::Error> {
    let (source, target) = (c(from.path)?, c(to.path)?);
    match existing {
        Existing::Replaced => (kernel.renamed)(from.at, &source, to.at, &target, 0),
        Existing::Refused => {
            let directory = kind_of(from.at, &source)? == Kind::Directory;
            named_without_replacing(kernel, (from.at, &source), (to.at, &target), directory)
        }
    }
    .map_err(io::Error::from)
}

/// A file made to be named once it is whole, by nobody read before: what a
/// cache entry is. A move, as [`moved`] is, and as unsynced (rule 52):
/// every reader of a cache holds what it reads to its length and its hash.
///
/// Never renamed from one directory into another: such a rename takes the
/// file system's one lock of them, which every writer on it waits for in
/// turn -- six builds' packs, a block's entry each, queued on it by the
/// hundreds (measurement 0459). Two ways, by where its name is known:
///
/// - **Beside its name** ([`Staged::beside`]), where the name is known
///   before it is written -- an entry under a key: under a name of its own
///   in the name's directory, `prefix` and 64 bits of the kernel's
///   randomness, and renamed within it (`renameat2(2)`), which locks that
///   one directory alone. Not `O_TMPFILE`: on XFS an unnamed file is put on
///   its allocation group's list of unlinked files as it is made and taken
///   off as it is linked, under the group's one lock, and 64 threads
///   writing a directory's unnamed files queued on it (measurement 0459).
/// - **Elsewhere** ([`Staged::in_directory`]), where the name is known only
///   once the file is written -- a feed's digest: made `O_TMPFILE` where
///   the file system has unnamed files, and named by `linkat(2)`, which
///   locks the one directory the name is made in; a name taken already is
///   replaced, where it is to be, by a name of its own beside the target
///   renamed within that directory. Where the file system has no unnamed
///   file, under a name of its own and moved as [`moved`] moves.
///
/// A name of its own a killed writer left its caller sweeps by `prefix`.
/// Dropped before it is named, it is gone.
#[derive(Debug)]
pub struct Staged {
    /// The directory it was made in.
    directory: File,
    /// Its content.
    file: File,
    /// What it asks of the kernel.
    kernel: Kernel,
    /// How it is reached until it is named.
    staging: Staging,
    /// How a name of its own begins.
    prefix: String,
}

impl Staged {
    /// A new file in `directory`, made with `mode` less the umask, to be
    /// named once it is whole, there or in another directory.
    ///
    /// # Errors
    ///
    /// The directory cannot be opened or written in.
    pub fn in_directory(directory: &Path, mode: u32, prefix: &str) -> Result<Self, io::Error> {
        Self::made(directory, mode, (KERNEL, prefix))
    }

    /// A new file under a name of its own in `directory`, made with `mode`
    /// less the umask, to be given a name of that directory once it is
    /// whole. A `directory` that is itself a link is refused, never
    /// followed -- as no directory, `ENOTDIR` --: its caller need not look
    /// at it first.
    ///
    /// # Errors
    ///
    /// The directory is a link, or cannot be opened or written in.
    pub fn beside(directory: &Path, mode: u32, prefix: &str) -> Result<Self, io::Error> {
        let opened = File::from(openat(
            At::WorkingDirectory,
            &c(directory.as_os_str())?,
            flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC),
            0,
        )?);
        let (file, staging) = made_named(&opened, (mode, prefix))?;
        Ok(Self {
            directory: opened,
            file,
            kernel: KERNEL,
            staging,
            prefix: prefix.to_owned(),
        })
    }

    /// [`in_directory`](Self::in_directory), the kernel asked as `kernel`
    /// does.
    fn made(
        directory: &Path,
        mode: u32,
        (kernel, prefix): (Kernel, &str),
    ) -> Result<Self, io::Error> {
        let directory = File::from(openat(
            At::WorkingDirectory,
            &c(directory.as_os_str())?,
            flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC),
            0,
        )?);
        let (file, staging) = staged_in(&directory, kernel, (mode, prefix))?;
        Ok(Self {
            directory,
            file,
            kernel,
            staging,
            prefix: prefix.to_owned(),
        })
    }

    /// Its content's file, open for reading and writing at its start.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Given the name `to`: over a file there where `existing` is
    /// [`Existing::Replaced`], never where it is [`Existing::Refused`].
    /// Not synced.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AlreadyExists`] where the name is taken and
    /// nothing may be replaced, or what the kernel answered: `to` as it was,
    /// and the file gone either way.
    pub fn named(mut self, to: &Path, existing: Existing) -> Result<(), io::Error> {
        let target = c(to.as_os_str())?;
        match std::mem::replace(&mut self.staging, Staging::Settled) {
            Staging::Named(own) => {
                // Removed with it where the move fails.
                self.staging = Staging::Named(own.clone());
                moved_with(
                    self.kernel,
                    Name::in_directory(self.directory.as_fd(), &own),
                    Name::path(to),
                    existing,
                )?;
                self.staging = Staging::Settled;
                Ok(())
            }
            // Settled it never is here: naming it takes it whole.
            Staging::Unnamed | Staging::Settled => match self.linked(&target) {
                Ok(()) => Ok(()),
                Err(Errno::EXIST) if existing == Existing::Replaced => self.replacing(to, &target),
                Err(errno) => Err(errno.into()),
            },
        }
    }

    /// The unnamed file linked under `name`, through its descriptor's name
    /// in `/proc`, as [`Replacement`]'s is.
    fn linked(&self, name: &CStr) -> Result<(), Errno> {
        linkat(
            At::WorkingDirectory,
            &descriptor_path(self.kernel.descriptors, &self.file),
            At::WorkingDirectory,
            name,
            flags(libc::AT_SYMLINK_FOLLOW),
        )
    }

    /// The file at `to`, `target`, replaced: the unnamed file linked under
    /// a name of its own beside it, and that renamed over it within their
    /// one directory; the name of its own taken away where the rename
    /// fails.
    fn replacing(&self, to: &Path, target: &CStr) -> Result<(), io::Error> {
        let own = c(directory_of(to).join(own_name(&self.prefix)?).as_os_str())?;
        self.linked(&own)?;
        (self.kernel.renamed)(At::WorkingDirectory, &own, At::WorkingDirectory, target, 0).map_err(
            |errno| {
                let _ = unlinkat(At::WorkingDirectory, &own, 0);
                io::Error::from(errno)
            },
        )
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // The unnamed file goes with its descriptor; one of a name of its
        // own is removed, as a replacement's is.
        if let Staging::Named(name) = &self.staging
            && let Ok(name) = c(name)
        {
            let _ = unlinkat(At::Directory(self.directory.as_fd()), &name, 0);
        }
    }
}

/// What a name holds, as a move tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A directory.
    Directory,
    /// Anything else: a file, a link, a device.
    Other,
}

/// What `path` in `at` holds, never followed through a link.
fn kind_of(at: At<'_>, path: &CStr) -> Result<Kind, io::Error> {
    let reached = File::from(openat(
        at,
        path,
        flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC),
        0,
    )?);
    Ok(if reached.metadata()?.is_dir() {
        Kind::Directory
    } else {
        Kind::Other
    })
}

/// `from` given the name `to`, never over anything: `RENAME_NOREPLACE`,
/// or, where the file system refuses the flag, the one fallback -- a
/// directory by `mkdirat(2)` and `rename(2)` over the empty one made,
/// anything else by `linkat(2)` and its old name taken away.
fn named_without_replacing(
    kernel: Kernel,
    (from_at, from): (At<'_>, &CStr),
    (to_at, to): (At<'_>, &CStr),
    directory: bool,
) -> Result<(), Errno> {
    match (kernel.renamed)(from_at, from, to_at, to, libc::RENAME_NOREPLACE) {
        // A file system that knows no such rename (NFS, 9p, FUSE).
        Err(Errno::INVAL) if directory => {
            // A name taken in between refuses the directory; what is put
            // into it, or in its place, meanwhile fails the rename.
            mkdirat(to_at, to, 0o700)?;
            (kernel.renamed)(from_at, from, to_at, to, 0).inspect_err(|_| {
                let _ = unlinkat(to_at, to, flags(libc::AT_REMOVEDIR));
            })
        }
        Err(Errno::INVAL) => {
            // A name taken in between refuses the second name.
            linkat(from_at, from, to_at, to, 0)?;
            unlinkat(from_at, from, 0)
        }
        renamed => renamed,
    }
}

/// Entries written under names of their own, given their names together:
/// one `syncfs(2)` of each file system they are on puts their data on the
/// disk before the first is named ([`Durability::Batched`]), where an
/// `fsync(2)` each would wait for the disk once a file.
#[derive(Debug)]
pub struct Batch {
    /// What it asks of the kernel.
    kernel: Kernel,
    /// The file systems its entries were written on.
    devices: Vec<Device>,
}

impl Default for Batch {
    fn default() -> Self {
        Self::asking(KERNEL)
    }
}

/// A file system a batch's entries were written on.
#[derive(Debug)]
struct Device {
    /// Its number.
    id: u64,
    /// A directory on it, opened before the first entry on it was made:
    /// `syncfs(2)` says the errors of writing back since its descriptor was
    /// opened, and those of no time before.
    directory: OwnedFd,
    /// Whether it is FUSE, whose `syncfs(2)` may do nothing.
    fuse: bool,
}

/// The proof that a batch's data is on the disk, which its replacements
/// are committed with ([`Replacement::commit_in`]).
#[derive(Debug)]
pub struct Synced<'a> {
    /// The batch.
    batch: &'a Batch,
}

impl Batch {
    /// An empty batch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty batch, the kernel asked as `kernel` does.
    const fn asking(kernel: Kernel) -> Self {
        Self {
            kernel,
            devices: Vec::new(),
        }
    }

    /// The file system `directory` is on held by the batch, before an
    /// entry is made there: whether it is FUSE, where each file is synced
    /// by itself.
    ///
    /// # Errors
    ///
    /// What the kernel answered when told of the directory.
    pub fn holds(&mut self, directory: BorrowedFd<'_>) -> Result<bool, io::Error> {
        let held = File::from(directory.try_clone_to_owned()?);
        let id = held.metadata()?.dev();
        if let Some(device) = self.devices.iter().find(|device| device.id == id) {
            return Ok(device.fuse);
        }
        let fuse = (self.kernel.file_system)(directory)? == FUSE_SUPER_MAGIC;
        self.devices.push(Device {
            id,
            directory: OwnedFd::from(held),
            fuse,
        });
        Ok(fuse)
    }

    /// A batched replacement of `name` in the open `directory`, the rest
    /// as [`Replacement::in_directory`].
    ///
    /// # Errors
    ///
    /// Those of [`holds`](Self::holds) and of
    /// [`Replacement::in_directory`].
    pub fn replacement_in(
        &mut self,
        directory: BorrowedFd<'_>,
        name: &OsStr,
        (attributes, existing): (Attributes, Existing),
        prefix: &str,
    ) -> Result<Replacement, io::Error> {
        self.holds(directory)?;
        let directory = File::from(directory.try_clone_to_owned()?);
        Replacement::made_in(
            directory,
            name,
            (attributes, existing),
            (self.kernel, prefix),
        )
    }

    /// Every file system of the batch synced, once each: the proof its
    /// replacements are committed with.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::IO`] where writing back failed.
    pub fn synced(&self) -> Result<Synced<'_>, io::Error> {
        for device in &self.devices {
            (self.kernel.synced_whole)(device.directory.as_fd())?;
        }
        Ok(Synced { batch: self })
    }

    /// Whether the file system `file` is on is one of the batch's on FUSE;
    /// none where it is no file system of the batch's.
    fn fuse_of(&self, file: &File) -> Option<bool> {
        let id = file.metadata().ok()?.dev();
        self.devices
            .iter()
            .find(|device| device.id == id)
            .map(|device| device.fuse)
    }
}

/// A new file in `directory`, made with `mode` (less the umask): unnamed
/// where the file system has one and its descriptor's name links it, else
/// under a name of its own beginning with `prefix`.
fn staged_in(
    directory: &File,
    kernel: Kernel,
    (mode, prefix): (u32, &str),
) -> Result<(File, Staging), io::Error> {
    match (kernel.unnamed)(directory, mode) {
        Ok(file) if linkable(kernel.descriptors, &file) => {
            return Ok((File::from(file), Staging::Unnamed));
        }
        // Not to be linked: closed, and the kernel removes it.
        Ok(unlinkable) => drop(unlinkable),
        Err(errno) if without_unnamed_files(errno) => {}
        Err(errno) => return Err(errno.into()),
    }
    made_named(directory, (mode, prefix))
}

/// A file under a name of its own in `directory`, `prefix` and 64 random
/// bits, made with `mode`.
fn made_named(directory: &File, (mode, prefix): (u32, &str)) -> Result<(File, Staging), io::Error> {
    let name = own_name(prefix)?;
    let file = openat(
        At::Directory(directory.as_fd()),
        &c(&name)?,
        flags(libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_RDWR | libc::O_CLOEXEC),
        mode,
    )?;
    Ok((File::from(file), Staging::Named(name)))
}

/// Whether `open(2)`'s `errno` for an `O_TMPFILE` says the file system
/// or the kernel has none, rather than that the directory refuses a new
/// file: open(2) names `EOPNOTSUPP` for a file system without it, and
/// `EISDIR` and `EINVAL` for a kernel that does not know the flag.
fn without_unnamed_files(errno: Errno) -> bool {
    [Errno::OPNOTSUPP, Errno::ISDIR, Errno::INVAL].contains(&errno)
}

/// Whether an unnamed file can be linked by its descriptor's name in
/// `descriptors`, which a process in a mount namespace without `/proc`
/// has not.
fn linkable(descriptors: &str, file: &OwnedFd) -> bool {
    let path = descriptor_path(descriptors, file);
    std::fs::metadata(OsStr::from_bytes(path.to_bytes())).is_ok()
}

/// The name of `file`'s descriptor in `descriptors`: a path of this
/// module's and a number, which hold no NUL -- and were one there, the
/// empty name, which no call finds.
fn descriptor_path(descriptors: &str, file: &impl AsFd) -> CString {
    CString::new(format!("{descriptors}/{}", file.as_fd().as_raw_fd())).unwrap_or_default()
}

/// A name of a replacement's own, `prefix` and 64 bits of the kernel's
/// randomness, so that no two writers meet on one; one that is taken --
/// by a writer that knew it in advance, which none can -- refuses the
/// replacement.
fn own_name(prefix: &str) -> Result<OsString, Errno> {
    crate::temporary::random_name(prefix)
}

/// A step of a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    /// The owner given.
    Own,
    /// The mode set.
    Mode,
    /// The file synced.
    SyncFile,
    /// The unnamed file linked under a name of its own.
    Link,
    /// The target's name given.
    Place,
    /// The directory synced.
    SyncDirectory,
}

/// What is told of each step of a commit before it is made, and of a name
/// that refused it: the seam a test stops a commit at, as a crash would,
/// and the one [`Replacement::commit_as`] takes a refused replacement back
/// by.
trait Observer {
    /// `step` is next, for `replacement`; an error stops the commit there.
    fn before(&mut self, step: Step, replacement: &mut Replacement) -> Result<(), io::Error>;

    /// The name refused `replacement` with `errno`: the error the commit
    /// ends with.
    fn refused(&mut self, replacement: Replacement, errno: Errno) -> io::Error {
        drop(replacement);
        errno.into()
    }
}

/// A commit no one watches.
struct Unobserved;

impl Observer for Unobserved {
    fn before(&mut self, _: Step, _: &mut Replacement) -> Result<(), io::Error> {
        Ok(())
    }
}

/// A commit that takes the replacement back where its name is taken.
#[derive(Default)]
struct Refusal {
    /// The replacement, where the name refused it.
    handed_back: Option<Box<Replacement>>,
}

impl Observer for Refusal {
    fn before(&mut self, _: Step, _: &mut Replacement) -> Result<(), io::Error> {
        Ok(())
    }

    fn refused(&mut self, replacement: Replacement, errno: Errno) -> io::Error {
        if errno == Errno::EXIST {
            self.handed_back = Some(Box::new(replacement));
        }
        errno.into()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File};
    use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    use proptest::prelude::{any, prop, proptest};

    use super::{
        Attributes, Batch, Existing, FUSE_SUPER_MAGIC, KERNEL, Kernel, MOVING_PREFIX, Name,
        Observer, Owner, Permissions, Replacement, STAGING_PREFIX, Staged, Staging, Step,
        Uncommitted, Unflushed, Unowned, Unsynced, directory_of, directory_synced, exchanged,
        moved, moved_across, moved_across_with, moved_with, replace, staged_in, synced_by,
        without_unnamed_files,
    };
    use crate::Errno;
    use crate::file::renameat2;

    /// Both ways a replacement is staged: unnamed, and under a name of its
    /// own.
    const STAGINGS: [Kernel; 2] = [KERNEL, WITHOUT_UNNAMED_FILES];

    /// A kernel, or a file system, without `O_TMPFILE`.
    const WITHOUT_UNNAMED_FILES: Kernel = Kernel {
        unnamed: |_, _| Err(Errno::OPNOTSUPP),
        ..KERNEL
    };

    /// A file system without `O_TMPFILE` whose rename knows no
    /// `RENAME_NOREPLACE`, as NFS, 9p and FUSE answer.
    const WITHOUT_NOREPLACE: Kernel = Kernel {
        renamed: |from_at, from, to_at, to, flags| {
            if flags & libc::RENAME_NOREPLACE == 0 {
                renameat2(from_at, from, to_at, to, flags)
            } else {
                Err(Errno::INVAL)
            }
        },
        ..WITHOUT_UNNAMED_FILES
    };

    thread_local! {
        /// What the recording kernel and observer of this thread's test
        /// were told, in order.
        static TOLD: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// A kernel whose syncs are recorded in [`TOLD`], a file's or a
    /// directory's.
    const RECORDING: Kernel = Kernel {
        synced: |file| {
            let kind = if file.metadata()?.is_dir() {
                "the directory synced"
            } else {
                "the file synced"
            };
            TOLD.with(|told| told.borrow_mut().push(kind.to_owned()));
            file.sync_all()
        },
        ..KERNEL
    };

    /// An observer that records each step in [`TOLD`].
    struct Steps;

    impl Observer for Steps {
        fn before(&mut self, step: Step, _: &mut Replacement) -> io::Result<()> {
            TOLD.with(|told| told.borrow_mut().push(format!("{step:?}")));
            Ok(())
        }
    }

    /// An observer that stops a commit before `at`, as a crash there
    /// would: nothing the commit would undo is undone.
    struct CrashBefore {
        /// The step it stops before.
        at: Step,
        /// The steps it was told of.
        told: Vec<Step>,
    }

    impl Observer for CrashBefore {
        fn before(&mut self, step: Step, replacement: &mut Replacement) -> io::Result<()> {
            self.told.push(step);
            if step == self.at {
                // A crash runs no destructor: a name of its own stays.
                replacement.staging = Staging::Settled;
                return Err(io::Error::other("crashed"));
            }
            Ok(())
        }
    }

    /// A directory of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-replacement-")
            .tempdir()
            .expect("a directory")
    }

    /// The names in `directory`, in order.
    fn names(directory: &Path) -> Vec<OsString> {
        let mut names: Vec<OsString> = fs::read_dir(directory)
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        names.sort();
        names
    }

    /// No content: an empty file.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the writer's type, which a replacement's content is written by"
    )]
    fn nothing(_: &File) -> io::Result<()> {
        Ok(())
    }

    /// The name of a replacement's own its staging holds, where it holds
    /// one.
    fn own_name(staging: &Staging) -> Option<&OsString> {
        match staging {
            Staging::Named(name) => Some(name),
            Staging::Unnamed | Staging::Settled => None,
        }
    }

    /// The replacement a taken name handed back, or the commit's error.
    fn handed_back(committed: Result<(), Uncommitted>) -> io::Result<Box<Replacement>> {
        match committed {
            Err(Uncommitted::Taken(replacement)) => Ok(replacement),
            Err(Uncommitted::Failed(error)) => Err(error),
            Ok(()) => Err(io::Error::other("committed")),
        }
    }

    /// The replacement of `path`, the kernel asked as `kernel` does.
    fn staged(
        path: &Path,
        attributes: Attributes,
        existing: Existing,
        kernel: Kernel,
    ) -> io::Result<Replacement> {
        Replacement::staged(path, attributes, existing, (kernel, STAGING_PREFIX))
    }

    /// `contents` put at `path`, the kernel asked as `kernel` does.
    fn replaced(
        path: &Path,
        contents: &[u8],
        attributes: Attributes,
        existing: Existing,
        kernel: Kernel,
    ) -> io::Result<()> {
        let replacement = staged(path, attributes, existing, kernel)?;
        replacement.file().write_all(contents)?;
        replacement.commit()
    }

    /// Verifies: REQ-FILE-1. Technique: fault injection -- the directory's
    /// sync refused, after the name was given, both stagings; and every
    /// other step's failure. Oracle: specification -- the target holds the
    /// new content, and the commit answers an [`Unflushed`], which no other
    /// failure is.
    #[test]
    fn a_directory_not_synced_after_the_name_is_said_as_the_content_in_place() {
        let unsynced = |kernel: Kernel| Kernel {
            synced: |file| {
                if file.metadata()?.is_dir() {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    file.sync_all()
                }
            },
            ..kernel
        };
        for kernel in STAGINGS {
            let directory = scratch();
            let target = directory.path().join("kept");
            fs::write(&target, b"the old").expect("the old content");
            let said = replaced(
                &target,
                b"the new",
                Attributes::mode(0o600),
                Existing::Replaced,
                unsynced(kernel),
            )
            .expect_err("not synced");
            assert!(Unflushed::is(&said), "{said:?}");
            assert_eq!(said.kind(), io::ErrorKind::StorageFull);
            assert_eq!(fs::read(&target).expect("the target"), b"the new");
        }
        // A failure before the name is no such thing.
        let directory = scratch();
        let refused = replaced(
            &directory.path().join("kept"),
            b"the new",
            Attributes::mode(0o600),
            Existing::Replaced,
            Kernel {
                synced: |_| Err(io::ErrorKind::StorageFull.into()),
                ..KERNEL
            },
        )
        .expect_err("not synced");
        assert!(!Unflushed::is(&refused), "{refused:?}");
    }

    /// Verifies: REQ-FILE-1. Technique: error guessing -- a directory whose
    /// sync the kernel refuses. Oracle: the error itself -- it keeps the
    /// kernel's kind and names the directory whose names may not survive a
    /// power cut, so that whoever reads it knows which; a directory the
    /// kernel syncs is synced without one.
    #[test]
    fn a_directory_not_synced_is_named_by_its_error() {
        let directory = scratch();
        let opened = File::open(directory.path()).expect("the directory");
        directory_synced(opened.as_fd()).expect("synced");
        let refusing = Kernel {
            synced: |_| Err(io::ErrorKind::StorageFull.into()),
            ..KERNEL
        };
        let said = synced_by(&refusing, &opened).expect_err("not synced");
        assert_eq!(said.kind(), io::ErrorKind::StorageFull);
        let unsynced = said
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Unsynced>())
            .expect("an Unsynced");
        let path = fs::canonicalize(directory.path()).expect("the directory's path");
        assert_eq!(unsynced.directory, path);
        assert_eq!(
            said.to_string(),
            format!("the directory {} could not be synced", path.display())
        );
    }

    /// Verifies: REQ-FILE-1. Technique: error guessing -- a link planted at
    /// the target's name, to a file beside it, both stagings. Oracle:
    /// rename(2) -- a name is replaced, never followed: the target is a
    /// file of the new content, and the file the link named is as it was.
    /// (The writer's own name is made `O_CREAT | O_EXCL | O_NOFOLLOW`, so a
    /// link planted there refuses it rather than lead it elsewhere.)
    #[test]
    fn a_link_at_the_target_s_name_is_replaced_and_never_followed() {
        for kernel in STAGINGS {
            let directory = scratch();
            let elsewhere = directory.path().join("elsewhere");
            fs::write(&elsewhere, b"not the writer's").expect("a file elsewhere");
            let target = directory.path().join("kept");
            std::os::unix::fs::symlink(&elsewhere, &target).expect("a link in its place");
            replaced(
                &target,
                b"the new",
                Attributes::mode(0o600),
                Existing::Replaced,
                kernel,
            )
            .expect("replaced");
            assert!(
                fs::symlink_metadata(&target)
                    .expect("the target")
                    .file_type()
                    .is_file()
            );
            assert_eq!(fs::read(&target).expect("the target"), b"the new");
            assert_eq!(
                fs::read(&elsewhere).expect("elsewhere"),
                b"not the writer's"
            );
        }
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-2. Technique: fault injection, state
    /// transition -- a crash before every step of both stagings and both
    /// answers to a file there. Oracle: the invariant -- the target holds
    /// the old content or the new, whole, and anything else left is a
    /// whole copy of the new under a name of the replacement's own.
    #[test]
    fn a_crash_before_any_step_leaves_the_old_content_or_the_new_whole() {
        let old = b"the old content, which a reader may meet".repeat(512);
        let new = b"the new one".repeat(4096);
        for kernel in STAGINGS {
            for existing in [Existing::Replaced, Existing::Refused] {
                for at in [
                    Step::Own,
                    Step::Mode,
                    Step::SyncFile,
                    Step::Link,
                    Step::Place,
                    Step::SyncDirectory,
                ] {
                    let directory = scratch();
                    let target = directory.path().join("settings");
                    let before = (existing == Existing::Replaced).then(|| {
                        fs::write(&target, &old).expect("the old content");
                    });
                    let replacement =
                        staged(&target, Attributes::mode(0o640), existing, kernel).expect("staged");
                    replacement.file().write_all(&new).expect("written");
                    let unnamed = own_name(&replacement.staging).is_none();
                    let mut crash = CrashBefore {
                        at,
                        told: Vec::new(),
                    };
                    let stopped = replacement.commit_observed(&mut crash);
                    let held = fs::read(&target).ok();
                    let case = format!("unnamed: {unnamed}, {existing:?}, a crash before {at:?}");
                    if crash.told.contains(&at) {
                        let crashed = stopped.expect_err("stopped");
                        assert_eq!(crashed.to_string(), "crashed", "{case}");
                        let old_or_new = match before {
                            Some(()) => held.as_deref() == Some(&old[..]),
                            None => held.is_none(),
                        } || held.as_deref() == Some(&new[..]);
                        assert!(old_or_new, "{case}: the target is torn");
                    } else {
                        // A step this staging never makes: the commit ran
                        // through.
                        assert!(stopped.is_ok(), "{case}");
                        assert_eq!(held.as_deref(), Some(&new[..]), "{case}");
                    }
                    for name in names(directory.path()) {
                        if name != "settings" {
                            assert!(
                                name.to_string_lossy().starts_with(STAGING_PREFIX),
                                "{case}: {name:?} is no name of a replacement's own"
                            );
                            let left = fs::read(directory.path().join(&name)).expect("read");
                            if unnamed {
                                assert_eq!(left, new, "{case}: an unnamed file is named whole");
                            }
                        }
                    }
                }
            }
        }
    }

    /// Verifies: REQ-FILE-2. Technique: state transition -- the steps of
    /// each staging and the syncs the kernel is asked for, in the order
    /// they are made. Oracle: specification -- the file synced before any
    /// name is given it, and the directory after the target's.
    #[test]
    fn the_file_is_synced_before_it_is_named_and_the_directory_after() {
        let order = |link: bool| {
            let mut steps = vec!["Own", "Mode", "SyncFile", "the file synced"];
            if link {
                steps.push("Link");
            }
            steps.extend(["Place", "SyncDirectory", "the directory synced"]);
            steps
        };
        let named = Kernel {
            unnamed: WITHOUT_UNNAMED_FILES.unnamed,
            ..RECORDING
        };
        for (kernel, existing, steps) in [
            (RECORDING, Existing::Replaced, order(true)),
            (RECORDING, Existing::Refused, order(false)),
            (named, Existing::Replaced, order(false)),
            (named, Existing::Refused, order(false)),
        ] {
            TOLD.with(|told| told.borrow_mut().clear());
            let directory = scratch();
            let target = directory.path().join("record");
            let replacement =
                staged(&target, Attributes::mode(0o600), existing, kernel).expect("staged");
            replacement.file().write_all(b"a record").expect("written");
            replacement.commit_observed(&mut Steps).expect("committed");
            assert_eq!(TOLD.with(RefCell::take), steps, "{existing:?}");
            assert_eq!(fs::read(&target).expect("read"), b"a record");
            assert_eq!(names(directory.path()), ["record"]);
        }
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: equivalence
    /// partitioning -- a file there, none there; replaced and refused;
    /// both stagings. Oracle: specification -- the content after, and the
    /// directory holding the target's name alone.
    #[test]
    fn a_file_there_is_replaced_or_refused_as_its_caller_asks() {
        for kernel in STAGINGS {
            let directory = scratch();
            let target = directory.path().join("state");
            let mode = Attributes::mode(0o644);
            replaced(&target, b"first", mode, Existing::Refused, kernel).expect("a free name");
            assert_eq!(fs::read(&target).expect("read"), b"first");
            replaced(&target, b"second", mode, Existing::Replaced, kernel).expect("replaced");
            assert_eq!(fs::read(&target).expect("read"), b"second");
            let refused = replaced(&target, b"third", mode, Existing::Refused, kernel)
                .expect_err("the name is taken");
            assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&target).expect("read"), b"second");
            assert_eq!(names(directory.path()), ["state"]);
        }
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-3, REQ-FILE-4. Technique: equivalence
    /// partitioning -- a file system whose rename knows no
    /// `RENAME_NOREPLACE`, the name free and taken. Oracle: specification
    /// -- the content linked in where the name is free, refused where it is
    /// taken, and the name of its own gone either way.
    #[test]
    fn a_rename_without_noreplace_is_made_a_second_name_that_a_taken_one_refuses() {
        let directory = scratch();
        let target = directory.path().join("key");
        let mode = Attributes::mode(0o600);
        replaced(
            &target,
            b"first",
            mode,
            Existing::Refused,
            WITHOUT_NOREPLACE,
        )
        .expect("a free name");
        assert_eq!(fs::read(&target).expect("read"), b"first");
        assert_eq!(names(directory.path()), ["key"]);
        let refused = replaced(
            &target,
            b"second",
            mode,
            Existing::Refused,
            WITHOUT_NOREPLACE,
        )
        .expect_err("a taken name");
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).expect("read"), b"first");
        assert_eq!(names(directory.path()), ["key"]);
        // Replaced, it is renamed over as everywhere.
        replaced(
            &target,
            b"third",
            mode,
            Existing::Replaced,
            WITHOUT_NOREPLACE,
        )
        .expect("replaced");
        assert_eq!(fs::read(&target).expect("read"), b"third");
    }

    /// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- a name
    /// of its own beginning with the caller's prefix, a replacement asked
    /// with one where the file system has unnamed files, and one of those
    /// killed between its two names. Oracle: specification.
    #[test]
    fn a_name_of_its_own_begins_with_the_prefix_its_caller_sweeps_by() {
        let directory = scratch();
        let target = directory.path().join("archive.zip");
        let replacement = Replacement::staged(
            &target,
            Attributes::mode(0o600),
            Existing::Replaced,
            (WITHOUT_UNNAMED_FILES, ".atomos-archive-"),
        )
        .expect("staged");
        let name = own_name(&replacement.staging).expect("staged under a name");
        let name = name.to_string_lossy().into_owned();
        let digits = name.strip_prefix(".atomos-archive-").expect("its prefix");
        assert_eq!(digits.len(), 16, "{name}");
        drop(replacement);
        let replacement = Replacement::beside_with_prefix(
            &target,
            Attributes::mode(0o600),
            Existing::Replaced,
            ".atomos-archive-",
        )
        .expect("staged");
        replacement.file().write_all(b"PK").expect("written");
        replacement.commit().expect("committed");
        assert_eq!(names(directory.path()), ["archive.zip"]);
        // Unnamed, and killed once linked under a name of its own: that
        // name begins with the prefix too.
        let replacement = Replacement::staged(
            &target,
            Attributes::mode(0o600),
            Existing::Replaced,
            (KERNEL, ".atomos-archive-"),
        )
        .expect("staged");
        let mut crash = CrashBefore {
            at: Step::Place,
            told: Vec::new(),
        };
        replacement
            .commit_observed(&mut crash)
            .expect_err("crashed");
        let left = names(directory.path());
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(
            left.iter().any(|name| {
                let name = name.to_string_lossy();
                name.starts_with(".atomos-archive-") && name.len() == 32
            }),
            "{left:?}"
        );
    }

    /// Verifies: REQ-FILE-3. Technique: boundary value -- modes the umask
    /// would take bits of, the set-ID and sticky bits, none at all.
    /// Oracle: specification -- the mode stated, whatever the umask.
    #[test]
    fn the_file_has_the_mode_its_caller_states_whatever_the_umask() {
        for kernel in STAGINGS {
            for mode in [0o600, 0o644, 0o666, 0o755, 0o2750, 0o1777, 0o000, 0o7777] {
                let directory = scratch();
                let target = directory.path().join("moded");
                replaced(
                    &target,
                    b"x",
                    Attributes::mode(mode),
                    Existing::Replaced,
                    kernel,
                )
                .expect("replaced");
                let metadata = fs::symlink_metadata(&target).expect("there");
                assert_eq!(metadata.permissions().mode() & 0o7777, mode, "{mode:o}");
            }
        }
    }

    /// Verifies: REQ-FILE-3. Technique: equivalence partitioning -- a
    /// person's document, both stagings. Oracle: specification, open(2)'s
    /// -- the mode a file `File::create` makes in the same directory, the
    /// requested bits less the process's umask.
    #[test]
    fn a_masked_mode_is_the_one_a_new_file_is_made_with() {
        for kernel in STAGINGS {
            let directory = scratch();
            let created = directory.path().join("created");
            File::create(&created).expect("made as open(2) makes it");
            let expected = fs::metadata(&created).expect("there").permissions().mode() & 0o7777;
            let target = directory.path().join("document");
            let masked = Attributes::masked(0o666);
            assert_eq!(masked.permissions, Permissions::Masked(0o666));
            replaced(&target, b"a person's", masked, Existing::Replaced, kernel).expect("replaced");
            let mode = fs::metadata(&target).expect("there").permissions().mode() & 0o7777;
            assert_eq!(mode, expected);
        }
    }

    /// Verifies: REQ-FILE-3. Technique: equivalence partitioning -- the
    /// writer's own owner, the owner stated as what the file is made with,
    /// and a user no one is. Oracle: specification -- the owner and group
    /// the file has, or the refusal named, and then the target as it was.
    #[test]
    fn the_file_has_the_owner_its_caller_states_or_is_refused_named() {
        let directory = scratch();
        let own = fs::metadata(directory.path()).expect("the directory");
        let target = directory.path().join("owned");
        for owner in [
            Owner::Writer,
            Owner::Of {
                user: own.uid(),
                group: own.gid(),
            },
        ] {
            let attributes = Attributes {
                permissions: Permissions::Exactly(0o640),
                owner,
            };
            replace(&target, attributes, Existing::Replaced, |mut file| {
                file.write_all(b"owned")
            })
            .expect("replaced");
            let metadata = fs::metadata(&target).expect("there");
            assert_eq!((metadata.uid(), metadata.gid()), (own.uid(), own.gid()));
        }
        // The kernel's own call, given the owner the file has.
        let file = File::open(&target).expect("opened");
        (KERNEL.owned)(&file, own.uid(), own.gid()).expect("given its own owner");
        // A user no one is: asked of the kernel before the mode, and given
        // where the writer may give files away ...
        let stranger = Attributes {
            permissions: Permissions::Exactly(0o600),
            owner: Owner::Of {
                user: 65_534,
                group: 65_534,
            },
        };
        let giving = Kernel {
            owned: |_, user, group| {
                TOLD.with(|told| told.borrow_mut().push(format!("given to {user}:{group}")));
                Ok(())
            },
            ..KERNEL
        };
        let replacement = staged(&target, stranger, Existing::Replaced, giving).expect("staged");
        replacement.file().write_all(b"given").expect("written");
        replacement.commit_observed(&mut Steps).expect("committed");
        assert_eq!(
            TOLD.with(RefCell::take),
            [
                "Own",
                "given to 65534:65534",
                "Mode",
                "SyncFile",
                "Link",
                "Place",
                "SyncDirectory"
            ]
        );
        // ... and refused, named, where it may not, the target as it was.
        let refusing = Kernel {
            owned: |_, _, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            ..KERNEL
        };
        let error =
            replaced(&target, b"new", stranger, Existing::Replaced, refusing).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let unowned = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Unowned>())
            .expect("the owner named");
        assert_eq!((unowned.user, unowned.group), (65_534, 65_534));
        assert_eq!(
            error.to_string(),
            "the new content could not be given to user 65534 and group 65534"
        );
        assert_eq!(fs::read(&target).expect("read"), b"given");
        assert_eq!(names(directory.path()), ["owned"]);
    }

    /// Verifies: REQ-FILE-4. Technique: fault injection -- the content's
    /// writer fails, and a replacement dropped before its commit. Oracle:
    /// specification -- the target as it was, and no file of the
    /// replacement's left.
    #[test]
    fn a_replacement_that_fails_leaves_the_target_and_no_file_of_its_own() {
        for kernel in STAGINGS {
            let directory = scratch();
            let target = directory.path().join("kept");
            fs::write(&target, b"as it was").expect("the old content");
            let replacement = staged(&target, Attributes::mode(0o600), Existing::Replaced, kernel)
                .expect("staged");
            replacement.file().write_all(b"half of").expect("written");
            drop(replacement);
            assert_eq!(fs::read(&target).expect("read"), b"as it was");
            assert_eq!(names(directory.path()), ["kept"]);

            let unwritable = replace(&target, Attributes::mode(0o600), Existing::Replaced, |_| {
                Err(io::Error::other("the writer failed"))
            })
            .expect_err("the writer's error");
            assert_eq!(unwritable.to_string(), "the writer failed");
            assert_eq!(fs::read(&target).expect("read"), b"as it was");
            assert_eq!(names(directory.path()), ["kept"]);
        }
    }

    /// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- a name
    /// in a directory, a bare name, the root, a name of no file, a
    /// directory that is not there. Oracle: specification -- the
    /// directory a path names a file in, and the refusals.
    #[test]
    fn a_path_is_a_name_in_a_directory_or_refused() {
        assert_eq!(directory_of(Path::new("a-name-alone")), Path::new("."));
        assert_eq!(directory_of(Path::new("/a-name")), Path::new("/"));
        assert_eq!(directory_of(Path::new("in/a-name")), Path::new("in"));
        for refused in ["/", "/etc/..", ""] {
            let error = Replacement::beside(
                Path::new(refused),
                Attributes::mode(0o600),
                Existing::Replaced,
            )
            .expect_err("no name");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{refused:?}");
        }
        let directory = scratch();
        let missing = directory.path().join("absent").join("file");
        let error = replace(
            &missing,
            Attributes::mode(0o600),
            Existing::Replaced,
            nothing,
        )
        .expect_err("no directory");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let empty = directory.path().join("empty");
        replace(&empty, Attributes::mode(0o600), Existing::Refused, nothing).expect("made");
        assert_eq!(fs::read(&empty).expect("read"), b"");
    }

    /// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- the
    /// errors open(2) gives an `O_TMPFILE`. Oracle: specification --
    /// open(2)'s ERRORS: EOPNOTSUPP, EISDIR and EINVAL say the file system
    /// or kernel has none; any other is the directory's refusal.
    #[test]
    fn a_file_system_without_unnamed_files_is_written_under_a_name() {
        for errno in [Errno::OPNOTSUPP, Errno::ISDIR, Errno::INVAL] {
            assert!(without_unnamed_files(errno), "{errno:?}");
        }
        for errno in [Errno::ACCESS, Errno::NOENT, Errno::PERM, Errno::EXIST] {
            assert!(!without_unnamed_files(errno), "{errno:?}");
        }
        let private = (0o600, STAGING_PREFIX);
        // The directory's refusal of an unnamed file is answered, never
        // written around under a name.
        let directory = scratch();
        let refusing = Kernel {
            unnamed: |_, _| Err(Errno::ACCESS),
            ..KERNEL
        };
        let opened = File::open(directory.path()).expect("opened");
        let error = staged_in(&opened, refusing, private).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(names(directory.path()), Vec::<OsString>::new());
        // A directory that is gone takes no new name.
        let gone = directory.path().join("gone");
        fs::create_dir(&gone).expect("made");
        let opened = File::open(&gone).expect("opened");
        fs::remove_dir(&gone).expect("removed");
        let error = staged_in(&opened, WITHOUT_UNNAMED_FILES, private).expect_err("no new file");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: equivalence
    /// partitioning -- a process whose descriptors have no names, as one
    /// without `/proc` has none. Oracle: specification -- the content
    /// written under a name of its own, put in place, and nothing left.
    #[test]
    fn a_process_without_named_descriptors_writes_under_a_name_of_its_own() {
        let directory = scratch();
        let target = directory.path().join("unlinkable");
        let nameless = Kernel {
            descriptors: "/nonexistent/fd",
            ..KERNEL
        };
        let replacement = staged(
            &target,
            Attributes::mode(0o600),
            Existing::Replaced,
            nameless,
        )
        .expect("staged");
        assert!(matches!(replacement.staging, Staging::Named(_)));
        replacement.file().write_all(b"named").expect("written");
        replacement.commit().expect("committed");
        assert_eq!(fs::read(&target).expect("read"), b"named");
        assert_eq!(names(directory.path()), ["unlinkable"]);
    }

    /// Verifies: REQ-FILE-4. Technique: fault injection -- the directory
    /// removed under a replacement before it is named. Oracle:
    /// specification -- the kernel's refusal answered, and nothing named.
    #[test]
    fn a_directory_gone_before_the_commit_is_answered() {
        for kernel in STAGINGS {
            let directory = scratch();
            let inner = directory.path().join("inner");
            fs::create_dir(&inner).expect("made");
            let replacement = staged(
                &inner.join("file"),
                Attributes::mode(0o600),
                Existing::Replaced,
                kernel,
            )
            .expect("staged");
            if let Staging::Named(name) = &replacement.staging {
                fs::remove_file(inner.join(name)).expect("its name taken away");
            }
            fs::remove_dir(&inner).expect("removed");
            let error = replacement
                .commit()
                .expect_err("no directory to name it in");
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert_eq!(names(directory.path()), Vec::<OsString>::new());
        }
    }

    /// Verifies: REQ-FILE-1. Technique: state transition -- the file read
    /// back before the commit. Oracle: specification -- what was written.
    #[test]
    fn the_new_content_reads_back_before_it_is_committed() {
        for kernel in STAGINGS {
            let directory = scratch();
            let target = directory.path().join("checked");
            let replacement = staged(&target, Attributes::mode(0o600), Existing::Replaced, kernel)
                .expect("staged");
            let mut file = replacement.file();
            file.write_all(b"verified before it is named")
                .expect("written");
            file.seek(SeekFrom::Start(0)).expect("rewound");
            let mut read = String::new();
            file.read_to_string(&mut read).expect("read");
            assert_eq!(read, "verified before it is named");
            assert!(!target.exists(), "named before its commit");
            replacement.commit().expect("committed");
            assert_eq!(
                fs::read(&target).expect("read"),
                b"verified before it is named"
            );
        }
    }

    /// The magic number of tmpfs, `statfs(2)`.
    const TMPFS_MAGIC: i64 = 0x0102_1994;

    /// A directory of the test's own in memory: tmpfs, which every Linux
    /// system has at `/dev/shm`.
    fn in_memory() -> tempfile::TempDir {
        let directory = tempfile::Builder::new()
            .prefix("atomos-replacement-")
            .tempdir_in("/dev/shm")
            .expect("a directory in memory");
        let opened = File::open(directory.path()).expect("opened");
        assert_eq!(
            (KERNEL.file_system)(opened.as_fd()),
            Ok(TMPFS_MAGIC),
            "/dev/shm is tmpfs"
        );
        directory
    }

    /// A kernel whose syncs, each file system's and each file's, are
    /// recorded in [`TOLD`], and whose file systems are what `magic` says.
    const fn batch_recording(magic: fn(BorrowedFd<'_>) -> Result<i64, Errno>) -> Kernel {
        Kernel {
            synced_whole: |directory| {
                TOLD.with(|told| told.borrow_mut().push("the file system synced".to_owned()));
                crate::file::syncfs(directory)
            },
            file_system: magic,
            ..RECORDING
        }
    }

    /// Verifies: REQ-FILE-2. Technique: state transition -- a batch of
    /// three files on one file system, synced and named, and the same on
    /// FUSE. Oracle: specification -- one `syncfs(2)` for the file system
    /// before any name, no file's or directory's own sync but on FUSE, and
    /// each file named whole.
    #[test]
    fn a_batch_syncs_each_file_system_once_before_its_first_name() {
        for (magic, each) in [
            (KERNEL.file_system, Vec::new()),
            (
                (|_| Ok(FUSE_SUPER_MAGIC)) as fn(BorrowedFd<'_>) -> Result<i64, Errno>,
                vec!["the file synced"; 3],
            ),
        ] {
            TOLD.with(|told| told.borrow_mut().clear());
            let directory = scratch();
            let opened = File::open(directory.path()).expect("opened");
            let mut batch = Batch::asking(batch_recording(magic));
            let mut staged = Vec::new();
            for name in ["a", "b", "c"] {
                let replacement = batch
                    .replacement_in(
                        opened.as_fd(),
                        OsStr::new(name),
                        (Attributes::masked(0o644), Existing::Refused),
                        ".atomos-files-",
                    )
                    .expect("staged");
                replacement
                    .file()
                    .write_all(name.as_bytes())
                    .expect("written");
                staged.push((name, replacement));
            }
            assert_eq!(
                TOLD.with(RefCell::take),
                Vec::<String>::new(),
                "nothing synced yet"
            );
            let synced = batch.synced().expect("synced");
            for (name, replacement) in staged {
                assert!(
                    !directory.path().join(name).exists(),
                    "named before the sync"
                );
                replacement
                    .commit_in(&synced, OsStr::new(name))
                    .map_err(|_| "uncommitted")
                    .expect("committed");
            }
            let mut told = vec!["the file system synced"];
            told.extend(each);
            assert_eq!(TOLD.with(RefCell::take), told);
            assert_eq!(names(directory.path()), ["a", "b", "c"]);
            for name in ["a", "b", "c"] {
                assert_eq!(
                    fs::read(directory.path().join(name)).expect("read"),
                    name.as_bytes()
                );
            }
        }
    }

    /// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- a file
    /// system held twice, a replacement the batch does not hold, a file
    /// system that cannot be told of or synced, an empty batch. Oracle:
    /// specification -- one device per file system, the replacement synced
    /// by itself, and the kernel's errors answered.
    #[test]
    fn a_batch_holds_each_file_system_once_and_answers_the_kernel() {
        let directory = scratch();
        let opened = File::open(directory.path()).expect("opened");
        let mut batch = Batch::asking(batch_recording(KERNEL.file_system));
        assert_eq!(batch.holds(opened.as_fd()).ok(), Some(false));
        assert_eq!(batch.holds(opened.as_fd()).ok(), Some(false));
        assert_eq!(batch.devices.len(), 1);
        let elsewhere = in_memory();
        let alone = Replacement::staged(
            &elsewhere.path().join("alone"),
            Attributes::mode(0o600),
            Existing::Refused,
            (RECORDING, STAGING_PREFIX),
        )
        .expect("staged");
        let synced = batch.synced().expect("synced");
        alone
            .commit_in(&synced, OsStr::new("alone"))
            .map_err(|_| "uncommitted")
            .expect("committed");
        assert_eq!(
            TOLD.with(RefCell::take),
            ["the file system synced", "the file synced"]
        );
        assert_eq!(names(elsewhere.path()), ["alone"]);
        // A file system that cannot be told of, or synced, is answered.
        let mut untold = Batch::asking(Kernel {
            file_system: |_| Err(Errno::IO),
            ..KERNEL
        });
        assert_eq!(
            untold
                .holds(opened.as_fd())
                .map_err(|error| error.raw_os_error()),
            Err(Some(libc::EIO))
        );
        let mut unsynced = Batch::asking(Kernel {
            synced_whole: |_| Err(Errno::IO),
            ..KERNEL
        });
        unsynced.holds(opened.as_fd()).expect("held");
        assert_eq!(
            unsynced
                .synced()
                .map(|_| ())
                .map_err(|error| error.raw_os_error()),
            Err(Some(libc::EIO))
        );
        assert!(
            Batch::new().synced().is_ok(),
            "an empty batch syncs nothing"
        );
        // A replacement in an open directory, by itself.
        let direct = Replacement::in_directory(
            opened.as_fd(),
            OsStr::new("direct"),
            (Attributes::mode(0o600), Existing::Refused),
            STAGING_PREFIX,
        )
        .expect("staged");
        direct.file().write_all(b"direct").expect("written");
        direct.commit().expect("committed");
        assert_eq!(
            fs::read(directory.path().join("direct")).expect("read"),
            b"direct"
        );
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: equivalence
    /// partitioning -- a name taken, a free one, one in no directory; both
    /// stagings, and a file system without `RENAME_NOREPLACE`. Oracle:
    /// specification -- the replacement handed back whole where the name
    /// is taken, named under the next one, and the kernel's other refusals
    /// answered.
    #[test]
    fn a_name_taken_hands_the_replacement_back_whole() {
        for kernel in [KERNEL, WITHOUT_UNNAMED_FILES, WITHOUT_NOREPLACE] {
            let directory = scratch();
            fs::write(directory.path().join("report.txt"), b"someone's").expect("taken");
            let replacement = Replacement::staged(
                &directory.path().join("report.txt"),
                Attributes::masked(0o644),
                Existing::Refused,
                (kernel, ".atomos-files-"),
            )
            .expect("staged");
            replacement.file().write_all(b"the copy").expect("written");
            let replacement = handed_back(replacement.commit_as(OsStr::new("report.txt")))
                .expect("a taken name hands the replacement back");
            replacement
                .commit_as(OsStr::new("report (copy).txt"))
                .map_err(|_| "uncommitted")
                .expect("named");
            assert_eq!(names(directory.path()), ["report (copy).txt", "report.txt"]);
            assert_eq!(
                fs::read(directory.path().join("report (copy).txt")).expect("read"),
                b"the copy"
            );
            assert_eq!(
                fs::read(directory.path().join("report.txt")).expect("read"),
                b"someone's"
            );
            let replacement = Replacement::staged(
                &directory.path().join("x"),
                Attributes::masked(0o644),
                Existing::Refused,
                (kernel, ".atomos-files-"),
            )
            .expect("staged");
            let error = handed_back(replacement.commit_as(OsStr::new("absent/x")))
                .expect_err("a name in no directory is refused");
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert_eq!(names(directory.path()), ["report (copy).txt", "report.txt"]);
        }
        assert_eq!(
            handed_back(Ok(()))
                .map(drop)
                .map_err(|error| error.to_string()),
            Err("committed".to_owned())
        );
    }

    /// Verifies: REQ-FILE-4. Technique: state transition -- the
    /// directory's content at its sync, on a file system without
    /// `RENAME_NOREPLACE`, both stagings. Oracle: specification -- the
    /// name of the writer's own is gone before the directory is synced, so
    /// that its removal is on the disk with the target's name.
    #[test]
    fn the_fallbacks_own_name_is_gone_before_the_directory_is_synced() {
        thread_local! {
            /// The names the directory held when it was synced.
            static AT_SYNC: RefCell<Vec<Vec<OsString>>> = const { RefCell::new(Vec::new()) };
        }
        let listing = Kernel {
            synced: |file| {
                if file.metadata()?.is_dir() {
                    let path = format!("/proc/thread-self/fd/{}", file.as_raw_fd());
                    AT_SYNC.with(|at| at.borrow_mut().push(names(Path::new(&path))));
                }
                file.sync_all()
            },
            ..WITHOUT_NOREPLACE
        };
        for kernel in [
            listing,
            Kernel {
                unnamed: KERNEL.unnamed,
                ..listing
            },
        ] {
            let directory = scratch();
            let target = directory.path().join("kept");
            replaced(
                &target,
                b"once",
                Attributes::mode(0o600),
                Existing::Refused,
                kernel,
            )
            .expect("named");
            assert_eq!(AT_SYNC.with(RefCell::take), [["kept"]]);
        }
    }

    thread_local! {
        /// Where the test's kernel puts what a writer between the
        /// fallback's two calls does.
        static BETWEEN: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
        /// What the kernel answered the test's kernel's last rename that
        /// replaces, so that a test holds the move to the kernel's own word.
        static ANSWERED: Cell<Option<Result<(), Errno>>> = const { Cell::new(None) };
    }

    /// A file system without `RENAME_NOREPLACE` on which, as the move asks
    /// for it, a writer takes the name the move is to take.
    const TAKEN_BETWEEN: Kernel = Kernel {
        renamed: |_, _, _, _, flags| {
            // Asked only without replacing: the fallback that follows makes
            // no rename of its own where the name is taken.
            assert_ne!(flags & libc::RENAME_NOREPLACE, 0, "asked to replace");
            BETWEEN.with(|between| {
                let taken = between.borrow().clone().expect("a name to take");
                fs::write(taken, b"another writer's").expect("taken");
            });
            Err(Errno::INVAL)
        },
        ..KERNEL
    };

    /// A file system without `RENAME_NOREPLACE` on which, between the
    /// directory's two calls, a writer puts a file into the one made.
    const FILLED_BETWEEN: Kernel = Kernel {
        renamed: |from_at, from, to_at, to, flags| {
            if flags & libc::RENAME_NOREPLACE != 0 {
                return Err(Errno::INVAL);
            }
            BETWEEN.with(|between| {
                let filled = between.borrow().clone().expect("a directory to fill");
                fs::write(filled.join("theirs"), b"another writer's").expect("filled");
            });
            let answered = renameat2(from_at, from, to_at, to, flags);
            ANSWERED.with(|answer| answer.set(Some(answered)));
            answered
        },
        ..KERNEL
    };

    /// What `name` in `directory` holds: a file's content, a link's
    /// target, a directory's names.
    fn held(directory: &Path, name: &str) -> String {
        let path = directory.join(name);
        let metadata = fs::symlink_metadata(&path).expect("there");
        if metadata.is_symlink() {
            format!(
                "a link to {}",
                fs::read_link(&path).expect("read").display()
            )
        } else if metadata.is_dir() {
            format!("a directory of {:?}", names(&path))
        } else {
            String::from_utf8_lossy(&fs::read(&path).expect("read")).into_owned()
        }
    }

    /// A file, a link and a directory of content in `directory`.
    fn movables(directory: &Path) -> [(&'static str, String); 3] {
        fs::write(directory.join("file"), b"a file's").expect("made");
        std::os::unix::fs::symlink("elsewhere", directory.join("link")).expect("made");
        fs::create_dir(directory.join("folder")).expect("made");
        fs::write(directory.join("folder").join("inside"), b"kept").expect("made");
        ["file", "link", "folder"].map(|name| (name, held(directory, name)))
    }

    /// Verifies: REQ-FILE-4, REQ-FILE-5. Technique: equivalence
    /// partitioning -- a file, a link and a directory; a free name and a
    /// taken one; replaced and refused; on the disk's file system and on
    /// tmpfs, with `RENAME_NOREPLACE` and with a file system that refuses
    /// it. Oracle: specification -- what was at the old name is at the new,
    /// whole; a taken name refuses the move and both stay as they were.
    #[test]
    fn a_move_takes_a_free_name_and_refuses_a_taken_one() {
        for place in [scratch(), in_memory()] {
            for kernel in [KERNEL, WITHOUT_NOREPLACE] {
                let directory = tempfile::tempdir_in(place.path()).expect("a directory");
                let at = directory.path();
                let opened = File::open(at).expect("opened");
                for (name, was) in movables(at) {
                    let moved_to = format!("{name} moved");
                    moved_with(
                        kernel,
                        Name::in_directory(opened.as_fd(), name),
                        Name::path(&at.join(&moved_to)),
                        Existing::Refused,
                    )
                    .expect("moved");
                    assert_eq!(held(at, &moved_to), was, "{name}");
                    assert!(fs::symlink_metadata(at.join(name)).is_err(), "{name} stays");
                    // A taken name refuses it.
                    fs::write(at.join("taken"), b"taken").expect("made");
                    let error = moved_with(
                        kernel,
                        Name::in_directory(opened.as_fd(), &moved_to),
                        Name::in_directory(opened.as_fd(), "taken"),
                        Existing::Refused,
                    )
                    .expect_err("taken");
                    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{name}");
                    assert_eq!(held(at, &moved_to), was, "{name}");
                    assert_eq!(held(at, "taken"), "taken", "{name}");
                    fs::remove_file(at.join("taken")).expect("removed");
                }
                assert_eq!(
                    names(at),
                    ["file moved", "folder moved", "link moved"],
                    "nothing of the fallback's left"
                );
                // What is not there is not moved.
                let error = moved_with(
                    kernel,
                    Name::path(&at.join("absent")),
                    Name::path(&at.join("anywhere")),
                    Existing::Refused,
                )
                .expect_err("absent");
                assert_eq!(error.kind(), io::ErrorKind::NotFound);
            }
        }
        // Replaced, a file is renamed over another, as rename(2) moves.
        let directory = scratch();
        let at = directory.path();
        fs::write(at.join("old"), b"old").expect("made");
        fs::write(at.join("new"), b"new").expect("made");
        moved(
            Name::path(&at.join("new")),
            Name::path(&at.join("old")),
            Existing::Replaced,
        )
        .expect("moved");
        assert_eq!(names(at), ["old"]);
        assert_eq!(held(at, "old"), "new");
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- a
    /// file swapped with a full directory, on the disk's file system and on
    /// tmpfs; a name that holds nothing. Oracle: specification
    /// (rename(2), `RENAME_EXCHANGE`) -- each name holds what the other
    /// held, whole; with one name empty nothing moves.
    #[test]
    fn an_exchange_swaps_what_two_names_hold_and_needs_both() {
        for place in [scratch(), in_memory()] {
            let directory = tempfile::tempdir_in(place.path()).expect("a directory");
            let at = directory.path();
            let opened = File::open(at).expect("opened");
            let held_before = movables(at);
            let (file, folder) = (held_before[0].clone(), held_before[2].clone());
            exchanged(
                Name::in_directory(opened.as_fd(), file.0),
                Name::path(&at.join(folder.0)),
            )
            .expect("swapped");
            assert_eq!(
                held(at, file.0),
                folder.1,
                "the folder under the file's name"
            );
            assert_eq!(
                held(at, folder.0),
                file.1,
                "the file under the folder's name"
            );
            let error = exchanged(
                Name::in_directory(opened.as_fd(), file.0),
                Name::in_directory(opened.as_fd(), "absent"),
            )
            .expect_err("one name empty");
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert_eq!(held(at, file.0), folder.1, "nothing moved");
            assert_eq!(names(at), ["file", "folder", "link"]);
        }
    }

    /// Verifies: REQ-FILE-6. Technique: state transition -- a file and a
    /// directory swap names, and swap back; a name holding nothing.
    /// Oracle: the file system read back by std: each name holds what the
    /// other held, and the refusal leaves both as they were.
    #[test]
    fn two_names_swap_what_they_hold() {
        let directory = scratch();
        let at = directory.path();
        fs::write(at.join("session"), b"written").expect("made");
        fs::create_dir(at.join("folder")).expect("made");
        fs::write(at.join("folder").join("inside"), b"x").expect("made");
        exchanged(
            Name::path(&at.join("folder")),
            Name::path(&at.join("session")),
        )
        .expect("exchanged");
        assert!(at.join("session").join("inside").is_file());
        assert_eq!(held(at, "folder"), "written");
        exchanged(
            Name::path(&at.join("session")),
            Name::path(&at.join("folder")),
        )
        .expect("exchanged back");
        assert_eq!(held(at, "session"), "written");
        let error = exchanged(
            Name::path(&at.join("absent")),
            Name::path(&at.join("session")),
        )
        .expect_err("absent");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(names(at), ["folder", "session"]);
    }

    /// Verifies: REQ-FILE-4, REQ-FILE-5. Technique: fault injection -- on
    /// a file system that refuses `RENAME_NOREPLACE`, on the disk's file
    /// system and on tmpfs, another writer takes the name between the
    /// move's asking and its fallback, and fills the directory the fallback
    /// made before it is renamed over. Oracle: specification -- the move
    /// refused, the other writer's file whole, and what was to be moved at
    /// its old name.
    #[test]
    fn a_name_taken_between_the_fallbacks_calls_is_refused() {
        for place in [scratch(), in_memory()] {
            let directory = tempfile::tempdir_in(place.path()).expect("a directory");
            let at = directory.path();
            let opened = File::open(at).expect("opened");
            for (name, was) in movables(at) {
                let to = format!("{name} moved");
                BETWEEN.with(|between| *between.borrow_mut() = Some(at.join(&to)));
                let error = moved_with(
                    TAKEN_BETWEEN,
                    Name::in_directory(opened.as_fd(), name),
                    Name::in_directory(opened.as_fd(), &to),
                    Existing::Refused,
                )
                .expect_err("taken between");
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{name}");
                assert_eq!(held(at, &to), "another writer's", "{name}");
                assert_eq!(held(at, name), was, "{name}");
                fs::remove_file(at.join(&to)).expect("removed");
            }
            // The directory the fallback made, filled before the rename
            // over it: the rename fails, and the other writer's file stays.
            BETWEEN.with(|between| *between.borrow_mut() = Some(at.join("folder moved")));
            ANSWERED.with(|answer| answer.set(None));
            let error = moved_with(
                FILLED_BETWEEN,
                Name::in_directory(opened.as_fd(), "folder"),
                Name::in_directory(opened.as_fd(), "folder moved"),
                Existing::Refused,
            )
            .expect_err("filled between");
            // rename(2), ERRORS, "ENOTEMPTY or EEXIST": "newpath is a
            // nonempty directory, that is, contains entries other than "."
            // and ".."." -- one answer by two numbers, tmpfs giving the
            // first, XFS the second. The move says the kernel's own answer.
            let answered = ANSWERED
                .with(Cell::take)
                .expect("the rename over it asked")
                .expect_err("refused");
            assert!(
                matches!(answered, Errno::NOTEMPTY | Errno::EXIST),
                "answered {answered:?}"
            );
            assert_eq!(error.raw_os_error(), Some(answered.raw_os_error()));
            assert_eq!(held(at, "folder"), "a directory of [\"inside\"]");
            assert_eq!(held(at, "folder moved"), "a directory of [\"theirs\"]");
            // An empty one the fallback made is taken away again where the
            // rename fails.
            let refusing = Kernel {
                renamed: |_, _, _, _, flags| {
                    Err(if flags & libc::RENAME_NOREPLACE == 0 {
                        Errno::ACCESS
                    } else {
                        Errno::INVAL
                    })
                },
                ..KERNEL
            };
            let error = moved_with(
                refusing,
                Name::in_directory(opened.as_fd(), "folder"),
                Name::in_directory(opened.as_fd(), "folder again"),
                Existing::Refused,
            )
            .expect_err("refused");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(!at.join("folder again").exists());
            assert_eq!(held(at, "folder"), "a directory of [\"inside\"]");
        }
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- a file
    /// and a link; over a file and onto a free name; a name of the moving
    /// prefix an earlier move left, a file and a directory; a rename that
    /// fails after the link. Oracle: specification -- what was at `from` is
    /// at `to`, the same inode, `from` gone and no moving name left; a
    /// failure leaves `from` and `to` as they were and nothing a later move
    /// trips on.
    #[test]
    fn a_move_across_directories_links_renames_within_and_leaves_no_moving_name() {
        let place = scratch();
        let (staged, tree) = (place.path().join("staged"), place.path().join("tree"));
        fs::create_dir(&staged).expect("made");
        fs::create_dir(&tree).expect("made");
        // A file over a file there, keeping its inode.
        fs::write(staged.join("file"), b"new").expect("made");
        fs::write(tree.join("file"), b"old").expect("made");
        let inode = fs::metadata(staged.join("file")).expect("there").ino();
        moved_across(&staged.join("file"), &tree.join("file")).expect("moved");
        assert_eq!(fs::read(tree.join("file")).expect("read"), b"new");
        assert_eq!(fs::metadata(tree.join("file")).expect("there").ino(), inode);
        // A link onto a free name.
        std::os::unix::fs::symlink("elsewhere", staged.join("link")).expect("made");
        moved_across(&staged.join("link"), &tree.join("link")).expect("moved");
        assert_eq!(held(&tree, "link"), "a link to elsewhere");
        assert!(names(&staged).is_empty(), "{:?}", names(&staged));
        assert_eq!(names(&tree), ["file", "link"]);
        // A moving name an earlier move left is taken away first.
        fs::write(staged.join("file"), b"newer").expect("made");
        fs::write(tree.join(format!("{MOVING_PREFIX}file")), b"left").expect("left");
        moved_across(&staged.join("file"), &tree.join("file")).expect("moved");
        assert_eq!(fs::read(tree.join("file")).expect("read"), b"newer");
        assert_eq!(names(&tree), ["file", "link"]);
        // A rename that fails after the link: both as they were, and no
        // moving name left for the next move to meet.
        fs::write(staged.join("file"), b"newest").expect("made");
        let refusing = Kernel {
            renamed: |_, _, _, _, _| Err(Errno::ACCESS),
            ..KERNEL
        };
        let error = moved_across_with(refusing, &staged.join("file"), &tree.join("file"))
            .expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read(staged.join("file")).expect("read"), b"newest");
        assert_eq!(fs::read(tree.join("file")).expect("read"), b"newer");
        assert_eq!(names(&tree), ["file", "link"]);
        moved_across(&staged.join("file"), &tree.join("file")).expect("moved");
        assert_eq!(fs::read(tree.join("file")).expect("read"), b"newest");
        // A moving name that is a directory cannot be taken away: refused,
        // both as they were.
        fs::write(staged.join("file"), b"last").expect("made");
        fs::create_dir(tree.join(format!("{MOVING_PREFIX}file"))).expect("in the way");
        let error = moved_across(&staged.join("file"), &tree.join("file")).expect_err("refused");
        assert_eq!(error.raw_os_error(), Some(libc::EISDIR));
        assert_eq!(fs::read(staged.join("file")).expect("read"), b"last");
        assert_eq!(fs::read(tree.join("file")).expect("read"), b"newest");
        // Nothing at `from`: refused, `to` as it was.
        fs::remove_dir(tree.join(format!("{MOVING_PREFIX}file"))).expect("taken away");
        let error = moved_across(&staged.join("gone"), &tree.join("file")).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(names(&tree), ["file", "link"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::with_cases(
            64,
            "Each case writes, syncs and names a file, and syncs its directory, up to five \
             times: a few dozen cover the sequences as well as the tier's count would, at a \
             fraction of the disk's time."
        ))]

        /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: property --
        /// replacements of generated contents in sequence. Oracle: the
        /// invariant -- the file holds the last content committed, whole,
        /// and its directory its name alone.
        #[test]
        fn the_file_holds_the_last_content_committed_whole(
            contents in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..8192), 1..6),
            unnamed in prop::bool::ANY,
        ) {
            let kernel = if unnamed { KERNEL } else { WITHOUT_UNNAMED_FILES };
            let directory = scratch();
            let target = directory.path().join("sequence");
            for content in &contents {
                replaced(&target, content, Attributes::mode(0o600), Existing::Replaced, kernel)
                    .expect("replaced");
                assert_eq!(&fs::read(&target).expect("read"), content);
            }
            assert_eq!(names(directory.path()), ["sequence"]);
        }
    }

    /// The names in `directory`, in order.
    fn named_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// A directory to make unnamed files in, and one to name them in.
    fn two_directories() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let top = tempfile::tempdir().expect("a directory of the test's own");
        let (made, kept) = (top.path().join("staging"), top.path().join("ab"));
        fs::create_dir_all(&made).expect("made");
        fs::create_dir_all(&kept).expect("made");
        (top, made, kept)
    }

    /// Verifies: REQ-FILE-7. Technique: partition -- a kernel that makes
    /// unnamed files and one that does not. Oracle: specification -- the
    /// file made in one directory is the one named in the other, whole,
    /// and nothing else is left in either.
    #[test]
    fn an_unnamed_file_is_named_in_another_directory_whole_and_leaves_nothing_behind() {
        for (kernel, unnamed) in [(KERNEL, true), (WITHOUT_UNNAMED_FILES, false)] {
            let (_top, made, kept) = two_directories();
            let made_file = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
            let inode = made_file.file().metadata().expect("its file").ino();
            let staged = named_in(&made);
            made_file.file().write_all(b"whole").expect("written");
            let target = kept.join("abcd");
            made_file.named(&target, Existing::Replaced).expect("named");
            assert_eq!(fs::read(&target).expect("read"), b"whole");
            assert_eq!(
                fs::metadata(&target).expect("there").ino(),
                inode,
                "the file written"
            );
            assert_eq!(
                named_in(&made),
                Vec::<String>::new(),
                "nothing left where it was made"
            );
            assert_eq!(named_in(&kept), ["abcd"]);
            // Unnamed where the file system has unnamed files; else under a
            // name of its own, its caller's prefix first.
            assert_eq!(
                staged
                    .iter()
                    .map(|name| name.starts_with("writing-"))
                    .collect::<Vec<_>>(),
                if unnamed { Vec::new() } else { vec![true] }
            );
        }
    }

    /// Verifies: REQ-FILE-7, REQ-FILE-6. Technique: partition,
    /// decision-table -- both stagings, a name taken, replaced or refused. Oracle:
    /// specification -- the target holds the new content or, refused, its
    /// old, and no name of the file's own is left.
    #[test]
    fn a_name_taken_is_replaced_within_its_directory_or_refused() {
        for kernel in STAGINGS {
            let (_top, made, kept) = two_directories();
            let target = kept.join("abcd");
            fs::write(&target, b"cut sh").expect("a file a crash left");
            let unnamed = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
            unnamed.file().write_all(b"refused").expect("written");
            let refused = unnamed
                .named(&target, Existing::Refused)
                .expect_err("taken");
            assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&target).expect("read"), b"cut sh");
            let unnamed = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
            unnamed.file().write_all(b"whole").expect("written");
            unnamed
                .named(&target, Existing::Replaced)
                .expect("replaced");
            assert_eq!(fs::read(&target).expect("read"), b"whole");
            assert_eq!(
                named_in(&kept),
                ["abcd"],
                "no name of its own left beside it"
            );
            assert_eq!(named_in(&made), Vec::<String>::new());
        }
    }

    /// Verifies: REQ-FILE-7. Technique: partition, decision-table -- a
    /// file made beside its name, the name free, taken and replaced, taken
    /// and refused, and dropped. Oracle: specification -- the name holds
    /// the whole file or, refused, what it held, and no name of the
    /// file's own is left in the directory.
    #[test]
    fn a_file_made_beside_its_name_is_renamed_within_its_directory() {
        let (_top, _made, kept) = two_directories();
        let target = kept.join("abcd");
        let beside = Staged::beside(&kept, 0o644, "writing-").expect("made");
        assert_eq!(named_in(&kept).len(), 1, "under a name of its own");
        assert!(named_in(&kept)[0].starts_with("writing-"));
        beside.file().write_all(b"whole").expect("written");
        beside.named(&target, Existing::Refused).expect("named");
        assert_eq!(fs::read(&target).expect("read"), b"whole");
        assert_eq!(named_in(&kept), ["abcd"]);
        let refused = Staged::beside(&kept, 0o644, "writing-").expect("made");
        refused.file().write_all(b"other").expect("written");
        let error = refused
            .named(&target, Existing::Refused)
            .expect_err("taken");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).expect("read"), b"whole");
        assert_eq!(named_in(&kept), ["abcd"], "its own name taken away");
        let replacing = Staged::beside(&kept, 0o644, "writing-").expect("made");
        replacing.file().write_all(b"again").expect("written");
        replacing
            .named(&target, Existing::Replaced)
            .expect("replaced");
        assert_eq!(fs::read(&target).expect("read"), b"again");
        assert_eq!(named_in(&kept), ["abcd"]);
        drop(Staged::beside(&kept, 0o644, "writing-").expect("made"));
        assert_eq!(named_in(&kept), ["abcd"], "dropped, and gone");
        let error = Staged::beside(&kept.join("none"), 0o644, "writing-")
            .expect_err("made in no directory");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-FILE-7. Technique: partition -- the directory a link
    /// to another. Oracle: specification -- nothing is made through it, so
    /// that a caller that refuses links need not look first.
    #[test]
    fn a_file_is_never_made_beside_its_name_through_a_linked_directory() {
        let (top, _made, kept) = two_directories();
        let linked = top.path().join("linked");
        std::os::unix::fs::symlink(&kept, &linked).expect("a link");
        let error = Staged::beside(&linked, 0o644, "writing-").expect_err("made through a link");
        // The kernel refuses a link where a directory alone is asked for
        // before it would refuse it as a link (do_open: O_DIRECTORY).
        assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
        assert_eq!(named_in(&kept), Vec::<String>::new());
    }

    /// Verifies: REQ-FILE-7. Technique: partition -- both stagings, the
    /// file dropped unnamed. Oracle: specification -- nothing is left.
    #[test]
    fn an_unnamed_file_dropped_before_it_is_named_is_gone() {
        for kernel in STAGINGS {
            let (_top, made, _kept) = two_directories();
            let unnamed = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
            unnamed.file().write_all(b"half").expect("written");
            drop(unnamed);
            assert_eq!(named_in(&made), Vec::<String>::new());
        }
    }

    /// Verifies: REQ-FILE-7. Technique: fault injection -- the rename over
    /// a name taken fails. Oracle: specification -- the target as it was,
    /// and the file's own name taken away.
    #[test]
    fn a_replacement_that_fails_takes_its_own_name_away_and_leaves_the_target() {
        let (_top, made, kept) = two_directories();
        let target = kept.join("abcd");
        fs::write(&target, b"old").expect("there");
        let failing = Kernel {
            renamed: |_, _, _, _, _| Err(Errno::IO),
            ..KERNEL
        };
        let unnamed = Staged::made(&made, 0o644, (failing, "writing-")).expect("made");
        unnamed.file().write_all(b"new").expect("written");
        let failed = unnamed
            .named(&target, Existing::Replaced)
            .expect_err("the rename fails");
        assert_eq!(failed.raw_os_error(), Some(libc::EIO));
        assert_eq!(fs::read(&target).expect("read"), b"old");
        assert_eq!(named_in(&kept), ["abcd"]);
        assert!(
            Staged::in_directory(&made.join("nowhere"), 0o644, "writing-").is_err(),
            "no directory to make it in"
        );
    }
}
