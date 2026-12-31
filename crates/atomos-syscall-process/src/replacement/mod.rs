// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A file's content replaced whole, a name moved, and two names exchanged
//! ([`exchanged`]): the one way atomos gives a name new content or another
//! place (CONTRIBUTING §5d rule 52).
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
//! **Durability.** A replacement by itself is synced: its file is synced
//! before it is named and its directory after. One of a [`Batch`] is
//! batched: one `syncfs(2)` of each file system the batch wrote on puts
//! every file's data on the disk before the first of them is named
//! ([`Batch::synced`]; each file's own `fsync(2)` on FUSE, whose `syncfs`
//! may do nothing), and its owner syncs each directory once after the batch
//! is named. A reader meets the old content or the new, whole, either way;
//! what differs is only when a name is on the disk.
//!
//! On FAT, whose rename gives the new name's entry the file's clusters and
//! length only when the file itself is written back, the file is synced
//! once more after it is named, before the directory; a failure of that
//! sync is the content in place, unflushed ([`Unflushed`]). A move whose
//! name has to be on the disk -- the ESP's movers', the trash's, whose
//! removable disks are FAT more often than not, and Files' renames, moves
//! and copies' folders named, which a person may carry away on a stick
//! the moment Files says done -- is made by [`moved_durably`], which syncs
//! what it moved under its new name the same way, before its mover syncs
//! the directory the name left and then the one it came to (REQ-FILE-10).
//!
//! **A name taken.** Where nothing may be replaced ([`Existing::Refused`]),
//! a name is given by `RENAME_NOREPLACE`. A file system that refuses the
//! flag (NFS, 9p, FUSE) is answered by the one fallback ([`moved`]): a file
//! or a link takes the name by `linkat(2)`, which a name taken in between
//! refuses as well, and then loses its old one -- so a crash in between
//! leaves both names of the one file, and a replacement whose name of its
//! own cannot be taken away then answers that its content is in place
//! ([`Unflushed`]); a directory takes it by `mkdirat(2)`, which a name
//! taken in between refuses, and then by `rename(2)` over the empty
//! directory it made, which fails rather than replace one that was filled
//! or put there in its place meanwhile.
//!
//! What a reader of the target meets, at every point a writer may stop --
//! an error, a crash, a power cut -- is the old content or the new, whole;
//! never a mixture and never a file cut short (REQ-FILE-1). What a writer
//! that stopped can leave in the directory is at most the file of its own
//! name: where it was killed between its two names, on any file system.
//!
//! **The file named.** The file [`Replacement::file`] holds is the file the
//! target's name is given, on each of the three ways it is given one -- the
//! unnamed file linked, the file of its own name renamed, and the
//! fallback's second name -- so that a writer that answers for what it
//! laid (its device and its inode) reads them from that file before the
//! commit, never from the name after it, which another may hold by then.
//!
//! **A writer's crashes, tested.** A program's test makes the crash a
//! power cut would make at each [`Step`] of the program's own commit, and
//! the staging a file system without unnamed files takes, through
//! `injected` -- the feature `fault-injection`, which a test target
//! turns on as a development dependency and no program's build does -- and
//! then asks the program's next start what it reads (REQ-FILE-1); and
//! makes its moves as on FAT, asking what a power cut keeps of them.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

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

/// The magic number of a FAT file system (`statfs(2)`), `vfat` and `msdos`
/// alike, whose rename writes the new name's entry with no clusters and no
/// length and leaves them to the renamed file's own write-back (Linux 6.12,
/// `vfat_rename`), which a sync of the directory does not make.
pub(crate) const MSDOS_SUPER_MAGIC: i64 = 0x4d44;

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
/// failed after -- or, on FAT, the file's own sync under its name, which
/// writes the name's directory entry whole; or, on the fallback of a file
/// system without `RENAME_NOREPLACE`, the removal of its own name, before
/// which the directory is not synced: every reader meets the new content,
/// but a power cut before the system syncs it may undo the name, or on FAT
/// leave it on no content. What a commit answers then, inside its
/// [`io::Error`] ([`Unflushed::is`]), so that a caller whose state follows
/// the file -- the keyring's device vault -- holds the new content as
/// written; a caller that does not ask takes it as the failure it was.
#[derive(Debug, thiserror::Error)]
#[error(
    "the new content is in place, and its directory is not synced: a power cut before the system \
     syncs it may undo that"
)]
pub struct Unflushed {
    /// What the step after the name was given answered: the directory's
    /// sync, the file's own on FAT, or the removal of its own name.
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
    /// Whether its file is synced by itself before it is named: a synced
    /// one's, a replacement by itself, and a batched one's on FUSE.
    sync_alone: bool,
    /// Whether its directory is synced once it is named.
    sync_directory: bool,
    /// Whether its file is synced again once it is named: on FAT, where the
    /// name's entry says the file's clusters and length only once the file
    /// itself is written back, which no sync of the directory does.
    sync_named: bool,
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
    /// A name taken away, `unlinkat(2)`: the old one, once the fallback
    /// of a file system without `RENAME_NOREPLACE` has given the new.
    unlinked: for<'a> fn(At<'a>, &CStr, u32) -> Result<(), Errno>,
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
#[expect(
    clippy::disallowed_methods,
    reason = "made here: a replacement's new file, given its owner by the writer that made it"
)]
const KERNEL: Kernel = Kernel {
    unnamed: unnamed_in,
    // The calling thread's own: a process whose first thread has ended
    // has no `/proc/self/fd` to name a descriptor by.
    descriptors: "/proc/thread-self/fd",
    renamed: renameat2,
    unlinked: unlinkat,
    synced: synced_file,
    synced_whole: synced_system,
    file_system: file_system_of,
    owned: |file, user, group| std::os::unix::fs::fchown(file, Some(user), Some(group)),
};

/// A file, or a directory, synced, `fsync(2)`: counted for a test of its
/// thread that counts ([`injected::syncs_counted`]).
fn synced_file(file: &File) -> Result<(), io::Error> {
    counted()?;
    file.sync_all()
}

/// The file system `directory` is on synced, `syncfs(2)`: counted as
/// [`synced_file`] is.
fn synced_system(directory: BorrowedFd<'_>) -> Result<(), Errno> {
    counted()?;
    syncfs(directory)
}

/// The magic number of the file system `directory` is on (`statfs(2)`):
/// FAT's where a test of this thread asked for it (`injected::on_fat`).
fn file_system_of(directory: BorrowedFd<'_>) -> Result<i64, Errno> {
    if on_fat() {
        return Ok(MSDOS_SUPER_MAGIC);
    }
    Ok(fstatfs(directory)?.f_type)
}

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

/// `name`, where it is one name in a directory: refused,
/// [`io::ErrorKind::InvalidInput`], where it is empty, `.` or `..`, or
/// holds a `/` -- a path above or beneath the directory, which a
/// replacement given a directory and a name never writes to (as a control
/// group's `made` refuses one).
pub(crate) fn one_name(name: &OsStr) -> Result<&OsStr, io::Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is no one name in a directory", name.display()),
        ));
    }
    Ok(name)
}

/// The name a file holds in `target`'s directory while it is moved there
/// ([`moved_across`]): [`MOVING_PREFIX`] and 16 hexadecimal digits of
/// FNV-1a's 64 bits of the target's name -- of one length whatever the
/// target's, so that a target name of the most bytes a name may have
/// (255) is moved as any other, and the same for the same target, so that
/// the next move to it takes away what an earlier one left.
fn moving_name(target: &OsStr) -> OsString {
    let hash = atomos_checksum::fnv::hash(target.as_bytes(), atomos_checksum::fnv::START);
    OsString::from(format!("{MOVING_PREFIX}{hash:016x}"))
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
    /// it. Synced, a replacement by itself.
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
        let name = one_name(name)?;
        let made = match attributes.permissions {
            // Its writer's alone until its commit gives it its mode.
            Permissions::Exactly(_) => 0o600,
            Permissions::Masked(mode) => mode,
        };
        let sync_named = (kernel.file_system)(directory.as_fd())? == MSDOS_SUPER_MAGIC;
        // The last call that may fail: a name of its own it makes is held
        // at once by what removes it (REQ-FILE-4).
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
            sync_named,
        })
    }

    /// The new content's file, open for reading and writing at its start.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// The new content put in place: given its owner and mode, synced,
    /// given the target's name, and the directory synced -- a batched
    /// one's as a synced one, a replacement by itself, where its batch was
    /// not synced ([`commit_in`](Self::commit_in)).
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
    /// on FUSE before its name and on FAT after it, and its directory left
    /// to its owner to sync after the batch: batched, one of the files of a
    /// [`Batch`].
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
        let name = one_name(name).map_err(Uncommitted::Failed)?;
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
                reason = "made here: the replacement's new file, made by this writer"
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
            Existing::Replaced => (self.kernel.renamed)(directory, &staged, directory, &target, 0)
                .map_err(Halt::Before),
            Existing::Refused => named_without_replacing(
                self.kernel,
                (directory, &staged),
                (directory, &target),
                false,
            ),
        };
        match placed {
            Ok(()) => {}
            Err(Halt::Before(errno)) => return Err(observer.refused(self, errno)),
            // The target's name given and its own kept: the content in
            // place, the directory not synced; its own name taken away by
            // the drop where it can be, as every other failure's is.
            Err(Halt::TwoNames(errno)) => {
                let source = io::Error::from(errno);
                return Err(io::Error::new(source.kind(), Unflushed { source }));
            }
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
        // On FAT the name's entry is given its clusters and length by the
        // file's own write-back: until then a cut power leaves the name on
        // an empty file, or on the clusters the replaced one gave back.
        // Named: a failed write-back is the new content in place, unsynced.
        if self.sync_named {
            (self.kernel.synced)(&self.file)
                .map_err(|source| io::Error::new(source.kind(), Unflushed { source }))?;
        }
        observer.before(Step::SyncDirectory, &mut self)?;
        if self.sync_directory {
            (self.kernel.synced)(&self.directory)
                .map_err(|source| io::Error::new(source.kind(), Unflushed { source }))?;
        }
        Ok(())
    }

    /// The unnamed file linked under `name`, through its descriptor's
    /// name in `/proc`: `AT_EMPTY_PATH` would ask a privilege of the
    /// writer.
    #[expect(
        clippy::disallowed_methods,
        reason = "the unnamed file given its name, which a name taken refuses (§5d rule 52)"
    )]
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
/// of [`Replacement::commit`]; the target as it was in each case but an
/// [`Unflushed`], which says the new content in place.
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

    /// The open `directory` itself: what [`directory_synced`] syncs of a
    /// writer that reaches its names from its directory's descriptor.
    #[must_use]
    pub fn directory(directory: BorrowedFd<'a>) -> Self {
        Self {
            at: At::Directory(directory),
            path: OsStr::new("."),
        }
    }
}

/// The directory `directory` names synced, `fsync(2)`: every name given,
/// moved or taken away in it is on the disk once this returns -- after a
/// [`moved`] or an [`exchanged`], which sync nothing, after a removal, and
/// after a [`Batch`]'s replacements are named (batched, one of the files
/// of a [`Batch`]).
/// The one way a program puts a directory's names on the disk (§5d rule
/// 52), from a path or from an open directory ([`Name::directory`]): the
/// directory opened for reading, which is all its sync asks, and never a
/// file that is not one.
///
/// # Errors
///
/// What the kernel answered: [`io::ErrorKind::NotADirectory`] where the
/// name holds no directory, [`Errno::IO`] where writing back failed.
pub fn directory_synced(directory: Name<'_>) -> Result<(), io::Error> {
    directory_synced_with(KERNEL, directory)
}

/// [`directory_synced`], the kernel asked as `kernel` does.
fn directory_synced_with(kernel: Kernel, directory: Name<'_>) -> Result<(), io::Error> {
    let opened = File::from(openat(
        directory.at,
        &c(directory.path)?,
        flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC),
        0,
    )?);
    (kernel.synced)(&opened)
}

/// What exists at `from` moved to `to` -- a laid tree into its name: over
/// what is at `to` where `existing` is [`Existing::Replaced`], as
/// `rename(2)` moves (a directory only over an empty one), and never over
/// anything where it
/// is [`Existing::Refused`], on a file system without `RENAME_NOREPLACE`
/// by the one fallback (the module's words). Not synced: a mover that
/// needs the name on the disk syncs its directories, and moves by
/// [`moved_durably`].
///
/// # Errors
///
/// What the kernel answered: [`io::ErrorKind::AlreadyExists`] where the
/// name is taken and nothing may be replaced, `from` and `to` as they
/// were; where the fallback has given `to` and cannot take `from` away,
/// what was moved under both names.
pub fn moved(from: Name<'_>, to: Name<'_>, existing: Existing) -> Result<(), io::Error> {
    moved_with(KERNEL, from, to, existing)
}

/// [`moved`] for a mover that needs the name on the disk and syncs its
/// directories after -- the ESP's, the trash's (a file put in a removable
/// disk's trash, and restored), and Files' (a person's rename, a move, a
/// copy's folder named): what was moved is synced under its new name
/// where it lies on FAT (`MSDOS_SUPER_MAGIC`), whose new entry's size and
/// first cluster are written with it. Nothing more elsewhere.
///
/// # Errors
///
/// Those of [`moved`]; an [`Unflushed`] where, on FAT, what was moved has
/// its name but could not be synced under it.
pub fn moved_durably(from: Name<'_>, to: Name<'_>, existing: Existing) -> Result<(), io::Error> {
    moved_durably_with(KERNEL, from, to, existing)
}

/// The names of `one` and `other` swapped in one step, `RENAME_EXCHANGE`:
/// what was at `one` is at `other` and the other way round -- a file, a
/// link or a directory, whatever each is -- and at no moment is either
/// name without one of the two: how one thing takes another's place where
/// something else may write that place meanwhile, which a removal and a
/// new name after it would leave empty between them. Both names must hold
/// something; neither is replaced. Not synced, as [`moved`]. A file
/// system that cannot exchange is answered by no other way: none gives
/// both names at once.
///
/// # Errors
///
/// What the kernel answered, both names left as they were:
/// [`io::ErrorKind::NotFound`] where either holds nothing,
/// [`io::ErrorKind::CrossesDevices`] where the two are on different file
/// systems, which no rename joins, [`io::ErrorKind::InvalidInput`] where
/// the file system cannot exchange.
pub fn exchanged(one: Name<'_>, other: Name<'_>) -> Result<(), io::Error> {
    exchanged_with(KERNEL, one, other)
}

/// [`exchanged`], the kernel asked as `kernel` does.
fn exchanged_with(kernel: Kernel, one: Name<'_>, other: Name<'_>) -> Result<(), io::Error> {
    let (first, second) = (c(one.path)?, c(other.path)?);
    (kernel.renamed)(one.at, &first, other.at, &second, libc::RENAME_EXCHANGE)
        .map_err(io::Error::from)
}

/// What exists at `from` -- a file or a link, never a directory -- moved to
/// `to` in another directory of the same file system, over what is there,
/// by no rename from one directory into another: linked into `to`'s
/// directory under a name of [`MOVING_PREFIX`]'s of one length, from a hash
/// of `to`'s (`moving_name`), renamed within that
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
/// `to` as they were in each case; where `from` cannot be taken away
/// after the rename, what was moved under both names.
pub fn moved_across(from: &Path, to: &Path) -> Result<(), io::Error> {
    moved_across_with(KERNEL, from, to)
}

/// [`moved_across`], the kernel asked as `kernel` does.
#[expect(
    clippy::disallowed_methods,
    reason = "what exists given a second name in the target's directory, to be renamed over the target within it, by no rename across directories (measurement 0476; §5d rule 52)"
)]
fn moved_across_with(kernel: Kernel, from: &Path, to: &Path) -> Result<(), io::Error> {
    let moving = moving_name(to.file_name().unwrap_or_default());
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
                .map_err(Halt::errno)
        }
    }?;
    moved_on_fat(to.at, &target)
}

/// [`moved_durably`], the kernel asked as `kernel` does.
fn moved_durably_with(
    kernel: Kernel,
    from: Name<'_>,
    to: Name<'_>,
    existing: Existing,
) -> Result<(), io::Error> {
    moved_with(kernel, from, to, existing)?;
    let target = c(to.path)?;
    whole_on_fat(kernel, to.at, &target)
        .map_err(|source| io::Error::new(source.kind(), Unflushed { source }))
}

/// What a move gave the name `path` in `at`, synced under it where it lies
/// on FAT ([`MSDOS_SUPER_MAGIC`]): its new entry written whole, so that the
/// sync of its directory its mover makes holds it. Nothing elsewhere.
fn whole_on_fat(kernel: Kernel, at: At<'_>, path: &CStr) -> Result<(), io::Error> {
    let placed = openat(
        at,
        path,
        flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC),
        0,
    )?;
    if (kernel.file_system)(placed.as_fd())? != MSDOS_SUPER_MAGIC {
        return Ok(());
    }
    // FAT holds no links and no FIFOs: what is there opens to be read, a
    // file or a directory.
    let opened = File::from(openat(
        at,
        path,
        flags(libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC),
        0,
    )?);
    (kernel.synced)(&opened)?;
    synced_on_fat(&opened)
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the unnamed file given its name, which a name taken refuses (§5d rule 52)"
    )]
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

/// Where giving a name without replacing stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Halt {
    /// Before the name was given: what the kernel answered, both names as
    /// they were.
    Before(Errno),
    /// After the one fallback gave it by `linkat(2)`: what taking the old
    /// name away answered, both names on the one file.
    TwoNames(Errno),
}

impl Halt {
    /// What the kernel answered, wherever it stopped.
    const fn errno(self) -> Errno {
        match self {
            Self::Before(errno) | Self::TwoNames(errno) => errno,
        }
    }
}

/// `from` given the name `to`, never over anything: `RENAME_NOREPLACE`,
/// or, where the file system refuses the flag, the one fallback -- a
/// directory by `mkdirat(2)` and `rename(2)` over the empty one made,
/// anything else by `linkat(2)` and its old name taken away.
#[expect(
    clippy::disallowed_methods,
    reason = "the one fallback's second name, which a name taken in between refuses (§5d rule 52)"
)]
fn named_without_replacing(
    kernel: Kernel,
    (from_at, from): (At<'_>, &CStr),
    (to_at, to): (At<'_>, &CStr),
    directory: bool,
) -> Result<(), Halt> {
    match (kernel.renamed)(from_at, from, to_at, to, libc::RENAME_NOREPLACE) {
        // A file system that knows no such rename (NFS, 9p, FUSE).
        Err(Errno::INVAL) if directory => {
            // A name taken in between refuses the directory; what is put
            // into it, or in its place, meanwhile fails the rename.
            mkdirat(to_at, to, 0o700).map_err(Halt::Before)?;
            (kernel.renamed)(from_at, from, to_at, to, 0)
                .inspect_err(|_| {
                    let _ = unlinkat(to_at, to, flags(libc::AT_REMOVEDIR));
                })
                // The one made, filled meanwhile, is a name taken: said as
                // `RENAME_NOREPLACE` says it, whatever the file system
                // answers -- rename(2) onto a directory that is not empty
                // fails with [EEXIST] or [ENOTEMPTY], POSIX allowing either,
                // read as `Errno::is_directory_not_empty` reads them.
                .map_err(|error| {
                    Halt::Before(if error.is_directory_not_empty() {
                        Errno::EXIST
                    } else {
                        error
                    })
                })
        }
        Err(Errno::INVAL) => {
            // A name taken in between refuses the second name.
            linkat(from_at, from, to_at, to, 0).map_err(Halt::Before)?;
            (kernel.unlinked)(from_at, from, 0).map_err(Halt::TwoNames)
        }
        renamed => renamed.map_err(Halt::Before),
    }
}

/// Entries written under names of their own, given their names together:
/// one `syncfs(2)` of each file system they are on puts their data on the
/// disk before the first is named (their durability batched), where an
/// `fsync(2)` each would wait for the disk once a file.
#[derive(Debug)]
pub struct Batch {
    /// What it asks of the kernel.
    kernel: Kernel,
    /// The file systems its entries were written on.
    devices: Vec<Device>,
    /// What its sync answered where it failed: final for the batch, as the
    /// kernel reports a write-back's error once and a later sync that
    /// answers none proves nothing of the data it lost.
    failed: Option<Errno>,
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
            failed: None,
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
    /// replacements are committed with. A sync that failed is final for
    /// the batch: every later call answers its error, and no proof is made
    /// for it -- `syncfs(2)` says a write-back's error once, so a second
    /// that answers none would name files whose data the cache dropped.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::IO`] where writing back failed,
    /// now or at an earlier call.
    pub fn synced(&mut self) -> Result<Synced<'_>, io::Error> {
        if let Some(errno) = self.failed {
            return Err(errno.into());
        }
        for device in &self.devices {
            if let Err(errno) = (self.kernel.synced_whole)(device.directory.as_fd()) {
                self.failed = Some(errno);
                return Err(errno.into());
            }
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
    let unnamed = if unnamed_refused() {
        Err(Errno::OPNOTSUPP)
    } else {
        (kernel.unnamed)(directory, mode)
    };
    match unnamed {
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

/// A step of a commit, in the order a commit makes them: each a point a
/// crash may stop it before (`injected::crash_before`, feature
/// `fault-injection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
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

impl Step {
    /// Every step, in the order a commit makes them.
    pub const ALL: [Self; 6] = [
        Self::Own,
        Self::Mode,
        Self::SyncFile,
        Self::Link,
        Self::Place,
        Self::SyncDirectory,
    ];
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
    fn before(&mut self, step: Step, replacement: &mut Replacement) -> Result<(), io::Error> {
        crashed(step, replacement)
    }
}

/// A commit that takes the replacement back where its name is taken.
#[derive(Default)]
struct Refusal {
    /// The replacement, where the name refused it.
    handed_back: Option<Box<Replacement>>,
}

impl Observer for Refusal {
    fn before(&mut self, step: Step, replacement: &mut Replacement) -> Result<(), io::Error> {
        crashed(step, replacement)
    }

    fn refused(&mut self, replacement: Replacement, errno: Errno) -> io::Error {
        if errno == Errno::EXIST {
            self.handed_back = Some(Box::new(replacement));
        }
        errno.into()
    }
}

/// The commit stopped before `step`, as a crash there stops it, where a
/// test of this thread asked for one ([`injected::crash_before`]): nothing
/// the commit would undo is undone, and a name of its own stays.
#[cfg(any(test, feature = "fault-injection"))]
fn crashed(step: Step, replacement: &mut Replacement) -> Result<(), io::Error> {
    if !injected::crashes_before(step) {
        return Ok(());
    }
    // A crash runs no destructor.
    replacement.staging = Staging::Settled;
    Err(io::Error::other(format!(
        "a crash injected before the step {step:?}"
    )))
}

/// Nothing stops a commit: no program's build has the feature
/// `fault-injection`.
#[cfg(not(any(test, feature = "fault-injection")))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the observer's answer, which a test's injected crash makes an error"
)]
const fn crashed(_: Step, _: &mut Replacement) -> Result<(), io::Error> {
    Ok(())
}

/// A sync counted where a test of this thread counts them
/// ([`injected::syncs_counted`]), and failed, `EIO`, where it asked
/// ([`injected::syncs_failing`]).
#[cfg(any(test, feature = "fault-injection"))]
fn counted() -> Result<(), Errno> {
    injected::count()
}

/// No sync is counted or failed: no program's build has the feature
/// `fault-injection`.
#[cfg(not(any(test, feature = "fault-injection")))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the seam's answer, which a test's injected failure makes an error"
)]
const fn counted() -> Result<(), Errno> {
    Ok(())
}

/// Whether a test of this thread asked for the staging of a file system
/// without unnamed files ([`injected::unnamed_files_refused`]), or for
/// FAT, which has none ([`injected::on_fat`]).
#[cfg(any(test, feature = "fault-injection"))]
fn unnamed_refused() -> bool {
    injected::refusing_unnamed_files() || injected::meeting_fat()
}

/// No unnamed file is refused: no program's build has the feature
/// `fault-injection`.
#[cfg(not(any(test, feature = "fault-injection")))]
const fn unnamed_refused() -> bool {
    false
}

/// Whether a test of this thread asked for FAT ([`injected::on_fat`]).
#[cfg(any(test, feature = "fault-injection"))]
fn on_fat() -> bool {
    injected::meeting_fat()
}

/// No file system is taken for FAT: no program's build has the feature
/// `fault-injection`.
#[cfg(not(any(test, feature = "fault-injection")))]
const fn on_fat() -> bool {
    false
}

/// What a move gave the name `path` in `at`, noted as a power cut on FAT
/// would empty it, where a test of this thread asked for FAT
/// ([`injected::on_fat`]): until it is synced under that name.
#[cfg(any(test, feature = "fault-injection"))]
fn moved_on_fat(at: At<'_>, path: &CStr) -> Result<(), io::Error> {
    if injected::meeting_fat() {
        injected::moved(identity(at, path)?);
    }
    Ok(())
}

/// Nothing is noted: no program's build has the feature `fault-injection`.
#[cfg(not(any(test, feature = "fault-injection")))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the move's answer, an error where a test's FAT notes the move"
)]
const fn moved_on_fat(_: At<'_>, _: &CStr) -> Result<(), io::Error> {
    Ok(())
}

/// What a move gave a name, `synced` under it on FAT: noted as kept by a
/// power cut, where a test of this thread asked for FAT
/// ([`injected::on_fat`]); refused as a disk pulled out answers, where it
/// asked for that ([`injected::syncs_on_fat_refused`]).
#[cfg(any(test, feature = "fault-injection"))]
fn synced_on_fat(synced: &File) -> Result<(), io::Error> {
    if injected::refusing_syncs_on_fat() {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    let status = synced.metadata()?;
    injected::synced((status.dev(), status.ino()));
    Ok(())
}

/// Nothing is noted: no program's build has the feature `fault-injection`.
#[cfg(not(any(test, feature = "fault-injection")))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the sync's answer, an error where a test's FAT notes or refuses the sync"
)]
const fn synced_on_fat(_: &File) -> Result<(), io::Error> {
    Ok(())
}

/// The device and the inode of what `path` in `at` names, never followed
/// through a link.
#[cfg(any(test, feature = "fault-injection"))]
fn identity(at: At<'_>, path: &CStr) -> Result<(u64, u64), io::Error> {
    let reached = File::from(openat(
        at,
        path,
        flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC),
        0,
    )?);
    let status = reached.metadata()?;
    Ok((status.dev(), status.ino()))
}

/// A program's own replacements crashed, as a power cut stops them,
/// staged as on a file system without unnamed files -- the ESP's FAT, NFS
/// -- and its moves and replacements made as on FAT, for its tests
/// (feature `fault-injection`): each asked of the calling thread, the one
/// a program's replacement is committed on, so that tests running beside
/// it on other threads are untouched.
///
/// A test asks for a crash before a [`Step`], runs the program's write --
/// which ends in the injected error, as the program would end where the
/// power went -- and then asks the program's next start what it reads.
/// On FAT it runs the program's move and asks whether a power cut then
/// keeps what was moved at its new name ([`kept_at_a_power_cut`]).
#[cfg(any(test, feature = "fault-injection"))]
pub mod injected {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::Step;

    thread_local! {
        /// The step a commit of this thread stops before, and how many
        /// commits that come to it pass it first.
        static CRASH: Cell<Option<(Step, usize)>> = const { Cell::new(None) };
        /// Whether this thread's replacements are staged under a name of
        /// their own.
        static UNNAMED_REFUSED: Cell<bool> = const { Cell::new(false) };
        /// The syncs this thread's replacements, batches and directory
        /// syncs made, where a test counts them.
        static SYNCS: Cell<Option<usize>> = const { Cell::new(None) };
        /// The syncs of this thread to pass before one fails, and how many
        /// fail then, where a test asked.
        static FAILING: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
        /// Whether this thread's moves and replacements meet FAT.
        static FAT: Cell<bool> = const { Cell::new(false) };
        /// Whether the sync under its new name of what this thread moved
        /// durably on FAT is refused.
        static SYNCS_REFUSED: Cell<bool> = const { Cell::new(false) };
        /// What this thread moved on FAT and has not synced under its new
        /// name since, each by its device and inode.
        static UNSYNCED: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    }

    /// Syncs of this thread failing, for as long as it is held.
    #[derive(Debug)]
    #[must_use = "dropped, the syncs succeed again"]
    pub struct Failing;

    impl Drop for Failing {
        fn drop(&mut self) {
            FAILING.set(None);
        }
    }

    /// After `passed` syncs of this thread's writes -- a replacement's, a
    /// batch's, a directory's -- the next `failing` answer `EIO` without
    /// syncing, as a write-back that failed answers, and those after them
    /// succeed: for as long as what this returns is held. How a writer's
    /// test reaches a failed sync, and holds the writer to it once it
    /// succeeds again.
    pub fn syncs_failing(passed: usize, failing: usize) -> Failing {
        FAILING.set(Some((passed, failing)));
        Failing
    }

    /// The syncs of this thread counted, for as long as it is held: each
    /// `fsync(2)` and `syncfs(2)` the module makes -- a replacement's, a
    /// batch's, a directory's -- what a writer's test holds its cost to.
    #[derive(Debug)]
    #[must_use = "dropped, the count ends"]
    pub struct Counted;

    impl Counted {
        /// The syncs counted since it was asked, or since
        /// [`taken`](Self::taken) last was.
        #[must_use]
        pub fn syncs(&self) -> usize {
            SYNCS.get().unwrap_or_default()
        }

        /// The syncs counted, and the count begun again from none.
        #[must_use]
        pub fn taken(&self) -> usize {
            SYNCS.replace(Some(0)).unwrap_or_default()
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            SYNCS.set(None);
        }
    }

    /// The syncs this thread's writes make counted from now, for as long as
    /// what this returns is held.
    pub fn syncs_counted() -> Counted {
        SYNCS.set(Some(0));
        Counted
    }

    /// One sync counted, where the thread counts; failed, where it asked.
    pub(super) fn count() -> Result<(), crate::Errno> {
        if let Some(syncs) = SYNCS.get() {
            SYNCS.set(Some(syncs + 1));
        }
        match FAILING.get() {
            Some((0, 0)) | None => Ok(()),
            Some((0, failing)) => {
                FAILING.set(Some((0, failing - 1)));
                Err(crate::Errno::IO)
            }
            Some((passed, failing)) => {
                FAILING.set(Some((passed - 1, failing)));
                Ok(())
            }
        }
    }

    /// What a test asked of its thread, for as long as it is held.
    ///
    /// A thread holds one of each kind at a time: a second crash asked while
    /// the first is held takes its place, and dropping either ends the
    /// crash the thread has, so a test asks one, commits, and drops it
    /// before it asks the next.
    #[derive(Debug)]
    #[must_use = "dropped, what was asked ends"]
    pub struct Injected {
        /// What was asked.
        asked: Asked,
    }

    /// What a test asked of its thread.
    #[derive(Debug, Clone, Copy)]
    enum Asked {
        /// A commit crashed before a step.
        Crash,
        /// Unnamed files refused.
        UnnamedRefused,
        /// FAT met.
        Fat,
        /// The syncs of a durable move on FAT refused.
        SyncsRefused,
    }

    impl Drop for Injected {
        fn drop(&mut self) {
            match self.asked {
                Asked::Crash => CRASH.set(None),
                Asked::UnnamedRefused => UNNAMED_REFUSED.set(false),
                Asked::Fat => {
                    FAT.set(false);
                    UNSYNCED.take();
                }
                Asked::SyncsRefused => SYNCS_REFUSED.set(false),
            }
        }
    }

    /// The next commit of this thread that comes to `step` stops before it,
    /// as a crash there would: the commit's error says so, nothing it would
    /// undo is undone, and the commits after it run whole.
    pub fn crash_before(step: Step) -> Injected {
        crash_after(step, 0)
    }

    /// The commit of this thread that comes to `step` after `passed` others
    /// came to it stops before it, as [`crash_before`] stops the first: a
    /// cut at the step of a later commit of one write -- the tiles of a
    /// batch, the head after them.
    pub fn crash_after(step: Step, passed: usize) -> Injected {
        CRASH.set(Some((step, passed)));
        Injected {
            asked: Asked::Crash,
        }
    }

    /// This thread's replacements staged under a name of their own, as on a
    /// file system without `O_TMPFILE`, for as long as what this returns is
    /// held.
    pub fn unnamed_files_refused() -> Injected {
        UNNAMED_REFUSED.set(true);
        Injected {
            asked: Asked::UnnamedRefused,
        }
    }

    /// This thread's moves and replacements made as on FAT, whatever file
    /// system they meet, for as long as what this returns is held: staged
    /// under a name of their own, as FAT has no unnamed files, and each
    /// move's new name kept by a power cut only once what was moved is
    /// synced under it, as FAT's rename leaves the new entry's first
    /// cluster and length to that write-back (the module's words).
    pub fn on_fat() -> Injected {
        FAT.set(true);
        UNSYNCED.take();
        Injected { asked: Asked::Fat }
    }

    /// Whether a power cut now leaves what `path` names -- never followed
    /// through a link -- its content at that name, as far as FAT's rename
    /// decides it ([`on_fat`]): not moved there by this thread since, or
    /// synced under the name after its move. That its directory's entry is
    /// on the disk is its mover's sync of the directory.
    ///
    /// # Errors
    ///
    /// What the system said of `path`.
    pub fn kept_at_a_power_cut(path: &Path) -> Result<bool, io::Error> {
        let status = std::fs::symlink_metadata(path)?;
        let moved = (status.dev(), status.ino());
        Ok(UNSYNCED.with_borrow(|unsynced| !unsynced.contains(&moved)))
    }

    /// The sync under its new name that a durable move of this thread makes
    /// on FAT ([`on_fat`]) refused, as a disk pulled out answers (`EIO`),
    /// for as long as what this returns is held: the move's name given, and
    /// the move answering an [`Unflushed`](super::Unflushed).
    pub fn syncs_on_fat_refused() -> Injected {
        SYNCS_REFUSED.set(true);
        Injected {
            asked: Asked::SyncsRefused,
        }
    }

    /// Whether the sync under its new name of what this thread moved
    /// durably on FAT is refused.
    pub(super) fn refusing_syncs_on_fat() -> bool {
        SYNCS_REFUSED.get()
    }

    /// Whether this thread's moves and replacements meet FAT.
    pub(super) fn meeting_fat() -> bool {
        FAT.get()
    }

    /// `identity` moved on FAT, its content at its new name only once it
    /// is synced there.
    pub(super) fn moved(identity: (u64, u64)) {
        UNSYNCED.with_borrow_mut(|unsynced| unsynced.push(identity));
    }

    /// `identity` synced under the name a move gave it.
    pub(super) fn synced(identity: (u64, u64)) {
        UNSYNCED.with_borrow_mut(|unsynced| unsynced.retain(|each| *each != identity));
    }

    /// Whether the commit stops before `step`: once, where it was asked.
    pub(super) fn crashes_before(step: Step) -> bool {
        match CRASH.get() {
            Some((asked, 0)) if asked == step => {
                CRASH.set(None);
                true
            }
            Some((asked, passed)) if asked == step => {
                CRASH.set(Some((asked, passed - 1)));
                false
            }
            _ => false,
        }
    }

    /// Whether this thread's replacements are staged under a name.
    pub(super) fn refusing_unnamed_files() -> bool {
        UNNAMED_REFUSED.get()
    }
}

#[cfg(test)]
mod tests;
