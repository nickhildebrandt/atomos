// SPDX-License-Identifier: GPL-3.0-or-later

//! The files and folders a person adds to an archive, gathered before
//! anything is written (upstream's `src/dlg-add.c` options and
//! `fr_archive_add_files`'s walk of `src/gio-utils.c`).
//!
//! A folder is walked whole, in the order of its names so that the same
//! folder makes the same archive, and walked by open folder, never by path
//! name: each thing is opened once, by `O_PATH | O_NOFOLLOW`, and what it
//! is -- its type, size, mode and time -- is read from that descriptor, a
//! folder's names from it too. What lies beneath a chosen folder is opened
//! from the folder's own descriptor name by name, following no link, by a
//! descent that keeps the folders on its way down ([`Descent`]), so that a
//! thing beside the last is opened by one `openat(2)` (measurement 0538): a
//! folder replaced by a symbolic link after its names were read is never
//! followed -- it is refused, or, where the descent holds it already,
//! walked on as the folder it holds (the porting specification's Add, 3.3).
//! A symbolic link is stored as one, never followed -- upstream's add
//! dialog offered "Follow symbolic links", the port does not -- and a file
//! is read later only as it was reached, from the chosen folder through no
//! link -- by a descent again, held from one file to the next (`Opener`) --
//! and only where it is still the very file gathered: its device and inode,
//! and its size. A device, a pipe or a socket is never read -- reading a
//! pipe would wait for ever, opening a tape rewinds it -- and is left out
//! and said ([`Gathered::skipped`]). What is left out counts against the
//! limit of entries as what is added does, and a folder's names are read no
//! further than the entries left.
//!
//! The folders of a person's choice above it are theirs to have reached
//! through links: the chosen path itself is opened by its name, its last
//! component never followed.

use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use atomos_archive::name::Name;
use atomos_syscall::fs::{Descent, Dir, FileType, Mode, OFlags};

use crate::control::{Control, Limits};
use crate::error::Error;

/// How a thing is opened to be looked at: for nothing but naming it, so
/// that no device is opened and no pipe waited on, and a symbolic link as
/// the link it is.
const LOOKED_AT: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW);

/// How a file gathered is opened to be read: never through a link at its
/// end, and without waiting on a pipe put in its place.
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

/// What an addition is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AdditionKind {
    /// A regular file of the size said.
    File {
        /// Its size, which it must still have when it is read.
        size: u64,
    },
    /// A folder.
    Folder,
    /// A symbolic link to the target said.
    Link(Vec<u8>),
}

/// One file, folder or link to add, and the name it gets in the archive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Addition {
    /// The path the person chose, which it is or lies beneath.
    pub chosen: PathBuf,
    /// Its path beneath `chosen`; empty where it is the chosen thing.
    pub beneath: PathBuf,
    /// Its name in the archive.
    pub path: Name,
    /// What it is.
    pub kind: AdditionKind,
    /// Its permission bits.
    pub mode: u32,
    /// When it was modified, in seconds since the epoch.
    pub modified: i64,
    /// Its device and inode: what the archive itself is told apart by, and
    /// what a file read later must still be.
    pub identity: (u64, u64),
}

impl Addition {
    /// Where it is: `beneath` in `chosen`.
    #[must_use]
    pub fn source(&self) -> PathBuf {
        if self.beneath.as_os_str().is_empty() {
            self.chosen.clone()
        } else {
            self.chosen.join(&self.beneath)
        }
    }

    /// The file it is, opened to be read as the walk reached it: the chosen
    /// path by its name, its last component never followed, and what lies
    /// beneath it from it, through no symbolic link -- so that a folder on
    /// its way replaced by a link since it was gathered opens nothing. The
    /// folders on its way are those `opener` holds from the addition read
    /// before it, where they are on its way too.
    ///
    /// # Errors
    ///
    /// [`Error::Changed`] where a folder on its way is a link now, and
    /// [`Error::Source`] where it cannot be opened.
    pub(crate) fn opened(&self, opener: &mut Opener) -> Result<OwnedFd, Error> {
        let source = self.source();
        if self.beneath.as_os_str().is_empty() {
            return atomos_syscall::fs::open(&self.chosen, READ, Mode::empty())
                .map_err(refused(&source));
        }
        let (chosen, mut descent) = match opener.held.take() {
            Some((chosen, descent)) if chosen == self.chosen => (chosen, descent),
            _ => (
                self.chosen.clone(),
                Descent::new(
                    atomos_syscall::fs::open(&self.chosen, LOOKED_AT, Mode::empty())
                        .map_err(refused(&source))?,
                ),
            ),
        };
        let file = descent.opened(self.beneath.as_os_str().as_bytes(), READ, Mode::empty());
        opener.held = Some((chosen, descent));
        file.map_err(|errno| beneath_failed(&source, errno))
    }
}

/// The folders the files of an archive's additions are read from, held
/// from one addition to the next: the chosen path's folder, opened once by
/// its name, and the folders beneath it on the way to the file read last
/// ([`Descent`]), so that a file beside or below it is opened from them,
/// never walked to again from the chosen folder. What it opens from the
/// folders it holds is told by its device and inode
/// (`writing::source_file`): a folder renamed since it was held is read on
/// where it went, the very files the person chose.
#[derive(Debug, Default)]
pub(crate) struct Opener {
    /// The chosen path and the descent beneath its folder.
    held: Option<(PathBuf, Descent<OwnedFd>)>,
}

/// A thing left out: a device, a pipe or a socket, which no archive is made
/// of.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Skipped {
    /// Where it is.
    pub source: PathBuf,
    /// What it is.
    pub kind: Special,
}

/// What a thing left out is: a special file, as POSIX calls a file that is
/// neither regular, a folder nor a symbolic link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Special {
    /// A named pipe, a FIFO.
    NamedPipe,
    /// A socket.
    Socket,
    /// A character device.
    CharacterDevice,
    /// A block device.
    BlockDevice,
    /// A type no Linux file system gives a file, which `st_mode` may still
    /// say.
    Unknown,
}

impl Special {
    /// The special file of `kind`; nothing for a regular file, a folder or
    /// a symbolic link.
    #[must_use]
    pub const fn of(kind: FileType) -> Option<Self> {
        match kind {
            FileType::RegularFile | FileType::Directory | FileType::Symlink => None,
            FileType::Fifo => Some(Self::NamedPipe),
            FileType::Socket => Some(Self::Socket),
            FileType::CharacterDevice => Some(Self::CharacterDevice),
            FileType::BlockDevice => Some(Self::BlockDevice),
            FileType::Unknown => Some(Self::Unknown),
        }
    }
}

/// What a person's choice holds: what is added, and what is left out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gathered {
    /// What is added, each folder before what it holds.
    pub additions: Vec<Addition>,
    /// What is left out, in the order met.
    pub skipped: Vec<Skipped>,
}

/// Everything `paths` hold, each named under `into` in the archive.
///
/// # Errors
///
/// [`Error::Source`] where one cannot be read, [`Error::Changed`] where a
/// folder beneath a chosen one was replaced by a symbolic link while it was
/// walked, [`Error::TooManyEntries`] where what is added and what is left
/// out together pass the limit, [`Error::InvalidName`] for a name the archive cannot
/// hold, too long or too deep for `limits` among them, and
/// [`Error::Cancelled`] where `control` was cancelled.
pub fn gathered(
    paths: &[PathBuf],
    into: &Name,
    limits: &Limits,
    control: &Control,
) -> Result<Gathered, Error> {
    let mut gathered = Gathered::default();
    for path in paths {
        let met = gathered.additions.len() + gathered.skipped.len();
        let left = limits.entries.saturating_sub(met);
        for found in Walk::new(path, into, limits, left)? {
            control.checked()?;
            match found? {
                Found::Added(addition) => gathered.additions.push(addition),
                Found::Skipped(skipped) => gathered.skipped.push(skipped),
            }
        }
    }
    Ok(gathered)
}

/// What the walk met: a thing to add, or one left out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Found {
    /// A thing to add.
    Added(Addition),
    /// A thing left out.
    Skipped(Skipped),
}

/// A thing the walk has yet to open: its path beneath the chosen one, and
/// its name in the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    /// Its path beneath the chosen one, the chosen one itself where empty.
    beneath: Vec<u8>,
    /// Its name in the archive.
    path: Name,
}

/// The walk of one chosen path, depth first, in the order of each folder's
/// names: each step opens one thing and says what it is. It ends after the
/// first error.
#[derive(Debug)]
struct Walk<'a> {
    /// The chosen path, as the person gave it.
    chosen: PathBuf,
    /// The descent beneath the chosen thing, which is opened by its name,
    /// never followed: what is beneath it is opened from it, or from a
    /// folder the descent keeps on the way.
    descent: Descent<OwnedFd>,
    /// What is yet to be opened, the next last.
    pending: Vec<Pending>,
    /// How many more things the walk may meet: the limit of entries, less
    /// what was met before it and what it has met or put on its way.
    left: usize,
    /// The limits of a name and of the entries.
    limits: &'a Limits,
}

impl<'a> Walk<'a> {
    /// The walk of `chosen`, named under `into` in the archive, which may
    /// meet `left` things, the chosen one among them.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] where `chosen` names nothing an archive can
    /// hold -- `/` --, [`Error::TooManyEntries`] where no thing is left to
    /// meet, and [`Error::Source`] where it cannot be opened.
    fn new(chosen: &Path, into: &Name, limits: &'a Limits, left: usize) -> Result<Self, Error> {
        let left = left.checked_sub(1).ok_or(Error::TooManyEntries {
            limit: limits.entries,
        })?;
        // Its components alone: a slash at its end would have the kernel
        // follow a link it names (path_resolution(7)).
        let chosen: PathBuf = chosen.components().collect();
        let name = chosen.file_name().map_or_default(OsStrExt::as_bytes);
        let path = named(into, name)?;
        let opened = atomos_syscall::fs::open(&chosen, LOOKED_AT, Mode::empty())
            .map_err(refused(&chosen))?;
        Ok(Self {
            chosen,
            descent: Descent::new(opened),
            pending: vec![Pending {
                beneath: Vec::new(),
                path,
            }],
            left,
            limits,
        })
    }

    /// What `pending` is: opened, looked at through its descriptor, and,
    /// for a folder, its names read from that descriptor and put on the
    /// walk.
    fn step(&mut self, pending: Pending) -> Result<Found, Error> {
        // The chosen thing is where the person said, never with a slash
        // joined on, which a file is not opened by.
        let source = if pending.beneath.is_empty() {
            self.chosen.clone()
        } else {
            self.chosen
                .join(std::ffi::OsStr::from_bytes(&pending.beneath))
        };
        let fits = |refusal| Error::InvalidName {
            name: pending.path.to_string(),
            refusal,
        };
        pending.path.within(self.limits.names).map_err(fits)?;
        let beneath = if pending.beneath.is_empty() {
            None
        } else {
            Some(
                self.descent
                    .opened(&pending.beneath, LOOKED_AT, Mode::empty())
                    .map_err(|errno| beneath_failed(&source, errno))?,
            )
        };
        let opened = beneath
            .as_ref()
            .map_or_else(|| self.descent.directory(), AsFd::as_fd);
        let status = atomos_syscall::fs::fstat(opened).map_err(refused(&source))?;
        let kind = FileType::from_raw_mode(status.st_mode);
        if let Some(special) = Special::of(kind) {
            return Ok(Found::Skipped(Skipped {
                source,
                kind: special,
            }));
        }
        let kind = match kind {
            FileType::Directory => {
                let found = inside(opened, &pending, &source, self.left, self.limits.entries)?;
                self.left -= found.len();
                self.pending.extend(found);
                AdditionKind::Folder
            }
            // The link the descriptor is, read by an empty name.
            FileType::Symlink => AdditionKind::Link(
                atomos_syscall::fs::readlinkat(opened, c"")
                    .map_err(refused(&source))?
                    .into_os_string()
                    .into_vec(),
            ),
            // A regular file: every other type is special, and left above.
            _ => AdditionKind::File {
                size: u64::try_from(status.st_size).unwrap_or(0),
            },
        };
        Ok(Found::Added(Addition {
            chosen: self.chosen.clone(),
            beneath: PathBuf::from(OsString::from_vec(pending.beneath)),
            path: pending.path,
            kind,
            mode: status.st_mode & 0o7777,
            modified: status.st_mtime,
            identity: (status.st_dev, status.st_ino),
        }))
    }
}

impl Iterator for Walk<'_> {
    type Item = Result<Found, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let pending = self.pending.pop()?;
        let found = self.step(pending);
        if found.is_err() {
            // Nothing is walked past an error.
            self.pending.clear();
        }
        Some(found)
    }
}

/// The things in the folder `opened` -- `pending`, at `source` -- to be
/// walked, in the order of their names, the first last: the walk takes
/// the last first. No more than `left` names are read.
///
/// # Errors
///
/// [`Error::Source`] where the folder's names cannot be read,
/// [`Error::TooManyEntries`] of `limit` where it holds more than `left`, and
/// [`Error::InvalidName`] for a name the archive cannot hold.
fn inside(
    opened: BorrowedFd<'_>,
    pending: &Pending,
    source: &Path,
    left: usize,
    limit: usize,
) -> Result<Vec<Pending>, Error> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for entry in Dir::read_from(opened).map_err(refused(source))? {
        let entry = entry.map_err(|error| unreadable(source, error.into()))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            if names.len() == left {
                return Err(Error::TooManyEntries { limit });
            }
            names.push(name.to_vec());
        }
    }
    names.sort_unstable_by(|one, other| other.cmp(one));
    names
        .into_iter()
        .map(|name| {
            let path = named(&pending.path, &name)?;
            let mut beneath = pending.beneath.clone();
            if !beneath.is_empty() {
                beneath.push(b'/');
            }
            beneath.extend_from_slice(&name);
            Ok(Pending { beneath, path })
        })
        .collect()
}

/// The path of `name` in `folder` of the archive.
fn named(folder: &Name, name: &[u8]) -> Result<Name, Error> {
    folder.child(name).map_err(|refusal| Error::InvalidName {
        name: String::from_utf8_lossy(name).into_owned(),
        refusal,
    })
}

/// The error of `source`, beneath a chosen folder, which `errno` kept from
/// being opened: a symbolic link on its way -- `ENOTDIR` where a folder was
/// asked for, `ELOOP` at its end -- or anything but a folder where each was
/// read as one, is a folder replaced since -- the file the person chose
/// changed --; anything else is the system's reason it could not be read.
fn beneath_failed(source: &Path, errno: atomos_syscall_process::Errno) -> Error {
    if matches!(
        errno,
        atomos_syscall_process::Errno::LOOP | atomos_syscall_process::Errno::NOTDIR
    ) {
        return Error::Changed {
            path: source.to_owned(),
        };
    }
    unreadable(source, errno.into())
}

/// The error of `source` for the `errno` the system answered on it: the
/// one way the walk says a thing unreadable, whichever call was refused.
fn refused(source: &Path) -> impl Fn(atomos_syscall_process::Errno) -> Error + '_ {
    move |errno| unreadable(source, errno.into())
}

/// The error of `source`, which could not be read for `error`.
fn unreadable(source: &Path, error: std::io::Error) -> Error {
    Error::Source {
        path: source.to_owned(),
        source: error,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use atomos_archive::name::{Bounds, Name, Refusal};
    use atomos_syscall::fs::{CWD, FileType, Mode};

    use super::{AdditionKind, Found, Gathered, Opener, Skipped, Special, Walk, gathered};
    use crate::control::{Control, Limits};
    use crate::error::Error;

    /// A directory of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// What `result` holds; the test fails with the error said whole.
    fn held<T>(result: Result<T, impl std::error::Error>) -> T {
        result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// `from` moved to `to` by the one move (§5d rule 52), nothing there
    /// before.
    fn moved_away(from: &Path, to: &Path) -> std::io::Result<()> {
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(from),
            atomos_syscall_process::replacement::Name::path(to),
            atomos_syscall_process::replacement::Existing::Refused,
        )
    }

    /// The folders and files `names` name under `root`, a name ending in
    /// `/` a folder; each file holds its own name.
    fn lay_out(root: &Path, names: &[&str]) {
        for name in names {
            let path = root.join(name);
            if name.ends_with('/') {
                held(fs::create_dir_all(&path));
            } else {
                held(fs::write(&path, name));
            }
        }
    }

    /// The names in the archive of what `found` adds, and of what it skips.
    fn names(found: &Gathered) -> (Vec<String>, Vec<PathBuf>) {
        (
            found
                .additions
                .iter()
                .map(|addition| addition.path.to_string())
                .collect(),
            found
                .skipped
                .iter()
                .map(|skipped| skipped.source.clone())
                .collect(),
        )
    }

    /// Requirement: a folder chosen is added whole, each folder before what
    /// it holds, in the order of its names (technique: example; oracle: the
    /// module's documentation).
    #[test]
    fn a_folder_is_gathered_whole_in_the_order_of_its_names() {
        let root = scratch();
        lay_out(root.path(), &["top/", "top/b.txt", "top/a/", "top/a/c.txt"]);
        let found = held(gathered(
            &[root.path().join("top")],
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        ));
        assert_eq!(
            names(&found),
            (
                vec![
                    "top".to_owned(),
                    "top/a".to_owned(),
                    "top/a/c.txt".to_owned(),
                    "top/b.txt".to_owned()
                ],
                Vec::new()
            )
        );
        let file = &found.additions[2];
        let status = held(fs::symlink_metadata(root.path().join("top/a/c.txt")));
        assert_eq!(file.kind, AdditionKind::File { size: 11 });
        assert_eq!(file.source(), root.path().join("top/a/c.txt"));
        assert_eq!(
            (file.chosen.clone(), file.beneath.clone()),
            (root.path().join("top"), PathBuf::from("a/c.txt"))
        );
        assert_eq!(
            file.identity,
            (
                std::os::unix::fs::MetadataExt::dev(&status),
                std::os::unix::fs::MetadataExt::ino(&status)
            )
        );
    }

    /// Requirement: a file chosen is added under its own name, from its own
    /// path, and read later from there (technique: example; oracle: the
    /// path the person gave).
    #[test]
    fn a_chosen_file_is_its_own_source() {
        let root = scratch();
        lay_out(root.path(), &["one.txt"]);
        let chosen = root.path().join("one.txt");
        let found = held(gathered(
            std::slice::from_ref(&chosen),
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        ));
        assert_eq!(found.additions.len(), 1);
        assert_eq!(found.additions[0].source(), chosen);
        assert_eq!(found.additions[0].beneath, PathBuf::new());
        assert_eq!(found.additions[0].path.to_string(), "one.txt");
        assert_eq!(found.additions[0].kind, AdditionKind::File { size: 7 });
    }

    /// Requirement: a symbolic link is stored as the link it is and never
    /// followed, the chosen one and one inside a folder alike (technique:
    /// partition by type; oracle: the module's documentation).
    #[test]
    fn a_link_is_stored_as_one_and_never_followed() {
        let root = scratch();
        lay_out(root.path(), &["elsewhere/", "elsewhere/secret", "top/"]);
        let target = root.path().join("elsewhere");
        held(std::os::unix::fs::symlink(
            &target,
            root.path().join("top/link"),
        ));
        held(std::os::unix::fs::symlink(
            &target,
            root.path().join("chosen"),
        ));
        // Given with a slash at its end, as a command line may give it, the
        // link is still not followed.
        let slashed = PathBuf::from(format!("{}/", root.path().join("chosen").display()));
        let found = held(gathered(
            &[root.path().join("top"), slashed],
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        ));
        let link = AdditionKind::Link(target.as_os_str().as_bytes().to_vec());
        assert_eq!(
            found
                .additions
                .iter()
                .map(|addition| (addition.path.to_string(), addition.kind.clone()))
                .collect::<Vec<_>>(),
            [
                ("top".to_owned(), AdditionKind::Folder),
                ("top/link".to_owned(), link.clone()),
                ("chosen".to_owned(), link),
            ]
        );
    }

    /// Requirement: a folder replaced by a symbolic link after its names
    /// were read is refused as changed, not followed (technique: state
    /// transition, the swap made between two steps of the walk; oracle:
    /// open(2)'s `O_NOFOLLOW | O_DIRECTORY`, which refuses the link with
    /// `ENOTDIR`).
    #[test]
    fn a_folder_swapped_for_a_link_between_two_reads_is_refused() {
        let root = scratch();
        lay_out(
            root.path(),
            &[
                "top/",
                "top/inner/",
                "top/inner/mine",
                "elsewhere/",
                "elsewhere/mine",
            ],
        );
        let limits = Limits::default();
        let mut walk = held(Walk::new(
            &root.path().join("top"),
            &Name::root(),
            &limits,
            limits.entries,
        ));
        let mut step = || {
            walk.next()
                .unwrap_or_else(|| panic!("the walk ended early"))
        };
        assert!(matches!(step(), Ok(Found::Added(addition)) if addition.path.to_string() == "top"));
        assert!(
            matches!(step(), Ok(Found::Added(addition)) if addition.path.to_string() == "top/inner")
        );
        // The names of `inner` are read; it is replaced now by a link to a
        // folder of the same names.
        held(atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&root.path().join("top/inner")),
            atomos_syscall_process::replacement::Name::path(&root.path().join("moved")),
            atomos_syscall_process::replacement::Existing::Refused,
        ));
        held(std::os::unix::fs::symlink(
            root.path().join("elsewhere"),
            root.path().join("top/inner"),
        ));
        match step() {
            Err(Error::Changed { path }) => {
                assert_eq!(path, root.path().join("top/inner/mine"));
            }
            other => panic!("not refused: {other:?}"),
        }
        assert!(walk.next().is_none(), "nothing walked past the error");
    }

    /// Requirement: a file removed after its folder's names were read is
    /// said by the system's reason, as a source that cannot be read, and
    /// the walk ends there (technique: state transition, the removal made
    /// between two steps of the walk; oracle: open(2), which answers
    /// `ENOENT` for a name that is gone).
    #[test]
    fn a_file_removed_between_two_reads_is_said_unreadable() {
        let root = scratch();
        lay_out(root.path(), &["top/", "top/gone"]);
        let limits = Limits::default();
        let mut walk = held(Walk::new(
            &root.path().join("top"),
            &Name::root(),
            &limits,
            limits.entries,
        ));
        assert!(matches!(
            walk.next(),
            Some(Ok(Found::Added(addition))) if addition.path.to_string() == "top"
        ));
        held(fs::remove_file(root.path().join("top/gone")));
        match walk.next() {
            Some(Err(Error::Source { path, source })) => {
                assert_eq!(path, root.path().join("top/gone"));
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("not said: {other:?}"),
        }
        assert!(walk.next().is_none(), "nothing walked past the error");
    }

    /// Requirement: a pipe and a device are left out and said, never opened
    /// (technique: partition by type; oracle: the module's documentation).
    /// A pipe opened for reading would wait for its writer: the test would
    /// not end.
    #[test]
    fn a_pipe_and_a_device_are_skipped_and_said() {
        let root = scratch();
        lay_out(root.path(), &["top/", "top/file"]);
        let pipe = root.path().join("top/pipe");
        held(atomos_syscall::fs::mknodat(
            CWD,
            &pipe,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        ));
        let device = PathBuf::from("/dev/null");
        let found = held(gathered(
            &[root.path().join("top"), device.clone()],
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        ));
        assert_eq!(names(&found).0, ["top".to_owned(), "top/file".to_owned()]);
        assert_eq!(
            found.skipped,
            [
                Skipped {
                    source: pipe,
                    kind: Special::NamedPipe
                },
                Skipped {
                    source: device,
                    kind: Special::CharacterDevice
                },
            ]
        );
    }

    /// Requirement: the limits of a name and of the entries hold at their
    /// bounds -- at the bound gathered, one past it refused with its own
    /// cause (technique: boundary values; oracle: [`Limits`]' fields).
    #[test]
    fn the_limits_hold_at_their_bounds() {
        let root = scratch();
        lay_out(root.path(), &["a/", "a/b/", "a/b/c"]);
        let chosen = [root.path().join("a")];
        let with = |limits: Limits| {
            gathered(&chosen, &Name::root(), &limits, &Control::new())
                .map(|found| found.additions.len())
        };
        let at = Limits {
            entries: 3,
            names: Bounds {
                bytes: "a/b/c".len(),
                depth: 3,
            },
            ..Limits::default()
        };
        assert_eq!(held(with(at)), 3);
        let refused = |limits| match with(limits) {
            Err(Error::InvalidName { name, refusal }) => Ok((name, refusal)),
            Err(Error::TooManyEntries { limit }) => Err(limit),
            other => panic!("not refused: {other:?}"),
        };
        assert_eq!(
            refused(Limits {
                names: Bounds {
                    depth: 2,
                    ..at.names
                },
                ..at
            }),
            Ok(("a/b/c".to_owned(), Refusal::TooDeep))
        );
        assert_eq!(
            refused(Limits {
                names: Bounds {
                    bytes: 4,
                    ..at.names
                },
                ..at
            }),
            Ok(("a/b/c".to_owned(), Refusal::TooLong))
        );
        assert_eq!(refused(Limits { entries: 2, ..at }), Err(2));
    }

    /// Requirement: what is left out counts against the limit of entries as
    /// what is added does, in a folder and across the chosen paths, so that
    /// a folder of pipes ends the walk at the bound (technique: boundary
    /// values -- at the bound gathered, one past it refused; oracle:
    /// [`Limits::entries`]).
    #[test]
    fn what_is_left_out_counts_against_the_limit_of_entries() {
        let root = scratch();
        lay_out(root.path(), &["top/"]);
        let pipes = ["top/one", "top/two"].map(|name| root.path().join(name));
        for pipe in &pipes {
            held(atomos_syscall::fs::mknodat(
                CWD,
                pipe,
                FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            ));
        }
        let with = |chosen: &[PathBuf], entries| {
            gathered(
                chosen,
                &Name::root(),
                &Limits {
                    entries,
                    ..Limits::default()
                },
                &Control::new(),
            )
        };
        // The folder and its two pipes are three entries met.
        let top = [root.path().join("top")];
        let found = held(with(&top, 3));
        assert_eq!(names(&found), (vec!["top".to_owned()], pipes.to_vec()));
        assert!(
            matches!(with(&top, 2), Err(Error::TooManyEntries { limit: 2 })),
            "the folder's names are read no further than the entries left"
        );
        // A pipe chosen after the folder is the fourth.
        let both = [root.path().join("top"), pipes[0].clone()];
        assert_eq!(held(with(&both, 4)).skipped.len(), 3);
        assert!(matches!(
            with(&both, 3),
            Err(Error::TooManyEntries { limit: 3 })
        ));
    }

    /// Requirement: what cannot be named or opened is said with its path,
    /// and a cancelled walk ends (technique: error guessing; oracle: the
    /// errors' documentation).
    #[test]
    fn what_cannot_be_named_or_opened_is_said_and_a_cancel_ends_the_walk() {
        let root = scratch();
        lay_out(root.path(), &["top/"]);
        let found = gathered(
            &[PathBuf::from("/")],
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        );
        assert!(
            matches!(
                found,
                Err(Error::InvalidName {
                    refusal: Refusal::Empty,
                    ..
                })
            ),
            "{found:?}"
        );
        let gone = root.path().join("gone");
        match gathered(
            std::slice::from_ref(&gone),
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        ) {
            Err(Error::Source { path, source }) => {
                assert_eq!(path, gone);
                assert_eq!(source.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("not said: {other:?}"),
        }
        let control = Control::new();
        control.cancel();
        let stopped = gathered(
            &[root.path().join("top")],
            &Name::root(),
            &Limits::default(),
            &control,
        );
        assert!(matches!(stopped, Err(Error::Cancelled)), "{stopped:?}");
    }

    /// Requirement: every type `st_mode` can say is either walked or a
    /// special file left out (technique: equivalence partition, every
    /// class; oracle: POSIX's file types).
    #[test]
    fn every_type_but_a_file_a_folder_and_a_link_is_special() {
        assert_eq!(
            [
                FileType::RegularFile,
                FileType::Directory,
                FileType::Symlink,
                FileType::Fifo,
                FileType::Socket,
                FileType::CharacterDevice,
                FileType::BlockDevice,
                FileType::Unknown,
            ]
            .map(Special::of),
            [
                None,
                None,
                None,
                Some(Special::NamedPipe),
                Some(Special::Socket),
                Some(Special::CharacterDevice),
                Some(Special::BlockDevice),
                Some(Special::Unknown),
            ]
        );
    }

    /// Requirement: the files added from one chosen folder are opened from
    /// the folders the file before was opened from, never walked to again
    /// from the chosen folder (measurement 0538). Technique: state
    /// transition -- the folder of two files renamed between reading the
    /// first and the second. Oracle: the descent's kept folders: through
    /// them the second file is reached where its folder went, the very
    /// file gathered; walked to anew from the chosen folder, its old way is
    /// not there.
    #[test]
    fn the_files_of_one_folder_are_opened_from_the_folders_held() {
        let root = scratch();
        lay_out(
            root.path(),
            &["top/", "top/a/b/", "top/a/b/one", "top/a/b/two"],
        );
        let found = held(gathered(
            &[root.path().join("top")],
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        ));
        let of = |name: &str| {
            found
                .additions
                .iter()
                .find(|addition| addition.path.to_string() == name)
                .unwrap_or_else(|| panic!("{name} gathered"))
        };
        let mut opener = Opener::default();
        held(of("top/a/b/one").opened(&mut opener));
        held(moved_away(
            &root.path().join("top/a"),
            &root.path().join("top/z"),
        ));
        held(of("top/a/b/two").opened(&mut opener));
        match of("top/a/b/two").opened(&mut Opener::default()) {
            Err(Error::Source { path, .. }) => assert_eq!(path, of("top/a/b/two").source()),
            Err(error) => panic!("{}", atomos_error::said(&error)),
            Ok(_) => panic!("reached by a way no longer there"),
        }
    }

    /// Verifies: REQ-FORMAT-314. Technique: boundary values of the depth a
    /// link is planted at beneath a chosen folder after gathering -- each
    /// folder of `a/b/c` in turn moved away and a link to it put at its
    /// name, so that the file at the end is the very file gathered -- and
    /// the file itself. Oracle: open(2): every name is opened with
    /// `O_NOFOLLOW`, which a link answers `ENOTDIR` on the way and `ELOOP`
    /// at the end, both said as the chosen folder changed.
    #[test]
    fn a_link_planted_at_any_depth_after_gathering_opens_nothing() {
        let names = ["a", "b", "c", "file"];
        for depth in 0..names.len() {
            let root = scratch();
            lay_out(root.path(), &["top/", "top/a/b/c/", "top/a/b/c/file"]);
            let found = held(gathered(
                &[root.path().join("top")],
                &Name::root(),
                &Limits::default(),
                &Control::new(),
            ));
            let file = found
                .additions
                .iter()
                .find(|addition| addition.path.to_string() == "top/a/b/c/file")
                .unwrap_or_else(|| panic!("the file gathered"));
            held(file.opened(&mut Opener::default()));
            let planted: PathBuf = names[..=depth].iter().collect();
            let at = root.path().join("top").join(&planted);
            let moved = root.path().join("moved");
            held(moved_away(&at, &moved));
            held(std::os::unix::fs::symlink(&moved, &at));
            match file.opened(&mut Opener::default()) {
                Err(Error::Changed { path }) => assert_eq!(path, file.source()),
                Err(error) => panic!("depth {depth}: {}", atomos_error::said(&error)),
                Ok(_) => panic!("depth {depth}: opened through the link"),
            }
        }
    }
}
