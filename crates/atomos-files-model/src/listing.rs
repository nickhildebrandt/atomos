// SPDX-License-Identifier: GPL-3.0-or-later

//! What a folder holds: its entries, each with what the views show and
//! sort by -- the information `src/nautilus-directory-async.c` of GNOME
//! Files 52 asks GIO for (`g_file_enumerate_children`) and
//! `src/nautilus-file.c` keeps of it.
//!
//! An entry is read as GIO reads a local file without
//! `G_FILE_QUERY_INFO_NOFOLLOW_SYMLINKS`: a link is followed for its size,
//! its time and whether it leads to a folder, and is itself where it leads
//! nowhere. An entry is hidden as GIO's `standard::is-hidden` or
//! `standard::is-backup` says, which upstream takes together: its name
//! starts with a dot or ends with `~`, or the folder's `.hidden` list names
//! it -- each asked of [`crate::hidden`], once a folder a call, within its
//! bounds. A trashed file is hidden by its original name alone
//! ([`trashed`]).
//!
//! The entries are returned in the order of their names' bytes, whatever
//! order the kernel lists them in, and a folder of more entries than the
//! bounds allow keeps those first in that order: what a listing returns is
//! the same on every machine (CONTRIBUTING §5d rule 41).
//!
//! **By the folder's descriptor.** A folder is opened once, and its names,
//! each entry's information (`fstatat(2)` of the name against the folder's
//! descriptor, a link's target too) and its `.hidden` file are read through
//! that descriptor -- never by a path joined anew for each entry: one walk
//! of the path, not one an entry, and a folder renamed or swapped for
//! another while it is listed is still the folder it was, never read
//! through to what now lies at its path.
//!
//! GIO shows a name that is not UTF-8 with its bytes replaced and
//! " (invalid encoding)" after it; here the bytes are replaced alone (the
//! port's D: the words are GIO's, not Files's, and the program may add
//! them).

use std::collections::BinaryHeap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_journal::Process;
use atomos_syscall::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use atomos_syscall_process::Errno;

use crate::hidden::{self, Lists, Saying};
use crate::messages::{self, Text};

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A folder.
    Folder,
    /// A regular file.
    File,
    /// A symbolic link, and whether it leads to a folder.
    Link {
        /// Whether what it leads to is a folder.
        to_folder: bool,
    },
    /// A named pipe, a socket or a device.
    Special,
}

/// One entry of a folder.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// The name as the kernel has it.
    pub name: OsString,
    /// The name to show and sort by: UTF-8, any other bytes replaced.
    pub display_name: String,
    /// What the entry is.
    pub kind: Kind,
    /// The size in bytes, of what a link leads to; 0 for a folder.
    pub size: u64,
    /// The time of the last change of its content, in seconds since the
    /// epoch, where it could be read.
    pub modified: Option<i64>,
    /// Whether the entry is hidden.
    pub hidden: bool,
}

/// How much of a folder is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bounds {
    /// The most entries returned.
    pub entries: usize,
}

impl Bounds {
    /// A million entries: more than a person browses, few enough to hold.
    pub const DEFAULT: Self = Self { entries: 1_000_000 };
}

/// A folder's entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Listing {
    /// The entries, in the order of their names' bytes.
    pub entries: Vec<Entry>,
    /// Whether the folder held more entries than the bounds allowed.
    pub truncated: bool,
}

/// Why a folder or an entry could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Nothing is there.
    #[error("{} does not exist", path.display())]
    NotFound {
        /// The path asked for.
        path: PathBuf,
    },
    /// What is there is no folder.
    #[error("{} is not a folder", path.display())]
    NotAFolder {
        /// The path asked for.
        path: PathBuf,
    },
    /// The person may not read it.
    #[error("permission to read {} is denied", path.display())]
    PermissionDenied {
        /// The path asked for.
        path: PathBuf,
    },
    /// The caller cancelled the work.
    #[error("the reading was cancelled")]
    Cancelled,
    /// Another failure of the system.
    #[error("{} could not be read", path.display())]
    Io {
        /// The path asked for.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
}

impl Error {
    /// The error the system's `source` is, for `path`.
    pub(crate) fn of(path: &Path, source: io::Error) -> Self {
        let path = path.to_path_buf();
        match source.kind() {
            io::ErrorKind::NotFound => Self::NotFound { path },
            io::ErrorKind::NotADirectory => Self::NotAFolder { path },
            io::ErrorKind::PermissionDenied => Self::PermissionDenied { path },
            _ => Self::Io { path, source },
        }
    }

    /// What the person reads below upstream's heading
    /// ([`messages::TROUBLE`]), as `nautilus_window_slot_display_view_selection_failure`
    /// says it; a cancel is passed over in silence.
    #[must_use]
    pub fn text(&self) -> Option<Text> {
        match self {
            Self::NotFound { path } => Some(Text::with(
                messages::NOT_FOUND_NAMED,
                &[&path.to_string_lossy()],
            )),
            Self::NotAFolder { .. } => Some(Text::of(messages::NOT_A_FOLDER)),
            Self::PermissionDenied { .. } => Some(Text::of(messages::NO_PERMISSION)),
            Self::Cancelled => None,
            Self::Io { source, .. } => Some(Text::with(
                messages::UNHANDLED_ERROR,
                &[&source.to_string()],
            )),
        }
    }
}

/// The entries of `folder`, at most `bounds.entries` of them; a `.hidden`
/// list past its bound said by `saying`.
///
/// # Errors
///
/// An [`Error`] where the folder does not exist, is no folder, may not be
/// read or could not be read to its end, or where `cancel` was set. An
/// entry that is gone by the time it is read is left out; one whose
/// information cannot be read is listed with what its folder says of it.
pub fn read(
    folder: &Path,
    saying: Saying<'_>,
    bounds: &Bounds,
    cancel: &AtomicBool,
) -> Result<Listing, Error> {
    let mut journal = Process;
    read_through(
        folder,
        *bounds,
        cancel,
        &mut Lists::new(saying, &mut journal),
    )
}

/// [`read`], the `.hidden` list asked through `lists`.
fn read_through(
    folder: &Path,
    bounds: Bounds,
    cancel: &AtomicBool,
    lists: &mut Lists<'_>,
) -> Result<Listing, Error> {
    let directory = opened(folder)?;
    let (names, truncated) = names(&directory, folder, bounds.entries, cancel)?;
    let mut entries = Vec::with_capacity(names.len());
    for named in names {
        proceeding(cancel)?;
        let hidden = lists.hides(folder, Some(&directory), &named.name);
        entries.extend(entry_in(&directory, named, hidden));
    }
    Ok(Listing { entries, truncated })
}

/// The folder at `folder`, opened to be read.
///
/// # Errors
///
/// An [`Error`] where it does not exist, is no folder or may not be read.
pub(crate) fn opened(folder: &Path) -> Result<OwnedFd, Error> {
    atomos_syscall::fs::open(folder, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
        .map_err(|errno| Error::of(folder, io::Error::from(errno)))
}

/// Whether the work may go on: an error where `cancel` was set.
fn proceeding(cancel: &AtomicBool) -> Result<(), Error> {
    // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data: on
    // seeing it the work only stops, reading nothing the canceller wrote before it.
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    Ok(())
}

/// The entry `named` of the folder `directory` is open on, `hidden` or
/// not: read where its information can be, what the folder said of it
/// where not, and none where it is gone since the folder was listed.
pub(crate) fn entry_in(directory: &OwnedFd, named: Named, hidden: bool) -> Option<Entry> {
    let Named { name, file_type } = named;
    match atomos_syscall::fs::statat(directory, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(status) => Some(entry_of(directory, name, &status, hidden)),
        Err(Errno::NOENT) => None,
        Err(_) => Some(listed(name, file_type, hidden)),
    }
}

/// The entry of one `path`: a search's hit, a file a link leads to, read
/// against its folder's descriptor as a listing reads one. It is hidden by
/// its own name and its folder's `.hidden` list, a list past its bound said
/// by `saying`.
///
/// # Errors
///
/// An [`Error`] where nothing is at the path, or its information cannot
/// be read.
pub fn entry(path: &Path, saying: Saying<'_>) -> Result<Entry, Error> {
    let mut journal = Process;
    entry_among(path, &mut Lists::new(saying, &mut journal))
}

/// The entries of `paths` -- Recent's, Starred's -- each read as [`entry`]
/// reads one, with its path, and the folders' `.hidden` lists asked through
/// one set of lists for them all: a folder of many of them has its list
/// read into a set once, never once a path, and a list past its bound said
/// by `saying`. A path that is gone, or whose information cannot be read,
/// is left out; none is read once `cancel` is set.
pub fn entries<'p>(
    paths: &'p [PathBuf],
    saying: Saying<'_>,
    cancel: &AtomicBool,
) -> Vec<(&'p Path, Entry)> {
    let mut journal = Process;
    entries_through(paths, cancel, &mut Lists::new(saying, &mut journal))
}

/// [`entries`], the `.hidden` lists asked through `lists`.
fn entries_through<'p>(
    paths: &'p [PathBuf],
    cancel: &AtomicBool,
    lists: &mut Lists<'_>,
) -> Vec<(&'p Path, Entry)> {
    paths
        .iter()
        .take_while(|_| proceeding(cancel).is_ok())
        .filter_map(|path| Some((path.as_path(), entry_among(path, lists).ok()?)))
        .collect()
}

/// The entry of a trashed file at `file`, shown by its original name
/// `original`: its name to show, and whether it is hidden, are `original`'s
/// alone ([`hidden::by_name`]) -- never a `.hidden` among the trashed files,
/// which no person wrote for the folder they came from, and which would
/// hide from the Trash what emptying it deletes.
///
/// # Errors
///
/// An [`Error`] where nothing is at `file`, or its information cannot be
/// read.
pub fn trashed(file: &Path, original: &OsStr) -> Result<Entry, Error> {
    let at = statted(file)?;
    let mut entry = entry_of(
        &at.directory,
        at.shown(),
        &at.status,
        hidden::by_name(original),
    );
    entry.display_name = original.to_string_lossy().into_owned();
    Ok(entry)
}

/// [`entry`], the `.hidden` lists asked through `lists`.
fn entry_among(path: &Path, lists: &mut Lists<'_>) -> Result<Entry, Error> {
    let at = statted(path)?;
    // A path with no name of its own -- `.`, one ending in `..` -- is
    // hidden by the whole path it is shown by.
    let hidden = match at.own {
        Some(own) => lists.hides(at.folder, Some(&at.directory), own),
        None => hidden::by_name(path.as_os_str()),
    };
    Ok(entry_of(&at.directory, at.shown(), &at.status, hidden))
}

/// What is at one path, read against its folder's descriptor.
struct Statted<'p> {
    /// The path.
    path: &'p Path,
    /// The folder it lies in: the current one for a path of one name, the
    /// path itself where it has no name of its own -- the root, a path
    /// ending in `..`.
    folder: &'p Path,
    /// The folder, opened by [`looked_at`].
    directory: OwnedFd,
    /// What is at the path, its link not followed.
    status: Stat,
    /// Its own name, where it has one.
    own: Option<&'p OsStr>,
}

impl Statted<'_> {
    /// The name it is shown by: its own, or the whole path where it has
    /// none.
    fn shown(&self) -> OsString {
        self.own.unwrap_or(self.path.as_os_str()).to_owned()
    }
}

/// What is at `path`, read against the folder it lies in.
fn statted(path: &Path) -> Result<Statted<'_>, Error> {
    // The root, and a path of one name, have no folder above them to read
    // them in but themselves and the current one.
    let own = path.file_name();
    let (folder, name) = match (path.parent(), own) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => (parent, name),
        (_, Some(name)) => (Path::new("."), name),
        (_, None) => (path, OsStr::new(".")),
    };
    let directory = looked_at(folder).map_err(|errno| Error::of(path, io::Error::from(errno)))?;
    let status = atomos_syscall::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|errno| Error::of(path, io::Error::from(errno)))?;
    Ok(Statted {
        path,
        folder,
        directory,
        status,
        own,
    })
}

/// `folder` opened to read its entries' information against and its
/// `.hidden` file in, not its entries: by `O_PATH`, which a folder that may
/// be searched and not read opens by.
pub(crate) fn looked_at(folder: &Path) -> Result<OwnedFd, Errno> {
    atomos_syscall::fs::open(folder, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
}

/// The names of the entries of the folder `directory` is open on, at
/// `folder`, and what the folder says each is: the first `limit` in the
/// order of their bytes, and whether there were more.
pub(crate) fn names(
    directory: &OwnedFd,
    folder: &Path,
    limit: usize,
    cancel: &AtomicBool,
) -> Result<(Vec<Named>, bool), Error> {
    let failed = |errno: Errno| Error::of(folder, io::Error::from(errno));
    // Through a copy of the descriptor: a folder that may be read and not
    // searched (`r--`) is listed too, as `read_dir` listed it, where a
    // `Dir::read_from` would open its `.` and be refused.
    let listed = Dir::from_owned(atomos_syscall::io::dup(directory).map_err(failed)?);
    let mut kept: BinaryHeap<Named> = BinaryHeap::new();
    let mut truncated = false;
    for item in listed {
        let item = item.map_err(|unreadable| Error::of(folder, io::Error::from(unreadable)))?;
        let name = item.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        proceeding(cancel)?;
        kept.push(Named {
            name: OsString::from_vec(name.to_vec()),
            file_type: item.file_type(),
        });
        if kept.len() > limit {
            kept.pop();
            truncated = true;
        }
    }
    Ok((kept.into_sorted_vec(), truncated))
}

/// A name and what its folder says it is, ordered by the name's bytes
/// alone.
#[derive(Debug)]
pub(crate) struct Named {
    /// The name.
    pub(crate) name: OsString,
    /// What the folder says the entry is, where it says.
    pub(crate) file_type: Option<FileType>,
}

impl PartialEq for Named {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Named {}

impl PartialOrd for Named {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Named {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name.as_bytes().cmp(other.name.as_bytes())
    }
}

/// The entry named `name` of the folder `directory` is open on, whose own
/// information is `status`: a link followed, from that folder, where it
/// leads anywhere.
pub(crate) fn entry_of(directory: &OwnedFd, name: OsString, status: &Stat, hidden: bool) -> Entry {
    let file_type = FileType::from_raw_mode(status.st_mode);
    let (kind, shown) = if file_type == FileType::Symlink {
        match atomos_syscall::fs::statat(directory, name.as_os_str(), AtFlags::empty()) {
            Ok(target) => (
                Kind::Link {
                    to_folder: FileType::from_raw_mode(target.st_mode) == FileType::Directory,
                },
                target,
            ),
            Err(_) => (Kind::Link { to_folder: false }, *status),
        }
    } else {
        (kind_of(file_type), *status)
    };
    let size = if FileType::from_raw_mode(shown.st_mode) == FileType::Directory {
        0
    } else {
        u64::try_from(shown.st_size).unwrap_or(0)
    };
    Entry {
        display_name: name.to_string_lossy().into_owned(),
        hidden,
        name,
        kind,
        size,
        modified: Some(shown.st_mtime),
    }
}

/// What a file type that is no link is.
fn kind_of(file_type: FileType) -> Kind {
    match file_type {
        FileType::Directory => Kind::Folder,
        FileType::RegularFile => Kind::File,
        _ => Kind::Special,
    }
}

/// The entry named `name` whose information could not be read: what its
/// folder said it is, nothing else known.
fn listed(name: OsString, file_type: Option<FileType>, hidden: bool) -> Entry {
    let kind = match file_type {
        Some(FileType::Symlink) => Kind::Link { to_folder: false },
        Some(file_type) => kind_of(file_type),
        None => Kind::Special,
    };
    Entry {
        display_name: name.to_string_lossy().into_owned(),
        hidden,
        name,
        kind,
        size: 0,
        modified: None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use atomos_journal::Recording;
    use atomos_journal::message::files::FILES_HIDDEN_LIST_PASSED_OVER;
    use atomos_syscall::fs::FileType;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Bounds, Kind, Named, entries_through, entry_in, listed, names, opened, read, read_through,
    };
    use crate::hidden::tests::filling;
    use crate::hidden::{Lists, MOST_NAMES, Said, Saying};

    /// The folder at `path`, opened as a listing opens it.
    fn folder(path: &Path) -> OwnedFd {
        opened(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn an_unreadable_entry_is_what_its_folder_says() {
        let entry = listed(".x".into(), Some(FileType::Directory), true);
        assert_eq!(entry.kind, Kind::Folder);
        assert!(entry.hidden);
        assert_eq!((entry.size, entry.modified), (0, None));
        assert_eq!(
            listed("l".into(), Some(FileType::Symlink), false).kind,
            Kind::Link { to_folder: false }
        );
        // A folder that cannot say what an entry is lists it as special.
        assert_eq!(listed("y".into(), None, false).kind, Kind::Special);
    }

    #[test]
    fn an_entry_gone_since_the_listing_is_left_out() {
        let gone = Named {
            name: "no entry of the root has this name".into(),
            file_type: None,
        };
        assert_eq!(entry_in(&folder(Path::new("/")), gone, false), None);
    }

    #[test]
    fn names_are_alike_by_their_bytes_alone() {
        let typed = Named {
            name: "a".into(),
            file_type: Some(FileType::Directory),
        };
        let untyped = Named {
            name: "a".into(),
            file_type: None,
        };
        let other = Named {
            name: "b".into(),
            file_type: None,
        };
        assert_eq!(typed, untyped);
        assert_ne!(typed, other);
        assert!(typed < other);
    }

    /// Verifies: R18.2. Technique: state-transition. Oracle: specification.
    ///
    /// A folder swapped for another while it is listed is never read through:
    /// each entry is read against the folder's own descriptor (archreview-r101
    /// P101-3). Inputs: state transition -- the folder listed, then renamed
    /// away and a folder of the same names but other contents put at its path,
    /// then its entries read. Judged by: the entries are the first folder's --
    /// their sizes and its `.hidden` file's word -- and never the second's.
    #[test]
    fn a_folder_replaced_during_a_listing_is_never_read_through() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let listed_path = scratch.path().join("listed");
        let impostor = scratch.path().join("impostor");
        for (at, size, hidden) in [(&listed_path, 1, "b\n"), (&impostor, 7, "a\n")] {
            fs::create_dir(at).expect("a folder");
            fs::write(at.join("a"), vec![0_u8; size]).expect("a file");
            fs::write(at.join("b"), vec![0_u8; size]).expect("a file");
            fs::write(at.join(".hidden"), hidden).expect("its hidden names");
        }
        let directory = folder(&listed_path);
        let (named, truncated) = names(
            &directory,
            &listed_path,
            Bounds::DEFAULT.entries,
            &AtomicBool::new(false),
        )
        .expect("named");
        assert!(!truncated);
        // The folder moves away, and another takes its path.
        moved(
            Name::path(&listed_path),
            Name::path(&scratch.path().join("moved")),
            Existing::Refused,
        )
        .expect("moved");
        moved(
            Name::path(&impostor),
            Name::path(&listed_path),
            Existing::Refused,
        )
        .expect("replaced");
        let said = Said::new();
        let mut journal = Recording::default();
        let mut lists = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        let entries: Vec<_> = named
            .into_iter()
            .filter_map(|named| {
                let hidden = lists.hides(&listed_path, Some(&directory), &named.name);
                entry_in(&directory, named, hidden)
            })
            .collect();
        let read: Vec<(String, u64, bool)> = entries
            .iter()
            .map(|entry| (entry.display_name.clone(), entry.size, entry.hidden))
            .collect();
        assert_eq!(
            read,
            [
                (".hidden".to_owned(), 2, true),
                ("a".to_owned(), 1, false),
                ("b".to_owned(), 1, true),
            ]
        );
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// An entry is read in the folder above it -- a path of one name in the
    /// current folder -- and one whose folder is not there is refused
    /// (`entry`). Inputs: equivalence partitioning of paths. Judged by: the
    /// crate's own manifest, which a test's current folder holds, and the error
    /// a missing folder is.
    #[test]
    fn an_entry_is_read_in_its_folder_the_current_one_for_a_single_name() {
        let manifest = super::entry(
            Path::new("Cargo.toml"),
            Saying::new(Path::new("/"), &Said::new()),
        )
        .expect("the manifest");
        assert_eq!(
            (manifest.kind, manifest.display_name.as_str()),
            (Kind::File, "Cargo.toml")
        );
        let missing = super::entry(
            Path::new("/no-folder-of-atomos-is-called-so/x"),
            Saying::new(Path::new("/"), &Said::new()),
        );
        assert!(
            matches!(missing, Err(super::Error::NotFound { .. })),
            "{missing:?}"
        );
    }

    /// Verifies: R13.2. Technique: fault-injection. Oracle: observation.
    ///
    /// A folder gone once it was opened is an error, never an empty folder.
    /// Inputs: state transition -- opened, then removed, then listed. Judged
    /// by: getdents64(2)'s `ENOENT` for a removed directory.
    #[test]
    fn a_folder_removed_once_opened_is_an_error() {
        let scratch = tempfile::tempdir().expect("a directory");
        let gone = scratch.path().join("gone");
        fs::create_dir(&gone).expect("made");
        let directory = folder(&gone);
        fs::remove_dir(&gone).expect("removed");
        let listed = names(&directory, &gone, 10, &AtomicBool::new(false));
        assert!(
            matches!(listed, Err(super::Error::NotFound { .. })),
            "{listed:?}"
        );
    }

    /// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
    ///
    /// Recent's and Starred's entries ask their folders' `.hidden` lists
    /// through one set of lists: one path builds no set, its name found by
    /// reading the list line by line, and a thousand paths of one folder
    /// build one bounded set, never one a path -- which read a mebibyte and
    /// built 262,144 names for every path (codequality-r20-1; a count, §5d
    /// rule 45). Inputs: boundary values -- one path and a thousand of one
    /// folder of a list of a mebibyte of names. Judged by: the sets built
    /// and the most names held at once, counted by the lists, and every
    /// entry read.
    #[test]
    fn the_entries_of_many_paths_of_a_folder_build_one_set_of_its_list() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        fs::write(scratch.path().join(".hidden"), filling()).expect("the list");
        let paths: Vec<_> = (0..1000)
            .map(|at| scratch.path().join(format!("recent-{at}")))
            .collect();
        for path in &paths {
            fs::write(path, b"").expect("a recent file");
        }
        let cancel = AtomicBool::new(false);
        let said = Said::new();
        let mut journal = Recording::default();
        let mut lists = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        let one = entries_through(&paths[..1], &cancel, &mut lists);
        assert_eq!(one.len(), 1);
        assert_eq!((lists.sets(), lists.peak()), (0, 0), "one path builds none");
        let mut journal = Recording::default();
        let mut lists = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        let read = entries_through(&paths, &cancel, &mut lists);
        assert_eq!(read.len(), paths.len());
        assert!(read.iter().all(|(_, entry)| !entry.hidden));
        assert_eq!((lists.sets(), lists.peak()), (1, MOST_NAMES));
    }

    /// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
    ///
    /// A folder's `.hidden` list past its bound of names hides the entries
    /// its first [`MOST_NAMES`] name, shows the rest, and is said to the
    /// journal once (codequality-r20-1). Inputs: boundary values -- a list
    /// of one name more than the bound, naming every entry of its folder.
    /// Judged by: the entries shown, and the entries said.
    #[test]
    fn a_hidden_list_past_its_bound_hides_its_first_names_and_shows_the_rest() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let names: Vec<String> = (0..=MOST_NAMES).map(|at| format!("n{at:05}")).collect();
        for name in &names {
            fs::write(scratch.path().join(name), b"").expect("an entry");
        }
        fs::write(scratch.path().join(".hidden"), names.join("\n")).expect("the list");
        let mut journal = Recording::default();
        let said = Said::new();
        let listing = read_through(
            scratch.path(),
            Bounds::DEFAULT,
            &AtomicBool::new(false),
            &mut Lists::new(Saying::new(scratch.path(), &said), &mut journal),
        )
        .expect("listed");
        let shown: Vec<&str> = listing
            .entries
            .iter()
            .filter(|entry| !entry.hidden)
            .map(|entry| entry.display_name.as_str())
            .collect();
        assert_eq!(shown, [names[MOST_NAMES].as_str()]);
        assert_eq!(journal.of(&FILES_HIDDEN_LIST_PASSED_OVER).len(), 1);
    }

    /// Verifies: REQ-SEC-288. Technique: state-transition. Oracle: specification.
    ///
    /// A listing says a list past its bound by the flags its caller holds,
    /// and by no other: the place it said is raised in the caller's value,
    /// so that the program's next listing of it says nothing (interdiff
    /// review, decision 1 (a): the flags a value the program holds for its
    /// run, never a global). Inputs: state transitions -- a folder of a
    /// list past its bound listed twice by one set of flags, and once by
    /// another. Judged by: the flags each set raised.
    #[test]
    fn a_listing_says_by_the_flags_its_caller_holds() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let past = b"a\n".repeat(MOST_NAMES + 1);
        fs::write(scratch.path().join(".hidden"), past).expect("the list");
        fs::write(scratch.path().join("b"), b"").expect("an entry");
        let cancel = AtomicBool::new(false);
        let held = Said::new();
        assert_eq!(held.raised(), 0);
        for _ in 0..2 {
            read(
                scratch.path(),
                Saying::new(scratch.path(), &held),
                &Bounds::DEFAULT,
                &cancel,
            )
            .expect("listed");
            assert_eq!(held.raised(), 1, "the home folder's place");
        }
        let other = Said::new();
        read(
            scratch.path(),
            Saying::new(Path::new("/nonexistent-home"), &other),
            &Bounds::DEFAULT,
            &cancel,
        )
        .expect("listed");
        assert_eq!((held.raised(), other.raised()), (1, 1));
    }
}
