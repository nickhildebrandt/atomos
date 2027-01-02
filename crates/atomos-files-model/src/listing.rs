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
//! starts with a dot, the folder's `.hidden` file names it (one name a
//! line, [`hidden_names`]), or it ends with `~`. A `.hidden` that is no
//! regular file -- a named pipe, a device, a socket, a link -- is read as
//! none, and never waited on.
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

use std::collections::{BTreeSet, BinaryHeap};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_gettext::Message;
use atomos_syscall::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use atomos_syscall_process::Errno;
use atomos_syscall_process::bounded;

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

/// A folder listed in part, `%d` the most entries listed (new in the port,
/// where GNOME Files lists a folder whole: assurance round 16, finding 4).
pub const MORE_ENTRIES: Message = Message::counted(
    "This folder holds more than the %d item listed: the one whose name comes first by its bytes.",
    "This folder holds more than the %d items listed: those whose names come first by their bytes.",
);

/// What a person reads of a folder listed within `bounds` that held more
/// ([`Listing::truncated`]): how many it lists, and which -- the first by
/// their names' bytes, not the view's order.
#[must_use]
pub fn more_entries(bounds: &Bounds) -> Text {
    Text::counted(
        MORE_ENTRIES,
        u64::try_from(bounds.entries).unwrap_or(u64::MAX),
        &[],
    )
}

/// A folder's entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Listing {
    /// The entries, in the order of their names' bytes.
    pub entries: Vec<Entry>,
    /// Whether the folder held more entries than the bounds allowed.
    pub truncated: bool,
}

atomos_error::error! {
    /// Why a folder or an entry could not be read.
    #[derive(Debug)]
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

/// The longest `.hidden` file read, in bytes; what follows is not read.
pub const LONGEST_HIDDEN_FILE: u64 = 1 << 20;

/// The name of the file in a folder that names its hidden entries.
const HIDDEN_FILE: &str = ".hidden";

/// The entries of `folder`, at most `bounds.entries` of them.
///
/// # Errors
///
/// An [`Error`] where the folder does not exist, is no folder, may not be
/// read or could not be read to its end, or where `cancel` was set. An
/// entry that is gone by the time it is read is left out; one whose
/// information cannot be read is listed with what its folder says of it.
pub fn read(folder: &Path, bounds: &Bounds, cancel: &AtomicBool) -> Result<Listing, Error> {
    let directory = opened(folder)?;
    let (names, truncated) = names(&directory, folder, bounds.entries, cancel)?;
    let hidden = hidden_in(&directory);
    let mut entries = Vec::with_capacity(names.len());
    for named in names {
        proceeding(cancel)?;
        entries.extend(entry_in(&directory, named, &hidden));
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

/// The entry `named` of the folder `directory` is open on: read where its
/// information can be, what the folder said of it where not, and none
/// where it is gone since the folder was listed.
pub(crate) fn entry_in(
    directory: &OwnedFd,
    named: Named,
    hidden: &BTreeSet<OsString>,
) -> Option<Entry> {
    let Named { name, file_type } = named;
    match atomos_syscall::fs::statat(directory, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(status) => Some(entry_of(directory, name, &status, hidden)),
        Err(Errno::NOENT) => None,
        Err(_) => Some(listed(name, file_type, hidden)),
    }
}

/// The entry of one `path`: a search's hit, a recent or a starred file,
/// read against its folder's descriptor as a listing reads one. It is
/// hidden by its own name and its folder's `.hidden` file.
///
/// # Errors
///
/// An [`Error`] where nothing is at the path, or its information cannot
/// be read.
pub fn entry(path: &Path) -> Result<Entry, Error> {
    // The root, and a path of one name, have no folder above them to read
    // them in but themselves and the current one.
    let (folder, name) = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => (parent, name),
        (_, Some(name)) => (Path::new("."), name),
        (_, None) => (path, OsStr::new(".")),
    };
    let directory = looked_at(folder).map_err(|errno| Error::of(path, io::Error::from(errno)))?;
    let status = atomos_syscall::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|errno| Error::of(path, io::Error::from(errno)))?;
    let (shown, hidden) = match path.file_name() {
        Some(own) => (own.to_owned(), hidden_in(&directory)),
        None => (path.as_os_str().to_owned(), BTreeSet::new()),
    };
    Ok(entry_of(&directory, shown, &status, &hidden))
}

/// The names a folder's `.hidden` file holds: each line, the last one
/// without a line feed after it included, as GIO's `read_hidden_file`
/// takes them -- byte for byte, a carriage return or a blank kept as part
/// of the name. A line that cannot name an entry -- an empty one, one with
/// a slash, one longer than `NAME_MAX` -- is left out, and nothing after
/// [`LONGEST_HIDDEN_FILE`] bytes is read.
#[must_use]
pub fn hidden_names(text: &[u8]) -> BTreeSet<OsString> {
    let bounded = text
        .get(..usize::try_from(LONGEST_HIDDEN_FILE).unwrap_or(usize::MAX))
        .unwrap_or(text);
    bounded
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty() && line.len() <= 255 && !line.contains(&b'/'))
        .map(|line| OsStr::from_bytes(line).to_owned())
        .collect()
}

/// Whether an entry named `name` is hidden in a folder whose `.hidden`
/// file names `hidden`.
#[must_use]
pub fn is_hidden(name: &OsStr, hidden: &BTreeSet<OsString>) -> bool {
    let bytes = name.as_bytes();
    bytes.first() == Some(&b'.') || bytes.last() == Some(&b'~') || hidden.contains(name)
}

/// The names `folder`'s `.hidden` file holds; none where it has none or
/// it cannot be read, as GIO ignores it then, and none where it is no
/// regular file of its own (the words of [`hidden_text`]).
pub(crate) fn hidden_of(folder: &Path) -> BTreeSet<OsString> {
    looked_at(folder).map_or_else(|_| BTreeSet::new(), |directory| hidden_in(&directory))
}

/// `folder` opened to read its entries' information against and its
/// `.hidden` file in, not its entries: by `O_PATH`, which a folder that may
/// be searched and not read opens by.
pub(crate) fn looked_at(folder: &Path) -> Result<OwnedFd, Errno> {
    atomos_syscall::fs::open(folder, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
}

/// The names the `.hidden` file of the folder `directory` is open on
/// holds, as [`hidden_of`] reads them.
pub(crate) fn hidden_in(directory: &OwnedFd) -> BTreeSet<OsString> {
    hidden_text(directory).map_or_else(BTreeSet::new, |text| hidden_names(&text))
}

/// The first [`LONGEST_HIDDEN_FILE`] bytes of the `.hidden` file of the
/// folder `directory` is open on, where it is a regular file read without
/// following a link to it and without waiting: anybody who may write a
/// folder -- `/tmp` -- may make its `.hidden` a named pipe, which a plain
/// `open(2)` waits on until a writer comes, or a link to one (the port's
/// D: GIO's `g_file_load_contents` follows the link and waits). None
/// where it is not there, is a link, a pipe, a device, a socket or a
/// folder, or does not read. Read as a prefix through the one bounded read
/// (`atomos_syscall_process::bounded::prefix`): nothing past the bound is
/// read.
fn hidden_text(directory: &OwnedFd) -> Option<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let opened = atomos_syscall::fs::openat(directory, HIDDEN_FILE, flags, Mode::empty());
    let file = File::from(opened.ok()?);
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    bounded::prefix(file, LONGEST_HIDDEN_FILE).ok()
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
pub(crate) fn entry_of(
    directory: &OwnedFd,
    name: OsString,
    status: &Stat,
    hidden: &BTreeSet<OsString>,
) -> Entry {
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
        hidden: is_hidden(&name, hidden),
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
fn listed(name: OsString, file_type: Option<FileType>, hidden: &BTreeSet<OsString>) -> Entry {
    let kind = match file_type {
        Some(FileType::Symlink) => Kind::Link { to_folder: false },
        Some(file_type) => kind_of(file_type),
        None => Kind::Special,
    };
    Entry {
        display_name: name.to_string_lossy().into_owned(),
        hidden: is_hidden(&name, hidden),
        name,
        kind,
        size: 0,
        modified: None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use atomos_syscall::fs::FileType;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Bounds, Kind, Named, entry_in, hidden_in, listed, names, opened};

    /// The folder at `path`, opened as a listing opens it.
    fn folder(path: &Path) -> OwnedFd {
        opened(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn an_unreadable_entry_is_what_its_folder_says() {
        let entry = listed(".x".into(), Some(FileType::Directory), &BTreeSet::new());
        assert_eq!(entry.kind, Kind::Folder);
        assert!(entry.hidden);
        assert_eq!((entry.size, entry.modified), (0, None));
        assert_eq!(
            listed("l".into(), Some(FileType::Symlink), &BTreeSet::new()).kind,
            Kind::Link { to_folder: false }
        );
        // A folder that cannot say what an entry is lists it as special.
        assert_eq!(
            listed("y".into(), None, &BTreeSet::new()).kind,
            Kind::Special
        );
    }

    #[test]
    fn an_entry_gone_since_the_listing_is_left_out() {
        let gone = Named {
            name: "no entry of the root has this name".into(),
            file_type: None,
        };
        assert_eq!(
            entry_in(&folder(Path::new("/")), gone, &BTreeSet::new()),
            None
        );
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
        let hidden = hidden_in(&directory);
        let entries: Vec<_> = named
            .into_iter()
            .filter_map(|named| entry_in(&directory, named, &hidden))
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
        let manifest = super::entry(Path::new("Cargo.toml")).expect("the manifest");
        assert_eq!(
            (manifest.kind, manifest.display_name.as_str()),
            (Kind::File, "Cargo.toml")
        );
        let missing = super::entry(Path::new("/no-folder-of-atomos-is-called-so/x"));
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
}
