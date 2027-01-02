// SPDX-License-Identifier: Apache-2.0

//! A GNOME Web profile, read once: its bookmarks and their tags from
//! `bookmarks.gvdb`, its history from `ephy-history.db`, as GNOME Web 51
//! writes them (`src/bookmarks/ephy-bookmarks-export.c`,
//! `lib/history/ephy-history-service-*-table.c`; the profile is
//! `~/.local/share/epiphany`).
//!
//! **The bookmarks**: the file's table `bookmarks` holds a value for each
//! address, `(xssxbas)` -- when it was added, in microseconds, its title,
//! its identity for Firefox Sync, the server's time, whether it was
//! uploaded, and its tags --, and its table `tags` names every tag, those
//! no bookmark has among them; GNOME Web refuses a file without either
//! table, and so does this reader. The order tables GNOME Web keeps of a
//! person's own sorting, `bookmarks-order` and `tags-order`, are not read:
//! the bookmarks come in the order they were added, the tags by name. Its
//! own tag, the favourites, is named in the language GNOME Web ran in; the
//! caller says which name is it.
//!
//! **The history**: every row of the table `visits` -- a page's row of
//! `urls`, the time in microseconds, how it came about -- as a visit with
//! the page's address and title; a typed visit (2) is typed, one from a
//! bookmark (8) from a bookmark, every other a link. A visit of a page the
//! table `urls` does not hold is not taken, and counted.
//!
//! **Its limits**: the history database is read as its file holds it. GNOME
//! Web keeps it in SQLite's write-ahead mode, and while it runs -- or after
//! it ended without closing it -- the newest visits stand in a log beside
//! the file (`ephy-history.db-wal`), which this reader does not read: a
//! log that is there and not empty refuses the import ([`Error::Open`]),
//! and the person closes GNOME Web and imports again.
//! Each visit is given its page's address and title, and a database whose
//! visits name more than [`LARGEST`] bytes of them together is refused
//! ([`Error::TooMuch`]).

pub mod bookmarks;
pub mod history;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{Bookmark, Visit, gvdb, sqlite};

/// The bookmarks' file in a profile.
pub const BOOKMARKS: &str = "bookmarks.gvdb";

/// The history's database in a profile.
pub const HISTORY: &str = "ephy-history.db";

/// The history's write-ahead log beside it.
pub const HISTORY_LOG: &str = "ephy-history.db-wal";

/// The role of [`HISTORY_LOG`], as an error names it.
const LOG: &str = "history's write-ahead log";

/// The largest file read: 1 GiB.
pub const LARGEST: u64 = 1024 * 1024 * 1024;

atomos_error::error! {
    /// Why a GNOME Web profile could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// A file could not be read. The texts name a file by its role in
        /// the profile alone: a path under a person's home is the caller's to
        /// read, never said (decision 0122).
        #[error("GNOME Web's {role} could not be read")]
        Io {
            /// The file's role: "bookmarks file", "history database" or
            /// "history's write-ahead log".
            role: &'static str,
            /// The file.
            path: PathBuf,
            /// What the kernel answered.
            #[source]
            source: io::Error,
        },
        /// A file larger than is read.
        #[error("GNOME Web's {role} is {length} bytes long, more than the {LARGEST} read")]
        TooLarge {
            /// The file's role.
            role: &'static str,
            /// The file.
            path: PathBuf,
            /// Its length.
            length: u64,
        },
        /// The history's write-ahead log holds what the file does not.
        #[error(
            "GNOME Web still has its history open (its history's write-ahead log is not empty): close GNOME Web, then import again"
        )]
        Open {
            /// The log.
            path: PathBuf,
        },
        /// The bookmarks' file is no GVDB file of GNOME Web's.
        #[error("the bookmarks file is no GNOME Web bookmarks file")]
        Bookmarks(#[source] gvdb::Error),
        /// A table GNOME Web's bookmarks file holds is missing.
        #[error("the bookmarks file has no table {0:?}, which GNOME Web's always has")]
        MissingTable(&'static str),
        /// The history's database is not one this reader reads.
        #[error("the history database is not read")]
        History(#[source] sqlite::Error),
        /// The history's visits name more addresses and titles than are
        /// taken.
        #[error("the history's visits name more than {LARGEST} bytes of addresses and titles")]
        TooMuch,
        /// The history's database lacks a column GNOME Web writes.
        #[error("the history database's table {table} has no column {column}")]
        MissingColumn {
            /// The table.
            table: &'static str,
            /// The column.
            column: &'static str,
        },
    }
}

/// What a GNOME Web profile holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    /// Every tag's name, those no bookmark has among them, by name.
    pub tags: Vec<String>,
    /// The bookmarks, in the order they were added.
    pub bookmarks: Vec<Bookmark>,
    /// The visits, in the order recorded.
    pub visits: Vec<Visit>,
    /// The visits of pages the history does not hold, not taken.
    pub orphaned_visits: usize,
}

/// The profile in `directory`: a file it does not have holds nothing.
///
/// # Errors
///
/// Where a file cannot be read or is none of GNOME Web's, or GNOME Web
/// still has its history open.
pub fn open(directory: &Path) -> Result<Profile, Error> {
    let log = directory.join(HISTORY_LOG);
    match fs::metadata(&log) {
        Ok(metadata) if metadata.len() > 0 => return Err(Error::Open { path: log }),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(Error::Io {
                role: LOG,
                path: log,
                source,
            });
        }
    }
    let mut profile = Profile::default();
    if let Some(bytes) = contents(&directory.join(BOOKMARKS), "bookmarks file")? {
        let read = bookmarks::read(&bytes)?;
        (profile.tags, profile.bookmarks) = (read.tags, read.bookmarks);
    }
    if let Some(bytes) = contents(&directory.join(HISTORY), "history database")? {
        let read = history::read(&bytes)?;
        (profile.visits, profile.orphaned_visits) = (read.visits, read.orphaned);
    }
    Ok(profile)
}

/// The contents of the file at `path`, the profile's `role`, none where
/// it is not there.
fn contents(path: &Path, role: &'static str) -> Result<Option<Vec<u8>>, Error> {
    let io = |source| Error::Io {
        role,
        path: path.to_owned(),
        source,
    };
    let length = match fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io(source)),
    };
    if length > LARGEST {
        return Err(Error::TooLarge {
            role,
            path: path.to_owned(),
            length,
        });
    }
    fs::read(path).map(Some).map_err(io)
}
