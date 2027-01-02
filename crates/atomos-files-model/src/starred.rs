// SPDX-License-Identifier: GPL-3.0-or-later

//! The files a person starred. Upstream keeps them in the `TinySPARQL`
//! database of its indexer (`src/nautilus-tag-manager.c`: each a
//! `nautilus:File` with `nautilus:starred true`); atomos runs no indexer,
//! and keeps them in a file of its own: one `file:` URI a line, as
//! [`atomos_uri::file::write`] writes it, in the order of the paths.
//!
//! What upstream decides is kept: a file is starred by its absolute path;
//! only a file below the home folder may be starred ([`starrable`],
//! `nautilus_tag_manager_can_star_contents`); and a file moved or renamed
//! keeps its star, as does every file below a folder moved or renamed
//! (`nautilus_tag_manager_update_moved_uris`). The file is replaced whole
//! ([`atomos_syscall_process::replacement::replace`]), so that a crash leaves the old list
//! or the new, never half of one.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::location;

/// The most files starred.
pub const MOST_STARRED: usize = 100_000;

/// The longest line read, in bytes: a path of `PATH_MAX` with every byte
/// escaped, and its scheme.
pub const LONGEST_LINE: usize = location::LONGEST_TEXT;

/// The longest file read, in bytes.
pub const LONGEST_TEXT: usize = 64 << 20;

atomos_error::error! {
    /// Why the starred files could not be read or written.
    #[derive(Debug)]
    pub enum Error {
        /// A line is no `file:` URI of this machine.
        #[error("line {line} names no file")]
        Line {
            /// The line, from one.
            line: usize,
            /// Why the line names no file.
            #[source]
            source: location::Error,
        },
        /// A line is longer than [`LONGEST_LINE`].
        #[error("line {line} is longer than {LONGEST_LINE} bytes")]
        LongLine {
            /// The line, from one.
            line: usize,
        },
        /// The text names more than [`MOST_STARRED`] files, or is longer than
        /// [`LONGEST_TEXT`].
        #[error("the list is longer than {MOST_STARRED} files or {LONGEST_TEXT} bytes")]
        TooLong,
        /// The file is not text.
        #[error("the list is not UTF-8 text")]
        NotText,
        /// The path to save the list at is not absolute, or is the root: kept
        /// for the caller, never said, as it lies in the person's home
        /// (CONTRIBUTING §12d).
        #[error("the place given the starred list names no folder to write it in")]
        NoFolder {
            /// The path.
            path: PathBuf,
        },
        /// A starred path is relative, which no `file:` URI names.
        #[error(transparent)]
        Unnamed(#[from] atomos_uri::file::NotAbsolute),
        /// The file could not be read or written: its path kept for the
        /// caller, never said (CONTRIBUTING §12d).
        #[error("the starred list could not be read or written")]
        Io {
            /// The file, or the folder it is written in.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
    }
}

/// The one change of the list kept at a time in this process: two changes
/// at once -- a star while a move carries others -- would each read the
/// list, and the later write would lose the earlier's change.
static CHANGING: Mutex<()> = Mutex::new(());

/// The starred files: absolute, lexical paths, in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Starred {
    /// The paths.
    paths: BTreeSet<PathBuf>,
}

impl Starred {
    /// The list `text` holds: a `file:` URI a line, blank lines passed
    /// over, the last line with or without a line feed.
    ///
    /// # Errors
    ///
    /// An [`Error`] for a line that is no `file:` URI of this machine or is
    /// longer than [`LONGEST_LINE`], and for a text of more than
    /// [`MOST_STARRED`] files or [`LONGEST_TEXT`] bytes.
    pub fn read(text: &str) -> Result<Self, Error> {
        if text.len() > LONGEST_TEXT {
            return Err(Error::TooLong);
        }
        let mut paths = BTreeSet::new();
        for (index, uri) in text.split('\n').enumerate() {
            let line = index + 1;
            if uri.is_empty() {
                continue;
            }
            if uri.len() > LONGEST_LINE {
                return Err(Error::LongLine { line });
            }
            let path = location::path_of_uri(uri).map_err(|source| Error::Line { line, source })?;
            paths.insert(path);
            if paths.len() > MOST_STARRED {
                return Err(Error::TooLong);
            }
        }
        Ok(Self { paths })
    }

    /// The text of the list, which [`Starred::read`] reads back the same.
    ///
    /// # Errors
    ///
    /// [`atomos_uri::file::NotAbsolute`] for a relative path, which no
    /// list holds: [`Starred::star`], [`Starred::moved`] and
    /// [`Starred::read`] keep only paths a `file:` URI names.
    pub fn text(&self) -> Result<String, atomos_uri::file::NotAbsolute> {
        self.paths
            .iter()
            .map(|path| atomos_uri::file::write(path).map(|uri| uri + "\n"))
            .collect()
    }

    /// The list kept at `path`; none starred where there is no file. Read
    /// through the one bounded read (`atomos_syscall_process::bounded`) to
    /// [`LONGEST_TEXT`].
    ///
    /// # Errors
    ///
    /// An [`Error`] where the file cannot be read, is longer than
    /// [`LONGEST_TEXT`], is not text, or does not read as a list.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let io = |source| Error::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(io(error)),
        };
        let most = u64::try_from(LONGEST_TEXT).unwrap_or(u64::MAX);
        let text = match bounded::read_text(file, most) {
            Ok(text) => text,
            Err(bounded::Unreadable::Read(bounded::Error::Longer { .. })) => {
                return Err(Error::TooLong);
            }
            Err(bounded::Unreadable::NoText { .. }) => return Err(Error::NotText),
            Err(bounded::Unreadable::Read(bounded::Error::Unread { source, .. })) => {
                return Err(io(source));
            }
        };
        Self::read(&text)
    }

    /// Writes the list to `path`, replacing it whole, its owner's alone.
    ///
    /// # Errors
    ///
    /// [`Error::NoFolder`] where `path` is relative or the root, and
    /// [`Error::Io`] where the file or its folder could not be written.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let Some(folder) = path.parent().filter(|parent| parent.is_absolute()) else {
            return Err(Error::NoFolder {
                path: path.to_path_buf(),
            });
        };
        let text = self.text()?;
        let io = |source| Error::Io {
            path: folder.to_path_buf(),
            source,
        };
        // The person's data folder of Files is made on the first star,
        // theirs alone.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)
            .map_err(io)?;
        replace(
            path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(text.as_bytes()),
        )
        .map_err(io)
    }

    /// Changes the list kept at `path` by `change`: read, changed and
    /// written while no other change in this process runs, and written
    /// only where `change` changed it. Every change of the list kept goes
    /// through here.
    ///
    /// # Errors
    ///
    /// Those of [`Starred::load`] and [`Starred::save`].
    pub fn change(path: &Path, change: impl FnOnce(&mut Self)) -> Result<(), Error> {
        let _changing = CHANGING.lock().unwrap_or_else(PoisonError::into_inner);
        let mut kept = Self::load(path)?;
        let before = kept.clone();
        change(&mut kept);
        if kept == before {
            return Ok(());
        }
        kept.save(path)
    }

    /// Whether `path` is starred.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        self.paths.contains(&location::lexical(path))
    }

    /// Stars `path`, made lexical; whether it was not starred before. A
    /// path no `file:` URI names ([`location::nameable`]: relative, with a
    /// zero byte, or too long), or one past [`MOST_STARRED`], is not
    /// starred: the list never holds what [`Starred::read`] refuses.
    pub fn star(&mut self, path: &Path) -> bool {
        // Made lexical, a relative path would read as one below the root.
        if !path.is_absolute() || self.paths.len() >= MOST_STARRED {
            return false;
        }
        let path = location::lexical(path);
        location::nameable(&path) && self.paths.insert(path)
    }

    /// Takes the star from `path`; whether it had one.
    pub fn unstar(&mut self, path: &Path) -> bool {
        self.paths.remove(&location::lexical(path))
    }

    /// The starred paths, in order.
    pub fn iter(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().map(PathBuf::as_path)
    }

    /// How many files are starred.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Whether no file is starred.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// What was at `from` is now at `to`: its star, and those of the files
    /// below it, move with it.
    pub fn moved(&mut self, from: &Path, to: &Path) {
        let from = location::lexical(from);
        let to = location::lexical(to);
        let moving: Vec<PathBuf> = self
            .paths
            .iter()
            .filter(|path| path.starts_with(&from))
            .cloned()
            .collect();
        for path in moving {
            self.paths.remove(&path);
            let below = path.strip_prefix(&from).unwrap_or(Path::new(""));
            // A file moved where no `file:` URI names it -- deeper than a
            // path may be -- keeps no star.
            let moved = location::lexical(&to.join(below));
            if location::nameable(&moved) {
                self.paths.insert(moved);
            }
        }
    }
}

/// Whether `path` may be starred by a person whose home folder is `home`:
/// it is below the home folder (upstream keeps the database small so).
#[must_use]
pub fn starrable(path: &Path, home: &Path) -> bool {
    let path = location::lexical(path);
    let home = location::lexical(home);
    path != home && path.starts_with(&home)
}
