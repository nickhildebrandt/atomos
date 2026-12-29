// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `loupe`: `src/file_model.rs`, `src/widgets/image_view.rs`; the pictures told by the
//! decode helper's formats and ordered by the desktop's one order of names, without a widget.
//!
//! The pictures beside the one opened, and the steps between them: Loupe's
//! `src/file_model.rs`, which lists the opened file's folder and
//! sorts it by name, and the navigation of `src/widgets/image_view.rs`,
//! which steps to the previous and the next picture, the first and the
//! last. The step to a neighbour after a trash comes with the trash, a
//! later slice.
//!
//! - **Which files:** those the decode helper reads -- JPEG and PNG
//!   (`atomos_picture::protocol::Format`) -- told by their names'
//!   extensions, as the desktop entry's types offer them; a hidden file
//!   (its name starting with a dot) is left out, as Loupe leaves it out.
//!   The file opened is always in the folder, whatever its name, as Loupe
//!   keeps the file it was given.
//! - **Their order:** names as a person reads them, by the order Files
//!   lists them in, `atomos_matching::compare_file_names` -- the desktop's
//!   one order of names (decision 0205, 5.), as GLib documents the
//!   filename collation Loupe sorts by --, each name's key made once; two
//!   names that read alike are ordered by their bytes, so the order is
//!   total and the same whatever order the folder lists in (CONTRIBUTING
//!   §5d rule 41).
//! - **The steps** stop at the ends: there is no previous picture of the
//!   first, nor a next of the last (Loupe does not wrap round).
//! - **Bounded** (the rulebook, R4.6): a folder of more than
//!   [`MOST_ENTRIES`] entries is not walked further, and its picture is
//!   shown alone -- a bound that every order of the listing meets alike,
//!   so it decides the same whatever order the entries come in.
//!
//! The folder is read once, when a picture is opened; a later change to it
//! is the program's to read again.

use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_matching::file_collation_key;

/// The most entries a folder is walked for: past them the picture opened is
/// shown alone (R4.6).
pub const MOST_ENTRIES: usize = 100_000;

/// The extensions of the formats the decode helper reads, in lower case:
/// JPEG's and PNG's.
const EXTENSIONS: [&str; 5] = ["jpg", "jpeg", "jpe", "jfif", "png"];

/// Whether a file of `name` is a picture the viewer steps to: not hidden,
/// and of an extension of a format the decode helper reads (JPEG, PNG),
/// in any case.
#[must_use]
pub fn is_picture_name(name: &OsStr) -> bool {
    if name.as_bytes().first() == Some(&b'.') {
        return false;
    }
    Path::new(name)
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| {
            EXTENSIONS
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        })
}

/// A step between the pictures of a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// To the picture before the one shown.
    Previous,
    /// To the picture after it.
    Next,
    /// To the folder's first picture.
    First,
    /// To its last.
    Last,
}

/// The pictures of a folder in order, and the one shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// The folder.
    directory: PathBuf,
    /// The pictures' names, in order; never empty.
    names: Vec<OsString>,
    /// Where the one shown is among them.
    current: usize,
}

impl Folder {
    /// The pictures of the folder `file` is in, `file` the one shown: the
    /// folder listed -- its regular files and links, never its folders --,
    /// or `file` alone where the folder holds more than [`MOST_ENTRIES`]
    /// entries.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a path that names no file in a
    /// folder; what listing the folder answered.
    pub fn read(file: &Path) -> Result<Self, io::Error> {
        let (Some(directory), Some(current)) = (file.parent(), file.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} names no file in a folder", file.display()),
            ));
        };
        let directory = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };
        let mut names = Vec::new();
        for (counted, entry) in std::fs::read_dir(directory)?.enumerate() {
            if counted == MOST_ENTRIES {
                return Ok(Self::of_names(directory.to_path_buf(), [], current));
            }
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                names.push(entry.file_name());
            }
        }
        Ok(Self::of_names(directory.to_path_buf(), names, current))
    }

    /// The pictures among `names` in `directory`, `current` the one shown
    /// and kept whatever its name, in the order a person reads them, each
    /// once.
    #[must_use]
    pub fn of_names(
        directory: PathBuf,
        names: impl IntoIterator<Item = OsString>,
        current: &OsStr,
    ) -> Self {
        let mut keyed: Vec<Keyed> = names
            .into_iter()
            .filter(|name| name.as_os_str() == current || is_picture_name(name))
            .chain(std::iter::once(current.to_os_string()))
            .map(Keyed::of)
            .collect();
        keyed.sort_by(Keyed::ordered);
        let mut names: Vec<OsString> = keyed.into_iter().map(|keyed| keyed.name).collect();
        names.dedup();
        let current = names
            .iter()
            .position(|name| name.as_os_str() == current)
            .unwrap_or(0);
        Self {
            directory,
            names,
            current,
        }
    }

    /// The folder of `file` alone: what is shown where its folder could not
    /// be read. Its directory is `file`'s parent -- none where it has none
    /// --, and its one picture `file`'s name, or `file` itself where it
    /// names none, so that [`current`](Self::current) is `file`.
    #[must_use]
    pub fn alone(file: &Path) -> Self {
        let (directory, name) = match (file.parent(), file.file_name()) {
            (Some(directory), Some(name)) => (directory.to_path_buf(), name.to_os_string()),
            _ => (PathBuf::new(), file.as_os_str().to_os_string()),
        };
        Self {
            directory,
            names: vec![name],
            current: 0,
        }
    }

    /// The picture at `path` made the one shown, where it is one of the
    /// folder's -- its path the folder's own joined with a name it holds --
    /// and whether it is; nothing changes where it is not.
    pub fn moved_to(&mut self, path: &Path) -> bool {
        let Some(index) = self
            .names
            .iter()
            .position(|name| self.directory.join(name) == path)
        else {
            return false;
        };
        self.current = index;
        true
    }

    /// The picture shown.
    #[must_use]
    pub fn current(&self) -> PathBuf {
        self.directory.join(&self.names[self.current])
    }

    /// Where the picture shown is, from 0, and how many pictures there are.
    #[must_use]
    pub fn position(&self) -> (usize, usize) {
        (self.current, self.names.len())
    }

    /// The picture `step` leads to, if it leads to another than the one
    /// shown.
    #[must_use]
    pub fn neighbour(&self, step: Step) -> Option<PathBuf> {
        self.index(step)
            .map(|index| self.directory.join(&self.names[index]))
    }

    /// The picture `step` leads to, now the one shown, if it leads to
    /// another; nothing changes where it does not.
    pub fn step(&mut self, step: Step) -> Option<PathBuf> {
        let index = self.index(step)?;
        self.current = index;
        Some(self.current())
    }

    /// The index `step` leads to, if another than the current one.
    fn index(&self, step: Step) -> Option<usize> {
        let last = self.names.len() - 1;
        let index = match step {
            Step::Previous => self.current.checked_sub(1)?,
            Step::Next => self.current + 1,
            Step::First => 0,
            Step::Last => last,
        };
        (index <= last && index != self.current).then_some(index)
    }
}

/// A name as the folder's sort reads it: the name and its key in the
/// order Files lists names in, made once of its text -- a byte that is no
/// UTF-8 read as U+FFFD.
struct Keyed {
    /// The name.
    name: OsString,
    /// Its text's key, whose bytes order as Files orders the names.
    key: String,
}

impl Keyed {
    /// `name` with its key.
    fn of(name: OsString) -> Self {
        let key = file_collation_key(&name.to_string_lossy());
        Self { name, key }
    }

    /// The order of two names: as Files lists them, then by their bytes.
    fn ordered(one: &Self, other: &Self) -> Ordering {
        one.key
            .cmp(&other.key)
            .then_with(|| one.name.as_bytes().cmp(other.name.as_bytes()))
    }
}
