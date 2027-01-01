// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The one bounded read of atomos (CONTRIBUTING §5d rule 28, roadmap
//! M3.403): a file or a stream read to a bound its caller names, holding
//! no more than the bound and one byte whatever the source holds -- a file
//! of gigabytes named where a small one belongs, `/dev/zero`, a named pipe
//! whose writer never stops -- and refused, saying the bound, where it holds
//! more ([`read`], [`read_text`]; [`read_file`] and [`read_file_text`] for a
//! path, which they open as the standard library opens and name in their
//! refusal). A caller that judges a file by its descriptor first -- opened
//! through no link and without waiting ([`crate::file::READ_UNFOLLOWED`]),
//! its type asked -- opens it its own way and hands the file to [`read`].
//!
//! Its one other mode is a prefix ([`prefix`]): the first bytes of a source
//! to a bound, and nothing past it read -- the bytes a type is told by, the
//! head of a long output a note shows; what lies beyond is no refusal there
//! but not read at all.
//!
//! Memory grows with what arrives, never with the bound: the buffer starts
//! small, doubles as it fills, and is never made larger than the bound and
//! one byte (`fill`), so that a large bound costs nothing for a small file
//! and a source without end costs the bound.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The room a read starts with, before a byte has come: a page's worth,
/// which most of what is read fits in.
const FIRST: usize = 4096;

atomos_error::error! {
    /// What a bounded read could not give.
    #[derive(Debug)]
    pub enum Error {
        /// The source holds more than the bound: what it held was read to one
        /// byte past the bound, and no further.
        #[error("{} holds more than the {most} bytes it is read to", Shown(place.as_deref()))]
        Longer {
            /// The file read, where it was read by its path.
            place: Option<PathBuf>,
            /// The bound.
            most: u64,
        },
        /// The source could not be opened or read.
        #[error("{} could not be read", Shown(place.as_deref()))]
        Unread {
            /// The file read, where it was read by its path.
            place: Option<PathBuf>,
            /// What the system answered.
            #[source]
            source: io::Error,
        },
    }
}

impl Error {
    /// What the system answered, where it was the system that refused: a
    /// caller that takes a file not there for none asks it.
    #[must_use]
    pub fn kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Unread { source, .. } => Some(source.kind()),
            Self::Longer { .. } => None,
        }
    }

    /// The same refusal, naming the file `place` it was read from: for a
    /// caller that opened the file its own way and handed it to [`read`].
    #[must_use]
    pub fn at(self, place: &Path) -> Self {
        let place = Some(place.to_path_buf());
        match self {
            Self::Longer { most, .. } => Self::Longer { place, most },
            Self::Unread { source, .. } => Self::Unread { place, source },
        }
    }
}

impl From<Error> for io::Error {
    /// The refusal as the standard library's error, for a caller whose
    /// errors are its: the system's own answer as it came, a source longer
    /// than its bound as `InvalidData`, saying the bound.
    fn from(error: Error) -> Self {
        match error {
            Error::Unread { source, .. } => source,
            Error::Longer { .. } => Self::new(io::ErrorKind::InvalidData, error),
        }
    }
}

atomos_error::error! {
    /// What a bounded read of text could not give: what [`read`] refuses, or
    /// bytes that are no text.
    #[derive(Debug)]
    pub enum Unreadable {
        /// The bytes could not be read to their bound ([`Error`]).
        #[error(transparent)]
        Read(#[from] Error),
        /// The source held no more than the bound, but is no UTF-8 text.
        #[error("{} is no UTF-8 text", Shown(place.as_deref()))]
        NoText {
            /// The file read, where it was read by its path.
            place: Option<PathBuf>,
        },
    }
}

impl Unreadable {
    /// What the system answered, where it was the system that refused, as
    /// [`Error::kind`].
    #[must_use]
    pub fn kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Read(error) => error.kind(),
            Self::NoText { .. } => None,
        }
    }

    /// The same refusal, naming the file `place` it was read from, as
    /// [`Error::at`].
    #[must_use]
    pub fn at(self, place: &Path) -> Self {
        match self {
            Self::Read(error) => Self::Read(error.at(place)),
            Self::NoText { .. } => Self::NoText {
                place: Some(place.to_path_buf()),
            },
        }
    }
}

impl From<Unreadable> for io::Error {
    /// The refusal as the standard library's error, as [`Error`]'s; bytes
    /// that are no text as `InvalidData`.
    fn from(error: Unreadable) -> Self {
        match error {
            Unreadable::Read(error) => error.into(),
            Unreadable::NoText { .. } => Self::new(io::ErrorKind::InvalidData, error),
        }
    }
}

/// How a refusal names what it read: the file by its path, a stream or a
/// file handed over without its path as the source.
struct Shown<'a>(Option<&'a Path>);

impl std::fmt::Display for Shown<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(place) => write!(formatter, "{}", place.display()),
            None => formatter.write_str("the source"),
        }
    }
}

/// What `source` holds, where it holds no more than `most` bytes: read to
/// one byte past `most` and no further, so that no more than `most` and one
/// byte are ever held, an interrupted read read again.
///
/// # Errors
///
/// [`Error::Longer`] where it holds more than `most` bytes;
/// [`Error::Unread`] where a read failed.
pub fn read(source: impl Read, most: u64) -> Result<Vec<u8>, Error> {
    let held = fill(source, most.saturating_add(1)).map_err(|source| Error::Unread {
        place: None,
        source,
    })?;
    if u64::try_from(held.len()).unwrap_or(u64::MAX) > most {
        return Err(Error::Longer { place: None, most });
    }
    Ok(held)
}

/// What `source` holds, as [`read`] reads it, as text.
///
/// # Errors
///
/// As [`read`], in [`Unreadable::Read`]; [`Unreadable::NoText`] where what
/// it holds is no UTF-8.
pub fn read_text(source: impl Read, most: u64) -> Result<String, Unreadable> {
    String::from_utf8(read(source, most)?).map_err(|_| Unreadable::NoText { place: None })
}

/// What the file at `path` holds, opened as the standard library opens --
/// for reading, through a link at its name to the file it leads to -- and
/// read as [`read`] reads it.
///
/// # Errors
///
/// As [`read`], naming `path`; [`Error::Unread`] where it cannot be opened.
pub fn read_file(path: &Path, most: u64) -> Result<Vec<u8>, Error> {
    std::fs::File::open(path)
        .map_err(|source| Error::Unread {
            place: None,
            source,
        })
        .and_then(|file| read(file, most))
        .map_err(|error| error.at(path))
}

/// What the file at `path` holds, as [`read_file`] reads it, as text.
///
/// # Errors
///
/// As [`read_file`], in [`Unreadable::Read`]; [`Unreadable::NoText`] where
/// what it holds is no UTF-8.
pub fn read_file_text(path: &Path, most: u64) -> Result<String, Unreadable> {
    String::from_utf8(read_file(path, most)?).map_err(|_| Unreadable::NoText {
        place: Some(path.to_path_buf()),
    })
}

/// The first `most` bytes of `source`, or all it holds where it holds
/// fewer: nothing past them is read, and what lies there is no refusal.
/// For a reader that needs a source's beginning alone -- the bytes a type
/// is told by, the head of an output too long to show whole.
///
/// # Errors
///
/// What the system answered where a read failed.
pub fn prefix(source: impl Read, most: u64) -> Result<Vec<u8>, io::Error> {
    fill(source, most)
}

/// What `source` holds, to `limit` bytes at most: the buffer made larger
/// only as it fills, doubling from [`FIRST`] and never past `limit`, the
/// room it grows by zeroed once, each read handed the room left and an
/// interrupted read read again.
fn fill(mut source: impl Read, limit: u64) -> Result<Vec<u8>, io::Error> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut held: Vec<u8> = Vec::new();
    let mut filled = 0;
    while filled < limit {
        if filled == held.len() {
            let larger = filled.saturating_mul(2).max(FIRST).min(limit);
            held.reserve_exact(larger - filled);
            held.resize(larger, 0);
        }
        match source.read(&mut held[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    held.truncate(filled);
    Ok(held)
}

#[cfg(test)]
mod tests;
