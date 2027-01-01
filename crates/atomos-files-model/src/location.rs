// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a person goes: the location the path bar's entry or the command
//! line names (`text_to_location` of `src/nautilus-location-entry.c` in
//! GNOME Files 52, with GIO's `g_file_parse_name`,
//! `g_file_resolve_relative_path` and `g_filename_from_uri` under it), and
//! the URI a location is written as (`g_filename_to_uri`, which
//! `atomos_uri::file::write` writes as GLib does).
//!
//! [`read`] takes the text without its leading and trailing ASCII white
//! space (`g_strstrip`), and then:
//!
//! - `~` and `~/` with what follows name the home folder and a place below
//!   it;
//! - `recent:`, `starred:` and `trash:`, with or without `//` and `/`
//!   after them, name the three views upstream has those URIs for;
//! - a `file:` URI names its path, percent-decoded, on this machine
//!   (`localhost` or no host), its query and fragment dropped, as GLib
//!   drops them -- read by atomos's one reader of a `file:` URI
//!   (`atomos_uri::file`, decision 0366);
//! - another scheme names nothing Files opens;
//! - an absolute path names itself, and any other text a path below the
//!   current folder.
//!
//! A path is made absolute and lexical: `.` taken out, `..` taking out the
//! component before it (none above the root), separators single and none
//! at the end -- without asking the file system, so that a link is not
//! resolved, as GIO resolves none.
//!
//! Departures from upstream:
//!
//! - F: `~` alone names the home folder. Upstream's entry hands only `~/`
//!   to the home folder and resolves a lone `~` against the current
//!   folder, to a folder named `~` there, though GIO's own
//!   `g_file_parse_name` takes `~` for home.
//! - F: two leading slashes are one. GLib keeps `//` at the start of a
//!   path, as POSIX leaves its meaning to the system; on Linux it is the
//!   root, and two spellings of one folder would be two locations.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use atomos_uri::file::{self, Host};

use crate::messages::{self, Text};

/// The longest path the kernel takes, in bytes, its ending zero included
/// (`PATH_MAX`): a path is at most one byte shorter.
pub const PATH_MAX: usize = 4096;

/// The longest text [`read`] reads, in bytes: a path of [`PATH_MAX`]
/// written with every byte escaped, and its scheme.
pub const LONGEST_TEXT: usize = 3 * PATH_MAX + 64;

/// A place Files shows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Location {
    /// A folder, by its absolute, lexical path.
    Folder(PathBuf),
    /// The files used recently (`recent:///`).
    Recent,
    /// The starred files (`starred:///`).
    Starred,
    /// The trash (`trash:///`).
    Trash,
}

atomos_error::error! {
    /// Why a text names no location.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is empty, or white space alone: it names nothing, and
        /// upstream's entry does nothing.
        #[error("the text is empty")]
        Empty,
        /// The text holds a zero character, which no path can.
        #[error("the text holds a zero character")]
        Zero,
        /// The text, or the path it names, is longer than a path may be.
        #[error("the location is longer than {PATH_MAX} bytes")]
        TooLong,
        /// A URI of a scheme Files does not open.
        #[error("{scheme:?} locations are not opened")]
        Scheme {
            /// The scheme, in lower case.
            scheme: String,
        },
        /// A `file:` URI of another machine.
        #[error("the file URI names the host {host:?}, not this machine")]
        Host {
            /// The host named.
            host: String,
        },
        /// A URI that is not written as its scheme is.
        #[error("the URI is malformed: {why}")]
        Malformed {
            /// What is wrong with it.
            why: &'static str,
        },
        /// A `file:` URI that the one reader of one refuses.
        #[error("the file URI is malformed")]
        File(#[source] file::Error),
    }
}

impl Error {
    /// What the person reads, where upstream says anything: an empty text
    /// is passed over in silence.
    #[must_use]
    pub fn text(&self) -> Option<Text> {
        match self {
            Self::Empty => None,
            Self::Scheme { scheme } => Some(Text::with(messages::UNSUPPORTED_SCHEME, &[scheme])),
            Self::Zero
            | Self::TooLong
            | Self::Host { .. }
            | Self::Malformed { .. }
            | Self::File(_) => Some(Text::of(messages::UNHANDLED_LOCATION)),
        }
    }
}

/// The location `text` names, read in the `current` folder of a person
/// whose home folder is `home` (both absolute).
///
/// # Errors
///
/// An [`Error`] where the text is empty, holds a zero character, is
/// longer than [`LONGEST_TEXT`] or names a path longer than a path may
/// be, is a URI of a scheme Files does not open or of another machine, or
/// is a malformed `file:` URI.
pub fn read(text: &str, current: &Path, home: &Path) -> Result<Location, Error> {
    if text.len() > LONGEST_TEXT {
        return Err(Error::TooLong);
    }
    let text = text.trim_matches(ascii_space);
    if text.is_empty() {
        return Err(Error::Empty);
    }
    if text.contains('\0') {
        return Err(Error::Zero);
    }
    let path = if text == "~" {
        lexical(home)
    } else if let Some(below) = text.strip_prefix("~/") {
        lexical(&home.join(below))
    } else if let Some(scheme) = scheme(text) {
        let rest = &text[scheme.len() + 1..];
        match scheme.as_str() {
            "file" => path_of_uri(text)?,
            "recent" | "starred" | "trash" => return view(&scheme, rest),
            _ => return Err(Error::Scheme { scheme }),
        }
    } else {
        lexical(&current.join(text))
    };
    if path.as_os_str().len() >= PATH_MAX {
        return Err(Error::TooLong);
    }
    Ok(Location::Folder(path))
}

/// The view a `recent:`, `starred:` or `trash:` URI names: the scheme with
/// nothing after it but `//` and `/`.
fn view(scheme: &str, rest: &str) -> Result<Location, Error> {
    if !matches!(rest, "" | "/" | "//" | "///") {
        return Err(Error::Malformed {
            why: "a view's URI names nothing below the view",
        });
    }
    Ok(match scheme {
        "recent" => Location::Recent,
        "starred" => Location::Starred,
        _ => Location::Trash,
    })
}

/// Whether `character` is white space as `g_ascii_isspace` says: space,
/// tab, line feed, vertical tab, form feed and carriage return.
fn ascii_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// The scheme `text` starts with, lowered, as `g_uri_peek_scheme` finds
/// one: a letter, then letters, digits, `+`, `-` and `.`, then a colon.
fn scheme(text: &str) -> Option<String> {
    let colon = text.find(':')?;
    let scheme = &text[..colon];
    let mut characters = scheme.chars();
    let first = characters.next()?;
    (first.is_ascii_alphabetic()
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        }))
    .then(|| scheme.to_ascii_lowercase())
}

/// The URI of a location: a folder's `file:` URI, escaped as
/// `g_filename_to_uri` escapes one ([`file::write`]), a view's own.
///
/// # Errors
///
/// [`file::NotAbsolute`] for a folder whose path is relative, which no
/// URI names, as `g_filename_to_uri` refuses it.
pub fn uri(location: &Location) -> Result<String, file::NotAbsolute> {
    match location {
        Location::Folder(path) => file::write(path),
        Location::Recent => Ok(RECENT.to_owned()),
        Location::Starred => Ok(STARRED.to_owned()),
        Location::Trash => Ok(TRASH.to_owned()),
    }
}

/// What the path bar shows typed for a location: a folder's path as a
/// person writes it, a view's own URI. It names every location, a folder
/// whose path is relative too, so it never fails.
#[must_use]
pub fn typed(location: &Location) -> String {
    match location {
        Location::Folder(path) => path.to_string_lossy().into_owned(),
        Location::Recent => RECENT.to_owned(),
        Location::Starred => STARRED.to_owned(),
        Location::Trash => TRASH.to_owned(),
    }
}

/// The URI of the view of recent files.
const RECENT: &str = "recent:///";

/// The URI of the view of starred files.
const STARRED: &str = "starred:///";

/// The URI of the Trash's view.
const TRASH: &str = "trash:///";

/// The absolute, lexical path a `file:` URI names, as GIO takes the path
/// (`g_local_vfs_get_file_for_uri`): a query and a fragment dropped first,
/// then the URI read by the one reader ([`file::read`]) -- the scheme in
/// any case, every escape decoded but none to a slash or a zero, every
/// other byte itself -- on this machine alone, a host of `localhost` or
/// none. A zero byte, which no C string -- GLib's URI -- holds, is refused
/// whether escaped or not: no path holds one.
///
/// # Errors
///
/// [`Error::Zero`] for a URI holding a zero byte, [`Error::File`] for a
/// text that is no such URI, [`Error::Host`] for one of another machine,
/// and [`Error::TooLong`] for a path longer than a path may be.
pub fn path_of_uri(uri: &str) -> Result<PathBuf, Error> {
    if uri.contains('\0') {
        return Err(Error::Zero);
    }
    let uri = uri.split(['?', '#']).next().unwrap_or_default();
    let read = file::read(uri).map_err(Error::File)?;
    if let Host::Named(host) = read.host {
        return Err(Error::Host { host });
    }
    let path = lexical(&read.path);
    if path.as_os_str().len() >= PATH_MAX {
        return Err(Error::TooLong);
    }
    Ok(path)
}

/// Whether a `file:` URI can name `path` and [`path_of_uri`] read it back:
/// it is absolute, holds no zero byte and is shorter than [`PATH_MAX`]. A
/// path that is not is no file of this machine's.
#[must_use]
pub fn nameable(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    path.is_absolute() && !bytes.contains(&0) && bytes.len() < PATH_MAX
}

/// `path` made lexical, as an absolute path: `.` and empty components
/// taken out, `..` taking out the one before it -- none above the root.
#[must_use]
pub fn lexical(path: &Path) -> PathBuf {
    let mut components: Vec<&[u8]> = Vec::new();
    for component in path.as_os_str().as_bytes().split(|&byte| byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." => {
                components.pop();
            }
            name => components.push(name),
        }
    }
    let mut bytes = Vec::with_capacity(path.as_os_str().len() + 1);
    for component in &components {
        bytes.push(b'/');
        bytes.extend_from_slice(component);
    }
    if bytes.is_empty() {
        bytes.push(b'/');
    }
    PathBuf::from(OsString::from_vec(bytes))
}
