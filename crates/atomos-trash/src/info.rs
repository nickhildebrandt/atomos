// SPDX-License-Identifier: Apache-2.0

//! A trash information file, `$trash/info/<name>.trashinfo`: where the
//! file of the same name in `$trash/files` was, and when it was put in the
//! trash (the freedesktop.org Trash Specification 1.0, "Contents of a
//! trash directory").
//!
//! The file is a key file, read and written by the format's one reader and
//! writer, `atomos_desktop_entry::keyfile`, as GLib's `GKeyFile` reads it
//! (decision 0342): its lines, comments, groups, blanks and escapes are
//! that module's. What this module holds is only what the specification
//! says beyond the key file:
//!
//! - the first group is `[Trash Info]`;
//! - it holds two keys, each once and without a locale: `Path`, the
//!   original location, percent-encoded as RFC 3986 encodes a URI's path
//!   -- absolute for the home trash, relative to the top directory for a
//!   top directory's trash -- and `DeletionDate`, the local time
//!   `YYYY-MM-DDThh:mm:ss`;
//! - a key missing, or given twice, makes the file none -- where a key
//!   file's reader would take the last of two, a trash cannot tell which
//!   of two places a file came from;
//! - other groups, other keys and a key's translations are passed over,
//!   so that what another implementation writes reads.
//!
//! The percent-coding of `Path` is written out here, in [`Info::text`] and
//! the reader's decoding, for now: the desktop's one percent-coding,
//! `atomos_uri::percent` with its `TRASH_PATH` set, is on another line
//! than this crate's base (train J). Whichever of the two lands second
//! makes this crate depend on `atomos-uri` and deletes the two loops
//! (coretech-r5, 2026-12-27).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;

use atomos_desktop_entry::keyfile::{self, KeyFile, Value};
use jiff::civil::DateTime;

/// What an information file's name adds to the name of its file in
/// `files`.
pub const SUFFIX: &str = ".trashinfo";

/// The group an information file's keys are in.
const GROUP: &str = "Trash Info";

/// The kernel's `PATH_MAX`: the bytes of the longest path it takes, its
/// closing nought counted.
pub const PATH_MAX: usize = 4096;

/// Where a file was, and when it was put in the trash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Where it was: absolute, or relative to the top directory of the
    /// trash it is in.
    pub path: PathBuf,
    /// When it was put in the trash, in local time, to the second.
    pub deleted: DateTime,
}

/// Why a text is no information file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// Longer than [`Info::LONGEST`] bytes.
    #[error("it is {length} bytes long, more than an information file holds")]
    TooLong {
        /// How long.
        length: usize,
    },
    /// It is no key file.
    #[error("it is no key file")]
    KeyFile(#[source] keyfile::Error),
    /// Its first group is not `[Trash Info]`, or it has none.
    #[error("it does not begin with the group [Trash Info]")]
    Header,
    /// A key it must have is missing.
    #[error("its key {key} is missing")]
    Missing {
        /// The key.
        key: &'static str,
    },
    /// A key is there twice.
    #[error("its key {key} is there twice")]
    Repeated {
        /// The key.
        key: &'static str,
    },
    /// Its `Path` is empty, holds a nought, an escape no key file has, or
    /// a `%` not followed by two hexadecimal digits.
    #[error("its Path is no percent-encoded path")]
    Path,
    /// Its `Path` decodes to [`PATH_MAX`] bytes or more: no path the
    /// kernel takes, and longer than [`Info::text`] writes within
    /// [`Info::LONGEST`].
    #[error("its Path is {length} bytes long, more than a path holds")]
    PathTooLong {
        /// How long, decoded.
        length: usize,
    },
    /// Its `DeletionDate` holds an escape no key file has, or is no date
    /// and time `YYYY-MM-DDThh:mm:ss`.
    #[error("its DeletionDate is no date and time YYYY-MM-DDThh:mm:ss")]
    Date,
}

impl Info {
    /// The longest information file read: a path of [`PATH_MAX`] bytes,
    /// each percent-encoded, and room for the rest.
    pub const LONGEST: usize = 16 * 1024;

    /// The information file `text`: a key file (the module's words) whose
    /// first group is `[Trash Info]` and holds `Path` and `DeletionDate`
    /// once each.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying why it is none.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        if text.len() > Self::LONGEST {
            return Err(Malformed::TooLong { length: text.len() });
        }
        let file = keyfile::read(text).map_err(Malformed::KeyFile)?;
        if file.start_group() != Some(GROUP) {
            return Err(Malformed::Header);
        }
        let path = once(&file, "Path")?;
        let deleted = once(&file, "DeletionDate")?;
        Ok(Self {
            path: unescaped(&path.string().map_err(|_| Malformed::Path)?)?,
            deleted: date(&deleted.string().map_err(|_| Malformed::Date)?)?,
        })
    }

    /// The information file of this information, as the specification
    /// writes it, by the format's one writer: the path percent-encoded but
    /// for RFC 3986's unreserved characters and `/` ("escaped in the same
    /// way as a URI"), the date to the second.
    ///
    /// # Errors
    ///
    /// [`keyfile::Unwritable`] where the writer refuses a line, which a
    /// path so encoded and a date never make it.
    pub fn text(&self) -> Result<String, keyfile::Unwritable> {
        let mut path = String::new();
        for byte in self.path.as_os_str().as_bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~/".contains(byte) {
                path.push(char::from(*byte));
            } else {
                // Writing to a String cannot fail.
                let _ = write!(path, "%{byte:02X}");
            }
        }
        let deleted = self.deleted;
        let date = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            deleted.year(),
            deleted.month(),
            deleted.day(),
            deleted.hour(),
            deleted.minute(),
            deleted.second()
        );
        let pairs = [
            ("Path", Value::from_string(&path)?),
            ("DeletionDate", Value::from_string(&date)?),
        ];
        Ok(KeyFile::of_group(GROUP, pairs)?.to_string())
    }
}

/// The one value of `key` in `file`'s `[Trash Info]`, its translations
/// passed over.
fn once<'a>(file: &'a KeyFile, key: &'static str) -> Result<&'a Value, Malformed> {
    let mut given = file
        .pairs()
        .filter(|(group, pair)| *group == GROUP && pair.key() == key && pair.locale().is_none())
        .map(|(_, pair)| pair.value());
    let value = given.next().ok_or(Malformed::Missing { key })?;
    if given.next().is_some() {
        return Err(Malformed::Repeated { key });
    }
    Ok(value)
}

/// The path `value` percent-decodes to.
fn unescaped(value: &str) -> Result<PathBuf, Malformed> {
    let bytes = value.as_bytes();
    let mut path = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let digits = bytes.get(at + 1..at + 3).ok_or(Malformed::Path)?;
            let high = hexadecimal(digits[0]).ok_or(Malformed::Path)?;
            let low = hexadecimal(digits[1]).ok_or(Malformed::Path)?;
            path.push(high << 4 | low);
            at += 3;
        } else {
            path.push(byte);
            at += 1;
        }
    }
    if path.is_empty() || path.contains(&0) {
        return Err(Malformed::Path);
    }
    if path.len() >= PATH_MAX {
        return Err(Malformed::PathTooLong { length: path.len() });
    }
    Ok(PathBuf::from(OsString::from_vec(path)))
}

/// The value of the hexadecimal digit `digit`, either case.
fn hexadecimal(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// The date and time `value`, `YYYY-MM-DDThh:mm:ss`.
fn date(value: &str) -> Result<DateTime, Malformed> {
    let bytes = value.as_bytes();
    let shaped = bytes.len() == 19
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            _ => byte.is_ascii_digit(),
        });
    if !shaped {
        return Err(Malformed::Date);
    }
    let number = |range: std::ops::Range<usize>| -> i16 {
        bytes[range]
            .iter()
            .fold(0, |value, digit| value * 10 + i16::from(digit - b'0'))
    };
    let small = |range| i8::try_from(number(range)).map_err(|_| Malformed::Date);
    DateTime::new(
        number(0..4),
        small(5..7)?,
        small(8..10)?,
        small(11..13)?,
        small(14..16)?,
        small(17..19)?,
        0,
    )
    .map_err(|_| Malformed::Date)
}
