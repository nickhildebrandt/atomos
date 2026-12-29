// SPDX-License-Identifier: GPL-3.0-or-later

//! The trash, as the freedesktop.org Trash Specification 1.0 lays it out:
//! the home trash, `$XDG_DATA_HOME/Trash`, a folder `files` of what was put
//! in it and a folder `info` of a `.trashinfo` file each that says where it
//! was and when it was put there ([`Info`]).
//!
//! A file is put in the trash as GIO puts it (`g_local_file_trash`): the
//! information file is made first, under a name free in `info` --
//! `O_EXCL`, so that two programs putting a file in at once never share
//! one -- written whole and synced, and only then is the file renamed into
//! `files` under the same name, never over what is there: a crash between
//! the two leaves an information file whose file is still in its place,
//! which a reader passes over, and never a file in the trash whose origin
//! nobody knows. The name is the file's own, `name.2.ext` and on where it
//! is taken (GIO's `get_unique_filename`). A file on another file system
//! than the trash is refused ([`Error::OtherFileSystem`]): the trash of
//! its own a mounted file system keeps (`.Trash-$uid`) is a later row.
//!
//! Nothing in the trash is followed: `Trash`, `files` and `info` are opened
//! through no link, and each name in them is reached, read and removed from
//! its folder's descriptor, a folder emptied name by name through no link
//! (`CVE-2026-111802`, where emptying a crafted trash deleted files
//! elsewhere). A file is restored never over what is at its place
//! ([`Error::Occupied`]).
//!
//! A name in the trash is taken again once what had it is gone, so an undo
//! restores what it put there only while that entry's information still
//! says the place and the deletion date the record keeps
//! ([`Error::Replaced`]): emptied by another program and taken by another
//! file, the name restores nothing. Emptying deletes each file in `files`
//! with its own information file and no other: an information file
//! without its file may be another program's put under way, which writes
//! the information first and renames the file in after it.
//!
//! The deletion date is the person's local time, which the caller reads
//! from its clock and time zone (`jiff`'s `Zoned::now`) and hands in: the
//! model reads no clock.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_desktop_entry::keyfile::{self, KeyFile, Value};
use atomos_gettext::Message;
use atomos_syscall::fs::{AtFlags, Mode, OFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use jiff::civil::DateTime;

use crate::conflict::{NAME_MAX, TRIES};
use crate::messages::{self, Text};
use crate::operation::{self, Bounds};

/// The heading when a file could not be put in the trash (51.2's, the
/// rulebook, R9.5).
pub const ERROR_WHILE_TRASHING: Message = Message::new("Error while moving files to trash.");

/// Why a file could not be restored from the trash.
pub const CANNOT_BE_RESTORED: Message = Message::new("The item cannot be restored from trash");

/// An entry whose information does not say where it was, `%s` its name;
/// upstream's message ends with a blank.
pub const COULD_NOT_DETERMINE_ORIGINAL: Message =
    Message::new("Could not determine original location of \u{201c}%s\u{201d} ");

/// What an information file's name adds to its file's.
pub(crate) const INFO_SUFFIX: &str = ".trashinfo";

/// The group an information file's keys are in.
const GROUP: &str = "Trash Info";

/// Where a file was, and when it was put in the trash: a `.trashinfo`
/// file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Where it was: absolute, or relative to the folder the trash is in
    /// (the specification's `Path`, percent-decoded).
    pub path: PathBuf,
    /// When it was put in the trash, in local time, to the second.
    pub deleted: DateTime,
}

/// Why an information file is no information file.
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
    /// Its first group is not `[Trash Info]`.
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
    /// Its `Path` is empty, holds a nought, an escape no key file has, or a
    /// `%` not followed by two hexadecimal digits.
    #[error("its Path is no percent-encoded path")]
    Path,
    /// Its `DeletionDate` holds an escape no key file has, or is no date
    /// and time `YYYY-MM-DDThh:mm:ss`.
    #[error("its DeletionDate is no date and time YYYY-MM-DDThh:mm:ss")]
    Date,
}

impl Info {
    /// The longest information file read: a path of `PATH_MAX` bytes each
    /// percent-encoded, and room for the rest.
    pub const LONGEST: usize = 16 * 1024;

    /// The information file `text`, the specification's format: a key file
    /// read as GLib reads it, by the one reader of the format
    /// (`atomos_desktop_entry::keyfile`, decision 0342), whose first group
    /// is `[Trash Info]` and holds `Path` and `DeletionDate` once each,
    /// their escapes taken out; keys of other groups and other keys of it
    /// passed over.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying why.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        if text.len() > Self::LONGEST {
            return Err(Malformed::TooLong { length: text.len() });
        }
        let file = keyfile::read(text).map_err(Malformed::KeyFile)?;
        if file.start_group() != Some(GROUP) {
            return Err(Malformed::Header);
        }
        let given = |key: &str| -> Vec<&Value> {
            file.pairs()
                .filter(|(group, pair)| {
                    *group == GROUP && pair.key() == key && pair.locale().is_none()
                })
                .map(|(_, pair)| pair.value())
                .collect()
        };
        let (paths, dates) = (given("Path"), given("DeletionDate"));
        for (key, values) in [("Path", &paths), ("DeletionDate", &dates)] {
            if values.len() > 1 {
                return Err(Malformed::Repeated { key });
            }
        }
        let path = paths.first().ok_or(Malformed::Missing { key: "Path" })?;
        let deleted = dates.first().ok_or(Malformed::Missing {
            key: "DeletionDate",
        })?;
        Ok(Self {
            path: decoded(&path.string().map_err(|_| Malformed::Path)?)?,
            deleted: date(&deleted.string().map_err(|_| Malformed::Date)?)?,
        })
    }

    /// The information file of this information, as the specification
    /// writes it, written by the one writer of the format (decision 0342):
    /// the path percent-encoded but for the letters, digits, `-._~` and
    /// `/`, the date to the second.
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
        let path = Value::from_string(&path)?;
        let date = Value::from_string(&date)?;
        Ok(KeyFile::of_group(GROUP, [("Path", path), ("DeletionDate", date)])?.to_string())
    }
}

/// The path `value` percent-decodes to.
fn decoded(value: &str) -> Result<PathBuf, Malformed> {
    let bytes = value.as_bytes();
    let mut path = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let digits = bytes
                .get(at + 1..at + 3)
                .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                .ok_or(Malformed::Path)?;
            let text = std::str::from_utf8(digits).map_err(|_| Malformed::Path)?;
            path.push(u8::from_str_radix(text, 16).map_err(|_| Malformed::Path)?);
            at += 3;
        } else {
            path.push(byte);
            at += 1;
        }
    }
    if path.is_empty() || path.contains(&0) {
        return Err(Malformed::Path);
    }
    Ok(PathBuf::from(OsString::from_vec(path)))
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

/// A file put in the trash: where it was, where it is now, its
/// information file, and the deletion date that says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trashed {
    /// Where it was.
    pub original: PathBuf,
    /// Where it is in the trash's `files`.
    pub file: PathBuf,
    /// Its information file in the trash's `info`.
    pub info: PathBuf,
    /// When it was put in the trash, in local time, to the second, as its
    /// information file says.
    pub deleted: DateTime,
}

/// One thing in the trash, as the Trash view lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    /// Its name in the trash's `files`.
    pub name: OsString,
    /// Its path there.
    pub file: PathBuf,
    /// The path of its information file, there or not.
    pub info_file: PathBuf,
    /// Its information, where its information file is there and reads.
    pub info: Option<Info>,
    /// Where it was, absolute, where its information says.
    pub original: Option<PathBuf>,
}

/// What the trash holds, in the order of the names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Contents {
    /// The first entries, as many as were asked for.
    pub entries: Vec<TrashEntry>,
    /// Whether there are more.
    pub truncated: bool,
}

/// Why the trash could not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The person cancelled it.
    #[error("emptying the trash was cancelled")]
    Cancelled,
    /// A path that is not absolute: where it was could not be said.
    #[error("{} is no absolute path", path.display())]
    Relative {
        /// The path.
        path: PathBuf,
    },
    /// A path that names no file in a folder.
    #[error("{} names no file in a folder", path.display())]
    Unnamed {
        /// The path.
        path: PathBuf,
    },
    /// The file is on another file system than the home trash.
    #[error(
        "{} is on another file system than the home trash, and the trash of its own file system is not kept yet",
        path.display()
    )]
    OtherFileSystem {
        /// The file.
        path: PathBuf,
    },
    /// Something is at the place a file would be restored to.
    #[error("{} is there already, and nothing is restored over it", path.display())]
    Occupied {
        /// The place.
        path: PathBuf,
    },
    /// A path that is not in this trash.
    #[error("{} is not in the trash", path.display())]
    NotInTrash {
        /// The path.
        path: PathBuf,
    },
    /// An entry whose information does not say where it was.
    #[error("the trash's {} has no information that says where it was", path.display())]
    NoInfo {
        /// The entry's path in the trash.
        path: PathBuf,
    },
    /// What is in the trash under a record's name is no longer what the
    /// record put there: its information is gone, does not read, or says
    /// another place or deletion date.
    #[error(
        "{} is no longer what was put in the trash: its information is gone or says another place or time",
        path.display()
    )]
    Replaced {
        /// The entry's path in the trash.
        path: PathBuf,
    },
    /// No free name was found in the trash.
    #[error("no free name was found in the trash for {}", path.display())]
    NoFreeName {
        /// The file.
        path: PathBuf,
    },
    /// The system refused what the trash did.
    #[error("could not {step} {}", path.display())]
    Io {
        /// What the trash did.
        step: Step,
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// What the trash holds could not be listed or deleted.
    #[error("could not {step} {}", path.display())]
    Contents {
        /// What the trash did.
        step: Step,
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: operation::Error,
    },
}

impl Error {
    /// What a person reads of this error: upstream's sentence for what
    /// failed, [`COULD_NOT_DETERMINE_ORIGINAL`]'s `%s` the entry's name.
    #[must_use]
    pub fn text(&self) -> Text {
        match self {
            Self::NoInfo { path } => Text::with(
                COULD_NOT_DETERMINE_ORIGINAL,
                &[&path.file_name().unwrap_or_default().to_string_lossy()],
            ),
            Self::Relative { .. }
            | Self::Unnamed { .. }
            | Self::OtherFileSystem { .. }
            | Self::NoFreeName { .. } => Text::of(ERROR_WHILE_TRASHING),
            Self::Occupied { .. } | Self::NotInTrash { .. } | Self::Replaced { .. } => {
                Text::of(CANNOT_BE_RESTORED)
            }
            Self::Cancelled => Text::of(operation::ERROR_WHILE_DELETING),
            Self::Io { step, .. } | Self::Contents { step, .. } => Text::of(step.failure()),
        }
    }
}

/// What the trash did when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Put a file in.
    Put,
    /// Restored a file.
    Restore,
    /// Listed what it holds.
    List,
    /// Deleted from it for good.
    Delete,
}

impl Step {
    /// Upstream's sentence for a failure of this step.
    fn failure(self) -> Message {
        match self {
            Self::Put => ERROR_WHILE_TRASHING,
            Self::Restore => CANNOT_BE_RESTORED,
            Self::List => messages::TROUBLE,
            Self::Delete => operation::ERROR_WHILE_DELETING,
        }
    }
}

impl std::fmt::Display for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Put => "put in the trash",
            Self::Restore => "restore from the trash",
            Self::List => "list the trash's",
            Self::Delete => "delete from the trash",
        })
    }
}

/// A trash: its folder, and the folder it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trash {
    /// The folder the trash is in, which a relative path of its
    /// information is from.
    base: PathBuf,
    /// The trash's folder.
    root: PathBuf,
}

/// What a restore goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
    /// A record of a put of Files's own: its entry's information must
    /// still say the place and this deletion date, and no folder on the
    /// way is made.
    Record(DateTime),
    /// An entry as the trash was listed: the folders on the way made where
    /// they are gone.
    Listing,
}

/// The trash's `files` and `info`, open.
#[derive(Debug)]
struct Folders {
    /// `files`.
    files: OwnedFd,
    /// `info`.
    info: OwnedFd,
}

impl Trash {
    /// The home trash: `Trash` in the person's data directory `data_home`,
    /// which `atomos-directories` finds for every program
    /// (`Directories::base(Base::Data)`).
    #[must_use]
    pub fn home(data_home: &Path) -> Self {
        Self {
            base: data_home.to_owned(),
            root: data_home.join("Trash"),
        }
    }

    /// The trash's `files`.
    #[must_use]
    pub fn files(&self) -> PathBuf {
        self.root.join("files")
    }

    /// The trash's `info`.
    #[must_use]
    pub fn info(&self) -> PathBuf {
        self.root.join("info")
    }

    /// Whether the trash takes `path`: whether `path` itself, a link not
    /// followed, lies on the trash's file system, as [`Trash::put`] asks
    /// before it takes anything ([`Error::OtherFileSystem`]). The trash's
    /// `files` is asked, or the nearest folder above it where the trash is
    /// not made yet; a path that cannot be read is not taken.
    #[must_use]
    pub fn takes(&self, path: &Path) -> bool {
        let files = self.files();
        let trash = files
            .ancestors()
            .find_map(|folder| std::fs::metadata(folder).ok());
        std::fs::symlink_metadata(path)
            .is_ok_and(|status| trash.is_some_and(|trash| trash.dev() == status.dev()))
    }

    /// Puts `path` in the trash (the module's words), `deleted` the local
    /// time it says.
    ///
    /// # Errors
    ///
    /// [`Error::Relative`] for a path that is not absolute,
    /// [`Error::Unnamed`] for one that names no file in a folder,
    /// [`Error::OtherFileSystem`], [`Error::NoFreeName`] past
    /// [`TRIES`] names, and what the system said.
    pub fn put(&self, path: &Path, deleted: &DateTime) -> Result<Trashed, Error> {
        if !path.is_absolute() {
            return Err(Error::Relative {
                path: path.to_owned(),
            });
        }
        let original: PathBuf = path.components().collect();
        let deleted = to_the_second(deleted);
        let (parent, name) = parent_of(&original, Step::Put)?;
        let status = operation::status_in(&parent, &name).map_err(failed(Step::Put, &original))?;
        let folders = self.opened(true, Step::Put)?;
        let files = self.files();
        let trash = atomos_syscall::fs::fstat(&folders.files).map_err(failed(Step::Put, &files))?;
        if status.st_dev != trash.st_dev {
            return Err(Error::OtherFileSystem { path: original });
        }
        let text = Info {
            path: original.clone(),
            deleted,
        }
        .text()
        .map_err(io::Error::other)
        .map_err(failed(Step::Put, &original))?;
        for id in 1..=TRIES {
            let trash_name = OsString::from_vec(trash_name(name.as_bytes(), id));
            let mut info_name = trash_name.clone();
            info_name.push(INFO_SUFFIX);
            let info_path = self.info().join(&info_name);
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let made = match atomos_syscall::fs::openat(
                &folders.info,
                &info_name,
                flags,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(made) => File::from(made),
                Err(Errno::EXIST) => continue,
                Err(error) => return Err(failed(Step::Put, &info_path)(error)),
            };
            let placed = written(&made, &text).and_then(|()| {
                moved(
                    Name::in_directory(parent.as_fd(), &name),
                    Name::in_directory(folders.files.as_fd(), &trash_name),
                    Existing::Refused,
                )
            });
            if placed.is_err() {
                // The information file of a file that is not in the trash
                // goes again.
                let _ = atomos_syscall::fs::unlinkat(&folders.info, &info_name, AtFlags::empty());
            }
            match placed {
                Ok(()) => {
                    operation::synced(&folders.files).map_err(failed(Step::Put, &files))?;
                    operation::synced(&parent).map_err(failed(Step::Put, &original))?;
                    return Ok(Trashed {
                        original,
                        file: files.join(&trash_name),
                        info: info_path,
                        deleted,
                    });
                }
                // A file of that name is in `files` without its
                // information: it is left, and another name taken.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(failed(Step::Put, &original)(error)),
            }
        }
        Err(Error::NoFreeName { path: original })
    }

    /// Puts what was put in the trash as `trashed` back where it was, never
    /// over what is there, and only while its information file still says
    /// that place and `trashed`'s deletion date (an undo's restore): where
    /// it is now.
    ///
    /// # Errors
    ///
    /// [`Error::NotInTrash`] where `trashed` names no file of this trash's,
    /// [`Error::Replaced`] where its information says otherwise or is gone,
    /// [`Error::Occupied`] where something is at its place, and what the
    /// system said -- `NotFound` where the folder it was in is gone.
    pub fn restore(&self, trashed: &Trashed) -> Result<PathBuf, Error> {
        self.restored(
            &trashed.original,
            &trashed.file,
            &trashed.info,
            Basis::Record(trashed.deleted),
        )
    }

    /// Puts `entry` back where its information says it was, never over
    /// what is there, the folders on the way made where they are gone
    /// (`nautilus_restore_files_from_trash`): where it is now.
    ///
    /// # Errors
    ///
    /// [`Error::NoInfo`] where its information does not say where it was,
    /// and those of [`Trash::restore`].
    pub fn restore_entry(&self, entry: &TrashEntry) -> Result<PathBuf, Error> {
        let original = entry.original.as_ref().ok_or_else(|| Error::NoInfo {
            path: entry.file.clone(),
        })?;
        self.restored(original, &entry.file, &entry.info_file, Basis::Listing)
    }

    /// Puts the trash's `file`, whose information file is `info_file`,
    /// back at `original` as `basis` says (the words of [`Trash::restore`]
    /// and [`Trash::restore_entry`]).
    fn restored(
        &self,
        original: &Path,
        file: &Path,
        info_file: &Path,
        basis: Basis,
    ) -> Result<PathBuf, Error> {
        let name_in_files = member(file, &self.files())?;
        let info = member(info_file, &self.info())?;
        let folders = self.opened(false, Step::Restore)?;
        match basis {
            Basis::Record(deleted) => {
                let said = info_of(&folders.info, info)
                    .map(|said| (self.base.join(&said.path), said.deleted));
                if said != Some((original.to_path_buf(), deleted)) {
                    return Err(Error::Replaced {
                        path: file.to_owned(),
                    });
                }
            }
            Basis::Listing => {
                if let Some(parent) = original.parent() {
                    std::fs::create_dir_all(parent).map_err(failed(Step::Restore, parent))?;
                }
            }
        }
        let (parent, name) = parent_of(original, Step::Restore)?;
        match moved(
            Name::in_directory(folders.files.as_fd(), name_in_files),
            Name::in_directory(parent.as_fd(), &name),
            Existing::Refused,
        ) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(Error::Occupied {
                    path: original.to_owned(),
                });
            }
            Err(error) => return Err(failed(Step::Restore, original)(error)),
        }
        operation::synced(&parent).map_err(failed(Step::Restore, original))?;
        match atomos_syscall::fs::unlinkat(&folders.info, info, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(original.to_owned()),
            Err(error) => Err(failed(Step::Restore, info_file)(error)),
        }
    }

    /// The first `bounds` things in the trash, by their names, each with
    /// its information; nothing where the trash is not there.
    ///
    /// # Errors
    ///
    /// [`Error::Contents`] where `files` cannot be listed, or holds more than
    /// [`Bounds::DEFAULT`] names.
    pub fn list(&self, bounds: usize) -> Result<Contents, Error> {
        let Some(folders) = self.existing(Step::List)? else {
            return Ok(Contents::default());
        };
        let files = self.files();
        let names = operation::names_in(&folders.files, &files, &Bounds::DEFAULT)
            .map_err(contents(Step::List, &files))?;
        let mut contents = Contents {
            entries: Vec::with_capacity(names.len().min(bounds)),
            truncated: names.len() > bounds,
        };
        for name in names.into_iter().take(bounds) {
            let mut info_name = name.clone();
            info_name.push(INFO_SUFFIX);
            let info = info_of(&folders.info, &info_name);
            let original = info.as_ref().map(|info| self.base.join(&info.path));
            contents.entries.push(TrashEntry {
                file: files.join(&name),
                info_file: self.info().join(&info_name),
                name,
                info,
                original,
            });
        }
        Ok(contents)
    }

    /// Deletes `entry` from the trash for good, a folder with everything in
    /// it, each name reached from the trash's folders through no link, and
    /// its information file.
    ///
    /// # Errors
    ///
    /// [`Error::NotInTrash`] where `entry` names no file of this trash's,
    /// and what the system said.
    pub fn delete(&self, entry: &TrashEntry) -> Result<(), Error> {
        let folders = self.opened(false, Step::Delete)?;
        self.deleted(&folders, &entry.name, &AtomicBool::new(false))
    }

    /// Deletes everything in the trash's `files` for good, each with its
    /// own information file (the words of [`Trash::delete`]): how many
    /// things it held. An information file whose file is not in `files`
    /// is left: it may be another program's put under way, whose file is
    /// renamed in only once its information is written. Nothing where the
    /// trash is not there.
    ///
    /// # Errors
    ///
    /// [`Error::Cancelled`] once `cancel` is set, what was deleted before
    /// gone, and what the system said.
    pub fn empty(&self, cancel: &AtomicBool) -> Result<usize, Error> {
        let Some(folders) = self.existing(Step::Delete)? else {
            return Ok(0);
        };
        let files = self.files();
        let names = operation::names_in(&folders.files, &files, &Bounds::DEFAULT)
            .map_err(contents(Step::Delete, &files))?;
        for name in &names {
            self.deleted(&folders, name, cancel)?;
        }
        Ok(names.len())
    }

    /// Deletes `name` from `files`, and its information file.
    fn deleted(&self, folders: &Folders, name: &OsStr, cancel: &AtomicBool) -> Result<(), Error> {
        let path = self.files().join(name);
        if Path::new(name).file_name() != Some(name) {
            return Err(Error::NotInTrash { path });
        }
        operation::removed(&folders.files, name, &path, &Bounds::DEFAULT, cancel, true)
            .map_err(|source| deletion(path, source))?;
        let mut info_name = name.to_owned();
        info_name.push(INFO_SUFFIX);
        match atomos_syscall::fs::unlinkat(&folders.info, &info_name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(failed(Step::Delete, &self.info().join(&info_name))(error)),
        }
    }

    /// The trash's `files` and `info`, open through no link; nothing where
    /// the trash, or one of them, is not there.
    fn existing(&self, step: Step) -> Result<Option<Folders>, Error> {
        match self.opened(false, step) {
            Ok(folders) => Ok(Some(folders)),
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The trash's `files` and `info`, open through no link; made, each
    /// only its owner's, where `make`.
    fn opened(&self, make: bool, step: Step) -> Result<Folders, Error> {
        if make {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.base)
                .map_err(failed(step, &self.base))?;
        }
        let base = operation::folder_at(&self.base).map_err(failed(step, &self.base))?;
        let root = made_in(&base, OsStr::new("Trash"), &self.root, make, step)?;
        Ok(Folders {
            files: made_in(&root, OsStr::new("files"), &self.files(), make, step)?,
            info: made_in(&root, OsStr::new("info"), &self.info(), make, step)?,
        })
    }
}

/// The folder `name` in `folder`, at `path`, opened through no link; made
/// first, only its owner's, where `make` and it is not there.
fn made_in(
    folder: &OwnedFd,
    name: &OsStr,
    path: &Path,
    make: bool,
    step: Step,
) -> Result<OwnedFd, Error> {
    if make {
        match atomos_syscall::fs::mkdirat(folder, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(failed(step, path)(error)),
        }
    }
    operation::folder_in(folder, name).map_err(failed(step, path))
}

/// The information file `name` in `folder`, read, at most
/// [`Info::LONGEST`] bytes and never through a link; nothing where it is
/// not there or does not read.
fn info_of(folder: &OwnedFd, name: &OsStr) -> Option<Info> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(atomos_syscall::fs::openat(folder, name, flags, Mode::empty()).ok()?);
    let mut bytes = Vec::new();
    let limit = u64::try_from(Info::LONGEST + 1).unwrap_or(u64::MAX);
    file.take(limit).read_to_end(&mut bytes).ok()?;
    Info::read(std::str::from_utf8(&bytes).ok()?).ok()
}

/// The name in the trash of a file called `name`, the `id`th tried
/// (GIO's `get_unique_filename`): `name` the first time, then `id` after
/// the part before its first dot -- `name.2.tar.gz`, `.2.bashrc` -- or at
/// its end; cut so that its information file's name is no longer than
/// `NAME_MAX` bytes, at a character's boundary where it is UTF-8.
fn trash_name(name: &[u8], id: u64) -> Vec<u8> {
    let longest = NAME_MAX - INFO_SUFFIX.len();
    let mut kept = name.len();
    if unique(name, id).len() > longest {
        kept -= unique(name, id).len() - longest;
        if let Ok(text) = std::str::from_utf8(name) {
            kept = text.floor_char_boundary(kept);
        }
    }
    unique(&name[..kept], id)
}

/// `name` numbered `id` (the words of [`trash_name`]), uncut.
fn unique(name: &[u8], id: u64) -> Vec<u8> {
    if id == 1 {
        return name.to_vec();
    }
    let number = format!(".{id}");
    let dot = name
        .iter()
        .position(|byte| *byte == b'.')
        .unwrap_or(name.len());
    [&name[..dot], number.as_bytes(), &name[dot..]].concat()
}

/// `deleted` to the second, as an information file writes it.
fn to_the_second(deleted: &DateTime) -> DateTime {
    deleted
        .with()
        .subsec_nanosecond(0)
        .build()
        .unwrap_or(*deleted)
}

/// The name of `path` in `folder`, where `path` is one there.
fn member<'a>(path: &'a Path, folder: &Path) -> Result<&'a OsStr, Error> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if parent == folder => Ok(name),
        _ => Err(Error::NotInTrash {
            path: path.to_owned(),
        }),
    }
}

/// Writes `text` into `file`, whole and on the disk.
fn written(mut file: &File, text: &str) -> Result<(), io::Error> {
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
}

/// The folder `path` is in, open, and its name there.
fn parent_of(path: &Path, step: Step) -> Result<(OwnedFd, OsString), Error> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Unnamed {
            path: path.to_owned(),
        });
    };
    let folder = operation::folder_at(parent).map_err(failed(step, parent))?;
    Ok((folder, name.to_owned()))
}

/// A removal from the trash that failed, said as the trash's own: a
/// cancel as a cancel.
fn deletion(path: PathBuf, source: operation::Error) -> Error {
    match source {
        operation::Error::Cancelled => Error::Cancelled,
        source => Error::Contents {
            step: Step::Delete,
            path,
            source,
        },
    }
}

/// What could not be listed or deleted at `path` while the trash did
/// `step`.
fn contents(step: Step, path: &Path) -> impl FnOnce(operation::Error) -> Error + '_ {
    move |source| Error::Contents {
        step,
        path: path.to_owned(),
        source,
    }
}

/// What failed at `path` while the trash did `step`.
fn failed<E: Into<io::Error>>(step: Step, path: &Path) -> impl FnOnce(E) -> Error + '_ {
    move |source| Error::Io {
        step,
        path: path.to_owned(),
        source: source.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{Error, INFO_SUFFIX, NAME_MAX, Step, contents, trash_name, unique, written};
    use crate::operation;

    #[test]
    fn a_listing_that_failed_says_its_step_and_cause() {
        let error = contents(Step::List, Path::new("/t"))(operation::Error::Cancelled);
        assert!(matches!(
            error,
            Error::Contents { step: Step::List, ref path, source: operation::Error::Cancelled } if path == Path::new("/t")
        ));
    }

    #[test]
    fn an_information_file_that_cannot_be_written_says_why() {
        // The system's temporary folder: cargo sets CARGO_TARGET_TMPDIR for
        // integration tests only, and this file stays empty.
        let file =
            tempfile::tempfile().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file));
        let read_only = std::fs::File::open(path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            written(&read_only, "[Trash Info]\n").map_err(|error| error.raw_os_error()),
            Err(Some(Errno::BADF.raw_os_error()))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A UTF-8 name too long for its information file's name keeps the
        /// longest beginning of it that is whole characters and fits, the
        /// number after its first dot as for any name. Technique: property,
        /// names about as long as the bound ending in any characters.
        /// Oracle: invariant.
        #[test]
        fn a_long_name_keeps_the_longest_whole_characters_that_fit(
            short in 0usize..12,
            tail in "\\PC{0,8}",
            id in 1u64..12,
        ) {
            let longest = NAME_MAX - INFO_SUFFIX.len();
            let name = format!("{}{tail}", "n".repeat(longest - short));
            let made = trash_name(name.as_bytes(), id);
            proptest::prop_assert!(made.len() <= longest);
            let kept = (0..=name.len())
                .rev()
                .find(|at| unique(&name.as_bytes()[..*at], id) == made)
                .expect("a beginning of the name");
            proptest::prop_assert!(name.is_char_boundary(kept));
            let next = name[kept..].chars().next();
            let longest_kept = next.is_none_or(|next| {
                unique(&name.as_bytes()[..kept + next.len_utf8()], id).len() > longest
            });
            proptest::prop_assert!(longest_kept);
        }
    }
}
