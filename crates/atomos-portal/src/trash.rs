// SPDX-License-Identifier: Apache-2.0

//! The Trash portal, `org.freedesktop.portal.Trash` version 1: a file an
//! app hands over by its descriptor, moved to the person's trash as the
//! freedesktop.org Trash specification (1.0) lays it out, so that the
//! person can restore it from Files.
//!
//! **The file is the descriptor, never a name the caller says.** The
//! portal learns where the file is from the kernel (`/proc/self/fd/N`),
//! opens its directory by that path with no symbolic link followed
//! anywhere on the way (`openat2`'s `RESOLVE_NO_SYMLINKS`), and moves it
//! only where the name in that directory is still the very file handed
//! over (its device and inode). The trash itself -- `Trash`, its `files`
//! and its `info` -- is opened below the data directory with no link
//! followed either. The trash's record of where it came from is written
//! first, exclusively and with no link followed, and the file is moved
//! without replacing anything (`RENAME_NOREPLACE`). So the classes of
//! xdg-desktop-portal's Trash faults are closed by construction: a
//! symbolic link planted in the file's path or as the trash, a name
//! swapped for another file, and a trash record written through a link
//! (CVE-2026-40354's class). The data directory is the person's, its path
//! taken as the session says it.
//!
//! **Who may trash what** (decision 0227). Trashing is removing, so the
//! caller must be able to write the file: an unconfined process of the
//! person ([`App::Host`]) may trash what the person may, as xdg-desktop-
//! portal lets the host; a confined app only a file it opened for reading
//! and writing, or one it holds by `O_PATH` that the kernel says it may
//! write through that descriptor -- which carries the app's own view, a
//! file its sandbox binds read-only being unwritable through it. A
//! descriptor opened for writing alone, or `O_PATH` with `O_NOFOLLOW` (a
//! link itself), is refused as xdg-desktop-portal refuses it.
//!
//! **Where it goes.** The person's own trash, `$XDG_DATA_HOME/Trash`, for
//! a file on the home's file system. A file elsewhere -- a removable disk,
//! which the specification gives a trash of its own at its top directory
//! -- is refused for now: telling a removable disk from a system's
//! internal mount is GLib's rule of mount points and file systems, which
//! comes with roadmap M22.99.

use std::ffi::OsStr;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use atomos_desktop_entry::keyfile::{KeyFile, Value};
use atomos_syscall::fs::{
    Access, AtFlags, CWD, Mode, OFlags, ResolveFlags, Stat, accessat, fcntl_getfl, fstat, mkdirat,
    openat, openat2, statat, unlinkat,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Existing, Name};

use crate::caller::App;

/// The interface.
pub const INTERFACE: &str = "org.freedesktop.portal.Trash";

/// Its version.
pub const VERSION: u32 = 1;

/// The most names tried for one file before the trash is called crowded.
const ATTEMPTS: u32 = 10_000;

/// The longest a trashed name's base may be: room for `.trashinfo` and a
/// number within a name's 255 bytes.
const LONGEST_BASE: usize = 255 - ".trashinfo".len() - ".10000".len();

/// Why a file was not trashed. What it says names no file of the
/// person's: a path below their home is held as a person's content,
/// for the caller to compare, and its text says which step failed
/// (CONTRIBUTING §12d, "No entry holds a person's content").
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The call carries no descriptor of the index it names.
    #[error("the call carries no descriptor of the index it names")]
    Undescribed,
    /// The descriptor's flags or status could not be read.
    #[error("the descriptor could not be looked at")]
    Descriptor(#[source] Errno),
    /// `O_PATH` with `O_NOFOLLOW`: a link itself.
    #[error("the descriptor is a link itself (O_PATH with O_NOFOLLOW)")]
    Link,
    /// Opened for writing alone.
    #[error("the descriptor is opened for writing alone")]
    WriteOnly,
    /// The caller may not write the file.
    #[error("{0} may not write the file it handed over")]
    Unwritable(App),
    /// The kernel names no path of the file the portal can reach.
    #[error("the file has no path the portal reaches")]
    Unresolved,
    /// The file's directory could not be opened, or its name there is no
    /// longer the file: the file's path.
    #[error("the file's name is no longer the file handed over, or its directory cannot be opened")]
    Moved(PathBuf),
    /// The data directory could not be made or opened.
    #[error("the data directory could not be made or opened")]
    Data(#[source] std::io::Error),
    /// A directory of the trash could not be made or opened.
    #[error("{directory} could not be made or opened")]
    Trash {
        /// Which.
        directory: Directory,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file is on another file system than the trash.
    #[error("the file is on another file system than the person's trash")]
    Elsewhere,
    /// The trash's record could not be written, or the file not moved: the
    /// file's path, and why.
    #[error("the file could not be moved to the trash")]
    Unmoved(PathBuf, #[source] std::io::Error),
    /// Every name tried is taken: the file's path.
    #[error("the trash has no free name for the file")]
    Crowded(PathBuf),
}

/// A directory of the trash, as [`Error::Trash`] names it: by its place
/// under the data directory, which names no person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Directory {
    /// `Trash`.
    Trash,
    /// `Trash/files`, where a trashed file is.
    Files,
    /// `Trash/info`, where its record is.
    Information,
}

impl Directory {
    /// Its name in the directory above it.
    const fn word(self) -> &'static str {
        match self {
            Self::Trash => "Trash",
            Self::Files => "files",
            Self::Information => "info",
        }
    }

    /// The refusal of a step on it that failed for `source`.
    fn unmade(self, source: Errno) -> Error {
        Error::Trash {
            directory: self,
            source: source.into(),
        }
    }
}

impl std::fmt::Display for Directory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Trash => "the trash (Trash in the data directory)",
            Self::Files => "the trash's files (Trash/files)",
            Self::Information => "the trash's records (Trash/info)",
        })
    }
}

/// `file` -- where the call carried one -- moved to the trash under `data`
/// (`$XDG_DATA_HOME`) for `app`: the name it has there, a person's
/// content.
///
/// # Errors
///
/// [`Error`] for a file the caller may not remove, that cannot be told
/// apart from another, or that cannot be moved.
pub fn trashed(file: Option<&OwnedFd>, app: &App, data: &Path) -> Result<String, Error> {
    let file = file.ok_or(Error::Undescribed)?;
    let flags = fcntl_getfl(file).map_err(Error::Descriptor)?;
    let status = fstat(file).map_err(Error::Descriptor)?;
    let writable = if flags.contains(OFlags::PATH) {
        if flags.contains(OFlags::NOFOLLOW) {
            return Err(Error::Link);
        }
        *app == App::Host || accessat(file, "", Access::WRITE_OK, AtFlags::EMPTY_PATH).is_ok()
    } else if flags.contains(OFlags::WRONLY) {
        return Err(Error::WriteOnly);
    } else {
        *app == App::Host || flags.contains(OFlags::RDWR)
    };
    if !writable {
        return Err(Error::Unwritable(app.clone()));
    }
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let path = std::fs::read_link(link).map_err(|_| Error::Unresolved)?;
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Unresolved);
    };
    let moved = || Error::Moved(path.clone());
    let directory = openat2(
        CWD,
        directory,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| moved())?;
    let named = statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| moved())?;
    if !same(&named, &status) {
        return Err(moved());
    }
    let (files, trash_status, information) = made(data)?;
    if trash_status.st_dev != status.st_dev {
        return Err(Error::Elsewhere);
    }
    let deleted = jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%dT%H:%M:%S")
        .to_string();
    for attempt in 1..=ATTEMPTS {
        let candidate = trash_name(name, attempt);
        let record_name = format!("{candidate}.trashinfo");
        let opened = openat(
            &information,
            record_name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        );
        let written = match opened {
            Ok(written) => written,
            Err(Errno::EXIST) => continue,
            Err(error) => return Err(Error::Unmoved(path, error.into())),
        };
        let unmoved = |error: std::io::Error| {
            let _ = unlinkat(&information, record_name.as_str(), AtFlags::empty());
            Error::Unmoved(path.clone(), error)
        };
        let record = record(path.as_os_str(), &deleted).map_err(unmoved)?;
        std::fs::File::from(written)
            .write_all(record.as_bytes())
            .map_err(unmoved)?;
        match replacement::moved(
            Name::in_directory(directory.as_fd(), &name),
            Name::in_directory(files.as_fd(), candidate.as_str()),
            Existing::Refused,
        ) {
            Ok(()) => return Ok(candidate),
            // A file of that name without a record: another name.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = unlinkat(&information, record_name.as_str(), AtFlags::empty());
            }
            Err(error) => return Err(unmoved(error)),
        }
    }
    Err(Error::Crowded(path))
}

/// Whether two statuses are of one file.
const fn same(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

/// The person's trash under the data directory `data`: its `files`, their
/// status, and its `info`. Each directory is made where it is not there,
/// `0700` as GLib makes the trash and the data directory; the data
/// directory is opened as its path says, and everything below it with no
/// link followed (`RESOLVE_NO_SYMLINKS`), so a link planted as `Trash`,
/// `files` or `info` sends nothing elsewhere.
fn made(data: &Path) -> Result<(OwnedFd, Stat, OwnedFd), Error> {
    let data_directory = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data)
        .and_then(|()| {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            Ok(openat(CWD, data, flags, Mode::empty())?)
        })
        .map_err(Error::Data)?;
    let opened = within(&data_directory, Directory::Trash)?;
    let files = within(&opened, Directory::Files)?;
    let information = within(&opened, Directory::Information)?;
    let status = fstat(&files).map_err(|source| Directory::Files.unmade(source))?;
    Ok((files, status, information))
}

/// The trash's `directory` in `parent`, made `0700` where it is not there,
/// and opened with no link followed.
fn within(parent: &OwnedFd, directory: Directory) -> Result<OwnedFd, Error> {
    let name = directory.word();
    let unmade = |source: Errno| directory.unmade(source);
    match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(unmade(error)),
    }
    openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )
    .map_err(unmade)
}

/// The name the file is tried under the `attempt`th time: its own first,
/// then with a number before its first dot, as GIO names a second
/// `report.pdf` `report.2.pdf`. A base too long for its record's name is
/// cut, at a character's boundary.
fn trash_name(name: &OsStr, attempt: u32) -> String {
    let whole = name.to_string_lossy();
    let mut base: &str = &whole;
    if base.len() > LONGEST_BASE {
        let mut end = LONGEST_BASE;
        while !base.is_char_boundary(end) {
            end -= 1;
        }
        base = &base[..end];
    }
    if attempt == 1 {
        return base.to_owned();
    }
    match base.split_once('.') {
        Some((stem, rest)) => format!("{stem}.{attempt}.{rest}"),
        None => format!("{base}.{attempt}"),
    }
}

/// The trash's record of `path`, deleted at `deleted`, as the Trash
/// specification writes it, written by the one writer of the format
/// (decision 0342).
///
/// # Errors
///
/// The writer's refusal of a line ([`atomos_desktop_entry::keyfile::Unwritable`]),
/// which an escaped path and a date never make it.
fn record(path: &OsStr, deleted: &str) -> Result<String, std::io::Error> {
    let path = Value::from_string(&escaped(path)).map_err(std::io::Error::other)?;
    let deleted = Value::from_string(deleted).map_err(std::io::Error::other)?;
    let file = KeyFile::of_group("Trash Info", [("Path", path), ("DeletionDate", deleted)]);
    Ok(file.map_err(std::io::Error::other)?.to_string())
}

/// `path` escaped as the Trash specification asks, as GLib escapes it
/// (`g_uri_escape_string` with `/` allowed): every byte but the unreserved
/// characters of RFC 3986 and `/` as `%XX`.
fn escaped(path: &OsStr) -> String {
    let mut text = String::new();
    for &byte in path.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            text.push(char::from(byte));
        } else {
            text.push('%');
            text.push_str(&hex::encode_upper([byte]));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::{Directory, Error, escaped, record, trash_name, trashed};
    use crate::caller::App;

    #[test]
    fn a_second_file_of_one_name_is_numbered_before_its_first_dot() {
        assert_eq!(trash_name(OsStr::new("report.pdf"), 1), "report.pdf");
        assert_eq!(trash_name(OsStr::new("report.pdf"), 2), "report.2.pdf");
        assert_eq!(trash_name(OsStr::new("a.tar.gz"), 3), "a.3.tar.gz");
        assert_eq!(trash_name(OsStr::new("notes"), 2), "notes.2");
        let long = "\u{e9}".repeat(200);
        let cut = trash_name(OsStr::new(&long), 1);
        assert!(cut.len() <= super::LONGEST_BASE && cut.chars().all(|c| c == '\u{e9}'));
    }

    #[test]
    fn a_call_without_its_descriptor_trashes_nothing() {
        let data = tempfile::tempdir().expect("a directory");
        assert!(matches!(
            trashed(None, &App::Host, data.path()),
            Err(Error::Undescribed)
        ));
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- each refusal that
    /// holds the file's path, and each directory of the trash. Oracle: the
    /// journal's content rule (D-20261225-0413 as the coordinator reads
    /// it): what a refusal says names which step failed and no file of the
    /// person's, while the path stays the caller's to compare.
    #[test]
    fn a_refusal_says_which_step_failed_and_names_no_file_of_the_person_s() {
        let path = || PathBuf::from("/home/ada/Letters/to Bea.txt");
        let lost = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let said: Vec<String> = [
            Error::Moved(path()),
            Error::Unmoved(path(), lost()),
            Error::Crowded(path()),
            Error::Data(lost()),
            Error::Trash {
                directory: Directory::Trash,
                source: lost(),
            },
            Error::Trash {
                directory: Directory::Files,
                source: lost(),
            },
            Error::Trash {
                directory: Directory::Information,
                source: lost(),
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the file's name is no longer the file handed over, or its directory cannot be opened",
                "the file could not be moved to the trash",
                "the trash has no free name for the file",
                "the data directory could not be made or opened",
                "the trash (Trash in the data directory) could not be made or opened",
                "the trash's files (Trash/files) could not be made or opened",
                "the trash's records (Trash/info) could not be made or opened",
            ]
        );
    }

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_is_the_trash_specification_s_written_by_the_one_writer() {
        assert_eq!(
            record(OsStr::new("/home/p/a b;c"), "2026-12-24T11:50:00")
                .ok()
                .as_deref(),
            Some("[Trash Info]\nPath=/home/p/a%20b%3Bc\nDeletionDate=2026-12-24T11:50:00\n")
        );
    }

    #[test]
    fn a_path_is_escaped_as_glib_escapes_it() {
        assert_eq!(
            escaped(OsStr::new("/home/a b/R\u{e9}sum\u{e9}~.txt")),
            "/home/a%20b/R%C3%A9sum%C3%A9~.txt"
        );
        assert_eq!(escaped(OsStr::new("/x%y")), "/x%25y");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn an_escaped_path_holds_only_what_a_uri_allows_and_unescapes_whole(
            bytes in proptest::collection::vec(1_u8.., 0..64)
        ) {
            use std::os::unix::ffi::OsStrExt as _;
            let text = escaped(OsStr::from_bytes(&bytes));
            prop_assert!(text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~/%".contains(&byte)));
            let mut unescaped = Vec::new();
            let mut rest = text.as_bytes();
            while let Some((&byte, after)) = rest.split_first() {
                if byte == b'%' {
                    unescaped.extend(hex::decode(&after[..2]).expect("two digits"));
                    rest = &after[2..];
                } else {
                    unescaped.push(byte);
                    rest = after;
                }
            }
            prop_assert_eq!(unescaped, bytes);
        }

        #[test]
        fn every_name_tried_fits_with_its_record_and_is_another(
            name in "[^/\\x00]{1,300}",
            attempt in 2_u32..=super::ATTEMPTS,
        ) {
            let first = trash_name(OsStr::new(&name), 1);
            let numbered = trash_name(OsStr::new(&name), attempt);
            let record = format!("{numbered}.trashinfo");
            prop_assert!(record.len() <= 255, "{record}");
            prop_assert_ne!(first, numbered);
        }
    }
}
