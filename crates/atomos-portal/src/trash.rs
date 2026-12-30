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
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::fs::{
    Access, AtFlags, CWD, Mode, OFlags, ResolveFlags, Stat, accessat, fcntl_getfl, fstat, mkdirat,
    openat, openat2, statat, unlinkat,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Existing, Name};
use atomos_uri::percent;

use crate::caller::App;

/// The interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Trash");

/// Its version.
pub const VERSION: u32 = 1;

/// The most names tried for one file before the trash is called crowded.
const ATTEMPTS: u32 = 10_000;

/// The longest a trashed name's base may be: room for `.trashinfo` and a
/// number within a name's 255 bytes.
const LONGEST_BASE: usize = 255 - ".trashinfo".len() - ".10000".len();

/// Why a file was not trashed.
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
    /// longer the file.
    #[error("{0} is no longer the file handed over, or its directory cannot be opened")]
    Moved(PathBuf),
    /// The trash could not be made or opened.
    #[error("the trash at {path} could not be made or opened")]
    Trash {
        /// The directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file is on another file system than the trash.
    #[error("the file is on another file system than the person's trash")]
    Elsewhere,
    /// The trash's record could not be written, or the file not moved.
    #[error("{0} could not be moved to the trash")]
    Unmoved(PathBuf, #[source] std::io::Error),
    /// Every name tried is taken.
    #[error("the trash has no free name for {0}")]
    Crowded(PathBuf),
}

impl Error {
    /// Why the file was not trashed, by the cause's kind alone: what the
    /// journal says, which names no path -- no document's name enters the
    /// journal (D-20261230-0006-2) -- where the error itself names the file
    /// or the trash for its caller.
    #[must_use]
    pub const fn cause(&self) -> &'static str {
        match self {
            Self::Undescribed => "the call carries no descriptor of the index it names",
            Self::Descriptor(_) => "the descriptor could not be looked at",
            Self::Link => "the descriptor is a link itself (O_PATH with O_NOFOLLOW)",
            Self::WriteOnly => "the descriptor is opened for writing alone",
            Self::Unwritable(_) => "it may not write the file it handed over",
            Self::Unresolved => "the file has no path the portal reaches",
            Self::Moved(_) => {
                "the file is no longer the one handed over, or its directory cannot be opened"
            }
            Self::Trash { .. } => "the trash could not be made or opened",
            Self::Elsewhere => "the file is on another file system than the person's trash",
            Self::Unmoved(..) => "the file could not be moved to the trash",
            Self::Crowded(_) => "the trash has no free name for the file",
        }
    }
}

/// `file` -- where the call carried one -- moved to the trash under `data`
/// (`$XDG_DATA_HOME`) for `app`: the name it has there.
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
        OFlags::PATH | OFlags::DIRECTORY,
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
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW,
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
    let unmade = |path: &Path, source: std::io::Error| Error::Trash {
        path: path.to_owned(),
        source,
    };
    let data_directory = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data)
        .and_then(|()| {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY;
            Ok(openat(CWD, data, flags, Mode::empty())?)
        })
        .map_err(|source| unmade(data, source))?;
    let trash = data.join("Trash");
    let opened = within(&data_directory, "Trash", &trash)?;
    let files = within(&opened, "files", &trash.join("files"))?;
    let information = within(&opened, "info", &trash.join("info"))?;
    let status = fstat(&files).map_err(|source| unmade(&trash.join("files"), source.into()))?;
    Ok((files, status, information))
}

/// The directory `name` in `parent`, at `path`, made `0700` where it is
/// not there, and opened with no link followed.
fn within(parent: &OwnedFd, name: &str, path: &Path) -> Result<OwnedFd, Error> {
    let unmade = |source: Errno| Error::Trash {
        path: path.to_owned(),
        source: source.into(),
    };
    match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(unmade(error)),
    }
    openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY,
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
        base = &base[..base.floor_char_boundary(LONGEST_BASE)];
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
/// characters of RFC 3986 and `/` as `%XX`, by the one encoder (decision
/// 0366).
fn escaped(path: &OsStr) -> String {
    percent::write(path.as_bytes(), percent::TRASH_PATH)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use proptest::prelude::*;

    use super::{Error, escaped, record, trash_name, trashed};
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
        /// Technique: property, any path. Oracle: specification -- the
        /// Trash specification's escaping as GLib's `g_uri_escape_string`
        /// with `/` allowed does it, written out here byte by byte: RFC
        /// 3986's unreserved characters and `/` bare, every other byte
        /// `%` and two upper-case digits.
        #[test]
        fn an_escaped_path_is_each_byte_as_glib_escapes_it(
            bytes in proptest::collection::vec(1_u8.., 0..64)
        ) {
            use std::os::unix::ffi::OsStrExt as _;
            let expected: String = bytes
                .iter()
                .map(|byte| {
                    if byte.is_ascii_alphanumeric() || b"-._~/".contains(byte) {
                        char::from(*byte).to_string()
                    } else {
                        format!("%{byte:02X}")
                    }
                })
                .collect();
            prop_assert_eq!(escaped(OsStr::from_bytes(&bytes)), expected);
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

        /// A name's first try keeps the longest beginning of it that is
        /// whole characters within the base's bound. Technique: property,
        /// names about as long as the bound ending in any characters.
        /// Oracle: invariant.
        #[test]
        fn a_long_name_keeps_the_longest_whole_characters_within_its_bound(
            short in 0usize..8,
            tail in "[^/\\x00\\p{Cc}]{0,8}",
        ) {
            let name = format!("{}{tail}", "n".repeat(super::LONGEST_BASE - short));
            let kept = trash_name(OsStr::new(&name), 1);
            prop_assert!(name.starts_with(&kept));
            prop_assert!(kept.len() <= super::LONGEST_BASE);
            let next = name[kept.len()..].chars().next();
            prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > super::LONGEST_BASE));
        }
    }
}
