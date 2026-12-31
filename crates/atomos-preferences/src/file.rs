// SPDX-License-Identifier: Apache-2.0

//! The person's file on the disk: read through no link and without the
//! lock, which a whole file written by `replacement` never needs; set
//! aside under a dated name where it is no file of preferences; written
//! whole, mode 0600; and told apart from another's by its identity.

use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use atomos_preferences_model::Definition;
use atomos_preferences_model::person_file::{self, FILE_BOUND, Read};
use atomos_syscall_process::Errno;
use atomos_syscall_process::file::{At, READ_UNFOLLOWED, openat};
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Replacement, Unflushed, moved,
};

/// Which file a name held when it was read or written: its device, its
/// inode, its size, when it was last written and when its inode last
/// changed. Another writer's file is another inode (`replacement` makes a
/// new one), or another size or time where it was written in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The device.
    device: u64,
    /// The inode.
    inode: u64,
    /// The size.
    size: u64,
    /// When it was last written, in seconds and nanoseconds.
    modified: (i64, i64),
    /// When its inode last changed, in seconds and nanoseconds: a reused
    /// inode of the same size written within the same tick of the clock is
    /// still told apart.
    changed: (i64, i64),
}

impl Identity {
    /// The identity `metadata` says.
    pub(crate) fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }

    /// The identity of the file at `path` now, a link not followed; none
    /// where nothing is there or it cannot be looked at.
    pub(crate) fn at(path: &Path) -> Option<Self> {
        std::fs::symlink_metadata(path)
            .ok()
            .map(|metadata| Self::of(&metadata))
    }
}

/// What reading the person's file found.
#[derive(Debug)]
pub(crate) enum Found {
    /// No file: the person set nothing yet.
    Nothing,
    /// The file, read, and its identity.
    Read(Read, Identity),
    /// Something that is no file of preferences -- a link, a pipe, a
    /// directory, a file over the bound or one that is no map --, what it
    /// is, and its identity, so that it is set aside only while it is
    /// still there.
    Unreadable(&'static str, Option<Identity>),
}

/// The person's file at `path`, read against `definitions` without the
/// lock: through no link (`O_NOFOLLOW`), never waiting on a pipe
/// (`O_NONBLOCK`), judged by its descriptor -- or, for a socket, which
/// opens to none, by what the kernel answers.
///
/// # Errors
///
/// What the system said where the file is there but could not be opened
/// or read for another reason than what it is.
pub(crate) fn read(path: &Path, definitions: &'static [Definition]) -> Result<Found, io::Error> {
    let file = match openat(At::WorkingDirectory, &c_path(path)?, READ_UNFOLLOWED, 0) {
        Ok(file) => File::from(file),
        Err(Errno::NOENT) => return Ok(Found::Nothing),
        Err(Errno::LOOP) => return Ok(Found::Unreadable("a symbolic link", Identity::at(path))),
        // A socket is no file to open (open(2), ENXIO).
        Err(Errno::NXIO) => return Ok(Found::Unreadable("a socket", Identity::at(path))),
        Err(errno) => return Err(errno.into()),
    };
    let metadata = file.metadata()?;
    let identity = Identity::of(&metadata);
    if let Some(what) = irregular(&metadata) {
        return Ok(Found::Unreadable(what, Some(identity)));
    }
    let mut bytes = Vec::new();
    file.take(over(FILE_BOUND)).read_to_end(&mut bytes)?;
    Ok(match person_file::read(&bytes, definitions) {
        Ok(read) => Found::Read(read, identity),
        Err(person_file::Malformed::Cbor(_)) => {
            Found::Unreadable("no file of preferences", Some(identity))
        }
        Err(person_file::Malformed::NoMap) => {
            Found::Unreadable("no map of preferences", Some(identity))
        }
    })
}

/// What a file is where it is no regular file.
fn irregular(metadata: &Metadata) -> Option<&'static str> {
    let kind = metadata.file_type();
    if kind.is_file() {
        None
    } else if kind.is_fifo() {
        Some("a named pipe")
    } else if kind.is_dir() {
        Some("a directory")
    } else {
        Some("no regular file")
    }
}

/// One byte more than `bound`: what a read takes to tell a file over it.
fn over(bound: usize) -> u64 {
    u64::try_from(bound).unwrap_or(u64::MAX).saturating_add(1)
}

/// The regular file at `path`, at most `bound` bytes, read through no link
/// at its end and never waiting on a pipe.
///
/// # Errors
///
/// What the system said -- [`io::ErrorKind::NotFound`] where nothing is
/// there --; [`io::ErrorKind::InvalidInput`] where it is no regular file,
/// and [`io::ErrorKind::FileTooLarge`] where it holds more than `bound`
/// bytes.
pub(crate) fn bounded(path: &Path, bound: usize) -> Result<Vec<u8>, io::Error> {
    let file = File::from(openat(
        At::WorkingDirectory,
        &c_path(path)?,
        READ_UNFOLLOWED,
        0,
    )?);
    if let Some(what) = irregular(&file.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what}, not a regular file"),
        ));
    }
    let mut bytes = Vec::new();
    file.take(over(bound)).read_to_end(&mut bytes)?;
    if bytes.len() > bound {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("more than {bound} bytes"),
        ));
    }
    Ok(bytes)
}

/// `path` as the kernel takes it.
fn c_path(path: &Path) -> Result<CString, io::Error> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// What is at `path` moved aside under a dated name beside it,
/// `<name>.unreadable-<UTC time>`, a number after it where that is taken:
/// the name it was given.
///
/// # Errors
///
/// What the system said where it could not be moved.
pub(crate) fn set_aside(path: &Path) -> Result<PathBuf, io::Error> {
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let base = format!("{}.unreadable-{stamp}", path.display());
    let mut attempt = 1_u32;
    loop {
        let aside = if attempt == 1 {
            PathBuf::from(&base)
        } else {
            PathBuf::from(format!("{base}-{attempt}"))
        };
        match moved(Name::path(path), Name::path(&aside), Existing::Refused) {
            Ok(()) => return Ok(aside),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// A write that failed: what the system said, and the new file's
/// identity where it is in place all the same -- its name given, its
/// directory not synced ([`Unflushed`]).
#[derive(Debug)]
pub(crate) struct Failed {
    /// What the system said.
    pub(crate) source: io::Error,
    /// The new file, in place, where it is.
    pub(crate) placed: Option<Identity>,
}

impl From<io::Error> for Failed {
    fn from(source: io::Error) -> Self {
        Self {
            source,
            placed: None,
        }
    }
}

/// `bytes` written whole as the file at `path`, mode 0600, synced with its
/// directory before this returns; the new file's identity, looked at once
/// it is in place.
///
/// # Errors
///
/// What the system said at any step: the file at `path` is as it was, or
/// the new one is in place with its directory not synced
/// ([`Failed::placed`]).
pub(crate) fn written(path: &Path, bytes: &[u8]) -> Result<Identity, Failed> {
    let replacement = Replacement::beside(path, Attributes::mode(0o600), Existing::Replaced)?;
    let mut file = replacement.file();
    io::Write::write_all(&mut file, bytes)?;
    let identity = Identity::of(&file.metadata()?);
    match replacement.commit() {
        // Read again once in place, under the lock no other writer of the
        // library passes: giving the name changes the inode's time.
        Ok(()) => Ok(Identity::at(path).unwrap_or(identity)),
        Err(source) => {
            let placed = if Unflushed::is(&source) {
                Identity::at(path)
            } else {
                None
            };
            Err(Failed { source, placed })
        }
    }
}
