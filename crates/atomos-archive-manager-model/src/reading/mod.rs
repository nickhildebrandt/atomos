// SPDX-License-Identifier: GPL-3.0-or-later

//! An archive opened: its type told by its content, its entries listed, and
//! its entries' data read in the archive's order (upstream's
//! `fr_archive_open`, `fr_archive_list` and libarchive's read loop in
//! `src/fr-archive-libarchive.c`).
//!
//! Listing reads the whole archive once, counting the bytes of the file as
//! its progress, and holds what it read as a [`Listing`]. Each later
//! operation reads the file again from its start through [`visit`], which
//! hands the data of the entries asked for to the operation as it passes
//! them: a compressed tar archive has no index to seek by.

mod single;
mod tar;
pub(crate) mod zip;

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::codec;
use crate::control::{Control, Limits};
use crate::entry::Entry;
use crate::error::Error;
use crate::format::{self, BLOCK, Compression, Container, Format};
use crate::listing::Listing;

/// An archive, opened and listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// Its file.
    pub path: PathBuf,
    /// Its format.
    pub format: Format,
    /// What it holds.
    pub listing: Listing,
    /// Its size on disk.
    pub size: u64,
    /// When its file was last modified, in seconds since the epoch; nothing
    /// where the system does not say, or says a time before 1970.
    pub modified: Option<i64>,
    /// Whether it may be changed in place, as [`is_modifiable`] said when
    /// it was opened.
    pub modifiable: bool,
}

/// What reads an entry's data: the visitor of [`visit`] is handed one.
pub type Data<'a> = dyn Read + 'a;

/// Opens and lists the archive at `path`.
///
/// # Errors
///
/// [`Error::Open`] where the file cannot be opened, [`Error::Unsupported`]
/// where it is no archive of a type the engine reads, [`Error::Damaged`]
/// where it cannot be read through, [`Error::TooManyEntries`] beyond the
/// limit, and [`Error::Cancelled`] where `control` was cancelled.
pub fn open(path: &Path, limits: &Limits, control: &Control) -> Result<Archive, Error> {
    let mut file = opened(path)?;
    // An open file's size and time are what fstat(2) says; where it says
    // nothing, the progress of listing is not known.
    let metadata = file.metadata().ok();
    let size = metadata.as_ref().map_or(0, Metadata::len);
    let modified = metadata.as_ref().and_then(modified_of);
    let format = identified(path, &mut file)?;
    control.begin(size);
    let counted = Counted {
        inner: Stoppable {
            inner: file,
            control,
        },
    };
    let listed = match format.container {
        Container::Tar => tar::list(path, counted, format.compression, limits, control),
        Container::Zip => zip::list(path, counted, limits, control),
        Container::Single => single::list(path, modified, limits),
    };
    let (entries, refused) = listed.map_err(|error| settled(control, error))?;
    Ok(Archive {
        path: path.to_owned(),
        format,
        listing: Listing::new(entries, refused),
        size,
        modified,
        modifiable: is_modifiable(path, format),
    })
}

/// Whether the archive at `path`, of `format`, may be changed in place:
/// its format holds more than one file, the type its name says is one
/// the engine writes (a `.jar` or an `.epub` is a ZIP read alone, as
/// upstream's MIME types say; the porting specification, D1 and F18), and
/// the person may write both the file and the folder its replacement is
/// made in.
#[must_use]
pub fn is_modifiable(path: &Path, format: Format) -> bool {
    let named = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(format::by_name);
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    format.is_modifiable()
        && named.is_none_or(|(kind, _)| kind.creatable || kind.format != format)
        && may_write(path)
        && may_write(folder)
}

/// Whether the person may write `path`, by its permissions as access(2)
/// says with the effective IDs: a file to be replaced, or a folder a new
/// file goes into.
#[must_use]
pub fn may_write(path: &Path) -> bool {
    atomos_syscall::fs::accessat(
        atomos_syscall::fs::CWD,
        path,
        atomos_syscall::fs::Access::WRITE_OK,
        atomos_syscall::fs::AtFlags::EACCESS,
    )
    .is_ok()
}

/// Reads the archive from its start, and hands `visitor` each entry whose
/// place `chosen` names, with what `chosen` holds for it and its data, in
/// the archive's order. An encrypted entry is never handed on: the caller
/// leaves it out first.
///
/// # Errors
///
/// [`Error::Open`] and [`Error::Damaged`] as [`open`], an encrypted entry
/// among `positions` as [`Error::Encrypted`], and what `visitor` returns.
pub fn visit<T>(
    archive: &Archive,
    chosen: &BTreeMap<usize, T>,
    control: &Control,
    visitor: &mut dyn FnMut(&Entry, &T, &mut Data<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    if let Some(entry) = chosen
        .keys()
        .filter_map(|position| archive.listing.at(*position))
        .find(|entry| entry.encrypted)
    {
        return Err(Error::Encrypted {
            entry: entry.path.to_string(),
        });
    }
    if chosen.is_empty() {
        return Ok(());
    }
    let file = opened(&archive.path)?;
    match archive.format.container {
        // A tar archive is read through to the entries chosen, the data of
        // those before skipped by reading it: Stop ends the skipping too.
        Container::Tar => tar::visit(
            archive,
            Stoppable {
                inner: file,
                control,
            },
            chosen,
            control,
            visitor,
        ),
        Container::Zip => zip::visit(archive, file, chosen, visitor),
        Container::Single => single::visit(archive, file, chosen, visitor),
    }
    .map_err(|error| settled(control, error))
}

/// Reads every entry's data through, as extraction would but writing
/// nothing: each compression's and ZIP's checksums are checked on the way
/// (upstream's "Test Integrity", which ran `7z t` or read through
/// libarchive).
///
/// # Errors
///
/// What [`visit`] says: [`Error::Damaged`] where the archive fails a
/// check, [`Error::Encrypted`] where an entry is encrypted.
pub fn test(archive: &Archive, control: &Control) -> Result<(), Error> {
    // Each entry's data is held to the size its header says.
    let chosen: BTreeMap<usize, Option<u64>> = archive
        .listing
        .entries()
        .iter()
        .map(|entry| (entry.position, entry.size))
        .collect();
    control.begin(archive.listing.total_size());
    // A sink never fails: what fails is the archive's data.
    let failed = |source| damaged(&archive.path, source);
    visit(archive, &chosen, control, &mut |_, size, data| {
        crate::control::copied(data, &mut io::sink(), *size, control, &failed, &failed).map(drop)
    })
}

/// When a file was last modified, by its metadata, in seconds since the
/// epoch; nothing before it or where the system does not say.
fn modified_of(metadata: &Metadata) -> Option<i64> {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|since| i64::try_from(since.as_secs()).ok())
}

/// What an operation that failed while `control` was cancelled ends with:
/// [`Error::Cancelled`], whatever its last read made of being stopped.
pub(crate) fn settled(control: &Control, error: Error) -> Error {
    if control.is_cancelled() {
        return Error::Cancelled;
    }
    error
}

/// The file at `path`, opened for reading.
pub(crate) fn opened(path: &Path) -> Result<File, Error> {
    File::open(path).map_err(|source| Error::Open {
        path: path.to_owned(),
        source,
    })
}

/// The bounds a tar or ZIP reader is held to, of the engine's `limits`:
/// its count of entries. A name is not bounded there, as the engine
/// refuses a name too long as that entry's alone. Nor are sizes, their
/// total, or a compression's ratio: extraction refuses, before a byte is
/// written, what the destination cannot hold, and stops a stream that
/// says more than its header did, so such a bound would only refuse a
/// disk image the destination can hold. The bound of metadata stays the
/// readers' own.
pub(crate) fn bounds(limits: &Limits) -> atomos_archive::limits::Limits {
    atomos_archive::limits::Limits {
        entries: limits.entries,
        name_bytes: usize::MAX,
        entry_bytes: u64::MAX,
        expanded_bytes: u64::MAX,
        ratio: u64::MAX,
        ..atomos_archive::limits::Limits::default()
    }
}

/// The error of an archive changed since it was listed: it no longer holds
/// an entry it was listed with.
pub(crate) fn changed(path: &Path) -> Error {
    damaged(
        path,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the archive no longer holds the entry it was listed with",
        ),
    )
}

/// The error of an archive that cannot be read through.
pub(crate) fn damaged(path: &Path, source: io::Error) -> Error {
    Error::Damaged {
        path: path.to_owned(),
        source,
    }
}

/// The format of the archive in `file`, told by its first bytes and, after
/// a compression, by the first bytes of what it holds; by its name only
/// where the bytes say nothing: raw LZMA, and a tar archive holding
/// nothing, whose first block is its end. `file` is left at its start.
fn identified(path: &Path, file: &mut File) -> Result<Format, Error> {
    let unreadable = |source| damaged(path, source);
    let head = first_block(&mut *file).map_err(unreadable)?;
    file.rewind().map_err(unreadable)?;
    let unsupported = || Error::Unsupported {
        path: path.to_owned(),
    };
    let named = path
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let named = format::by_name(&named).map(|(found, _)| found.format);
    let tar = |block: &[u8]| {
        format::is_tar(block)
            || (format::is_end(block)
                && named.is_some_and(|format| format.container == Container::Tar))
    };
    if format::is_zip(&head) {
        return Ok(Format {
            container: Container::Zip,
            compression: Compression::None,
        });
    }
    let compression = match format::compression_of(&head) {
        Some(compression) => compression,
        None if tar(&head) => {
            return Ok(Format {
                container: Container::Tar,
                compression: Compression::None,
            });
        }
        None => match named {
            Some(format) if format.compression == Compression::Lzma => Compression::Lzma,
            _ => return Err(unsupported()),
        },
    };
    let decoded = first_block(codec::decoder(compression, &mut *file)).map_err(unreadable)?;
    file.rewind().map_err(unreadable)?;
    let container = if tar(&decoded) {
        Container::Tar
    } else {
        Container::Single
    };
    Ok(Format {
        container,
        compression,
    })
}

/// The first block of a stream, or all of it where it is shorter.
fn first_block(mut reader: impl Read) -> Result<Vec<u8>, io::Error> {
    let mut block = Vec::with_capacity(BLOCK);
    reader
        .by_ref()
        .take(u64::try_from(BLOCK).unwrap_or(u64::MAX))
        .read_to_end(&mut block)?;
    Ok(block)
}

/// A reader that fails once its operation is stopped, so that a decoder or
/// an archive's reader skipping a large entry ends at its next read. The
/// failure is no `Interrupted`, which `io::copy` and the readers above it
/// would retry for ever (the porting specification, F27); [`settled`] says
/// it as [`Error::Cancelled`].
pub(crate) struct Stoppable<'a, R> {
    /// What is read.
    pub(crate) inner: R,
    /// Whose cancel flag stops it.
    pub(crate) control: &'a Control,
}

impl<R: Read> Read for Stoppable<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.control.is_cancelled() {
            return Err(io::Error::other("the operation was stopped"));
        }
        self.inner.read(buffer)
    }
}

impl<R: Seek> Seek for Stoppable<'_, R> {
    fn seek(&mut self, position: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

/// A file whose bytes read are counted as the progress of listing it, and
/// which stops with its operation.
struct Counted<'a> {
    /// The file, stopped by the control that counts its bytes.
    inner: Stoppable<'a, File>,
}

impl Read for Counted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.inner
            .control
            .advance(u64::try_from(read).unwrap_or(u64::MAX));
        Ok(read)
    }
}

impl Seek for Counted<'_> {
    fn seek(&mut self, position: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read};
    use std::path::Path;

    use atomos_archive::tar::{Format, Header, Writer};

    use super::{Stoppable, settled, tar};
    use crate::control::{Control, Limits};
    use crate::error::Error;
    use crate::format::Compression;

    /// A reader that cancels `control` once `after` bytes were read, as
    /// the person's Stop does while a large entry is skipped.
    struct Cancelling<'a> {
        /// What is read.
        inner: Cursor<Vec<u8>>,
        /// What it cancels.
        control: &'a Control,
        /// After how many bytes.
        after: u64,
    }

    impl Read for Cancelling<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.inner.position() >= self.after {
                self.control.cancel();
            }
            let piece = buffer.len().min(4096);
            self.inner.read(&mut buffer[..piece])
        }
    }

    /// A tar archive of one entry of `size` zeros, and one after it.
    fn large(size: u64) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        for (name, size) in [(&b"large.bin"[..], size), (b"after.txt", 0)] {
            writer
                .put(&Header::file(name, size), &mut io::repeat(0).take(size))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        writer
            .finish()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn stop_ends_the_skipping_of_a_large_entry() {
        let bytes = large(4 << 20);
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let control = Control::new();
        let mut cancelling = Cancelling {
            inner: Cursor::new(bytes),
            control: &control,
            after: 64 * 1024,
        };
        let result = tar::list(
            Path::new("large.tar"),
            Stoppable {
                inner: &mut cancelling,
                control: &control,
            },
            Compression::None,
            &Limits::default(),
            &control,
        );
        let outcome = result.map(drop).map_err(|error| settled(&control, error));
        assert!(matches!(outcome, Err(Error::Cancelled)), "{outcome:?}");
        // It stopped within a piece or two of the cancel, far from the end.
        assert!(cancelling.inner.position() < total / 4);
    }

    #[test]
    fn a_stopped_read_fails_as_no_interruption() {
        let control = Control::new();
        control.cancel();
        let mut stopped = Stoppable {
            inner: Cursor::new(vec![0_u8; 8]),
            control: &control,
        };
        let failed = stopped
            .read(&mut [0_u8; 8])
            .map_or_else(|error| error.kind(), |_| panic!("read after Stop"));
        assert_ne!(failed, io::ErrorKind::Interrupted);
    }

    #[test]
    fn a_failure_of_an_operation_not_stopped_is_its_own() {
        let control = Control::new();
        let outcome = settled(&control, Error::AddedToItself);
        assert!(
            matches!(outcome, Error::AddedToItself),
            "{}",
            atomos_error::said(&outcome)
        );
    }
}
