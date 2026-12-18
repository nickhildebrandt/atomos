// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a new archive's entries go: one [`Sink`] for each container, which
//! takes folders, files and links in order and is finished once.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ::zip::write::{FullFileOptions, SimpleFileOptions};
use ::zip::{CompressionMethod, DateTime, ZipWriter};

use crate::codec::{Encoder, Level};
use crate::control::{Control, copied};
use crate::error::Error;
use crate::format::{Compression, Container, Format};
use crate::path::{EntryPath, Refusal};
use crate::sources::Addition;
use crate::time::Clock;

/// What an entry put into a sink is.
pub(crate) enum Payload<'a> {
    /// A folder.
    Folder,
    /// A file of the size said, read from `data`.
    File {
        /// Its size, which `data` must hold exactly.
        size: u64,
        /// Its data.
        data: &'a mut dyn Read,
        /// What a failure to read it is said as.
        unreadable: &'a dyn Fn(io::Error) -> Error,
    },
    /// A symbolic link to the target said.
    Link(&'a [u8]),
}

/// An entry's permission bits and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    /// Its permission bits.
    pub mode: u32,
    /// When it was modified, in seconds since the epoch.
    pub modified: i64,
}

/// What entries are written into.
pub(crate) trait Sink {
    /// Writes one entry.
    fn put(&mut self, path: &EntryPath, meta: Meta, payload: Payload<'_>) -> Result<(), Error>;

    /// Writes a hard link to `original`, an entry already put; nothing,
    /// and `false`, where the format holds no hard link.
    fn hard_link(
        &mut self,
        path: &EntryPath,
        meta: Meta,
        original: &EntryPath,
    ) -> Result<bool, Error>;

    /// Writes what ends the archive.
    fn finish(self: Box<Self>) -> Result<(), Error>;
}

/// A container that holds entries: what a [`Sink`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    /// A tar archive, compressed as said.
    Tar(Compression),
    /// A ZIP archive.
    Zip,
}

impl Holder {
    /// The holder of `format`; nothing for a single compressed file, which
    /// holds no entries but one file.
    pub(crate) fn of(format: Format) -> Option<Self> {
        match format.container {
            Container::Tar => Some(Self::Tar(format.compression)),
            Container::Zip => Some(Self::Zip),
            Container::Single => None,
        }
    }
}

/// The sink of `holder` writing into `file`, whose path `path` names it in
/// what is said.
pub(crate) fn sink<'a>(
    holder: Holder,
    level: Level,
    file: File,
    path: &Path,
    clock: &'a dyn Clock,
    control: &'a Control,
) -> Result<Box<dyn Sink + 'a>, Error> {
    Ok(match holder {
        Holder::Tar(compression) => {
            let encoder = Encoder::new(compression, level, file).map_err(writer_error(path))?;
            let mut builder = ::tar::Builder::new(encoder);
            builder.follow_symlinks(false);
            Box::new(Tar {
                builder,
                path: path.to_owned(),
                control,
            })
        }
        Holder::Zip => zip(ZipWriter::new(file), level, path, clock, control),
    })
}

/// Compresses the one file `addition` of `size` bytes into `file`, the
/// single compressed file at `path`.
pub(crate) fn compressed(
    addition: &Addition,
    size: u64,
    compression: Compression,
    level: Level,
    file: File,
    path: &Path,
    control: &Control,
) -> Result<(), Error> {
    let unwritable = writer_error(path);
    let unreadable = |source| Error::Source {
        path: addition.source.clone(),
        source,
    };
    let mut data = super::source_file(&addition.source, size).map_err(&unreadable)?;
    let mut encoder = Encoder::new(compression, level, file).map_err(&unwritable)?;
    copied(
        &mut data,
        &mut encoder,
        Some(size),
        control,
        &unreadable,
        &unwritable,
    )?;
    encoder
        .finish()
        .and_then(|file| file.sync_all())
        .map_err(unwritable)
}

/// The sink of a ZIP archive already being written by `writer`: a rewrite
/// copies the entries it keeps first, as they are stored.
pub(crate) fn zip<'a>(
    writer: ZipWriter<File>,
    level: Level,
    path: &Path,
    clock: &'a dyn Clock,
    control: &'a Control,
) -> Box<dyn Sink + 'a> {
    Box::new(Zip {
        writer,
        level,
        path: path.to_owned(),
        clock,
        control,
    })
}

/// What a failure to write the archive at `path` is said as.
pub(crate) fn writer_error(path: &Path) -> impl Fn(io::Error) -> Error + '_ {
    move |source| Error::Write {
        path: path.to_owned(),
        source,
    }
}

/// An entry's name as a path, its bytes as they are.
fn as_path(path: &EntryPath) -> &Path {
    Path::new(OsStr::from_bytes(path.as_bytes()))
}

/// A tar archive being written.
struct Tar<'a> {
    /// The archive, through its compression.
    builder: ::tar::Builder<Encoder<File>>,
    /// Its path.
    path: PathBuf,
    /// The operation's control.
    control: &'a Control,
}

impl Tar<'_> {
    /// A header of `kind` with `meta`.
    fn header(kind: ::tar::EntryType, meta: Meta, size: u64) -> ::tar::Header {
        let mut header = ::tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(meta.mode & 0o7777);
        header.set_mtime(u64::try_from(meta.modified).unwrap_or(0));
        header.set_size(size);
        header
    }
}

impl Sink for Tar<'_> {
    fn put(&mut self, path: &EntryPath, meta: Meta, payload: Payload<'_>) -> Result<(), Error> {
        let unwritable = writer_error(&self.path);
        match payload {
            Payload::Folder => {
                let mut header = Self::header(::tar::EntryType::Directory, meta, 0);
                self.builder
                    .append_data(&mut header, as_path(path), io::empty())
                    .map_err(unwritable)
            }
            Payload::File {
                size,
                data,
                unreadable,
            } => {
                let mut header = Self::header(::tar::EntryType::Regular, meta, size);
                let mut counted = Bounded {
                    inner: data,
                    left: size,
                    control: self.control,
                    failure: None,
                };
                let result = self
                    .builder
                    .append_data(&mut header, as_path(path), &mut counted);
                if let Some(failure) = counted.failure.take() {
                    return Err(failure.into_error(unreadable));
                }
                if counted.left != 0 {
                    return Err(Error::Changed {
                        path: as_path(path).to_owned(),
                    });
                }
                result.map_err(unwritable)
            }
            Payload::Link(target) => {
                let mut header = Self::header(::tar::EntryType::Symlink, meta, 0);
                self.builder
                    .append_link(&mut header, as_path(path), OsStr::from_bytes(target))
                    .map_err(unwritable)
            }
        }
    }

    fn hard_link(
        &mut self,
        path: &EntryPath,
        meta: Meta,
        original: &EntryPath,
    ) -> Result<bool, Error> {
        let mut header = Self::header(::tar::EntryType::Link, meta, 0);
        self.builder
            .append_link(&mut header, as_path(path), as_path(original))
            .map(|()| true)
            .map_err(writer_error(&self.path))
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        let unwritable = writer_error(&self.path);
        let encoder = self.builder.into_inner().map_err(&unwritable)?;
        encoder
            .finish()
            .map_err(&unwritable)?
            .sync_all()
            .map_err(unwritable)
    }
}

/// Why reading an entry's data for a tar archive stopped.
enum Failure {
    /// The person stopped it.
    Cancelled,
    /// The data could not be read.
    Unreadable(io::Error),
}

impl Failure {
    /// The error it is.
    fn into_error(self, unreadable: &dyn Fn(io::Error) -> Error) -> Error {
        match self {
            Self::Cancelled => Error::Cancelled,
            Self::Unreadable(source) => unreadable(source),
        }
    }
}

/// An entry's data handed to the tar writer: at most the size its header
/// says, counted, and stopped where the operation is cancelled. A failure
/// is kept, so that it is said as itself and not as the writer's.
struct Bounded<'a, 'b> {
    /// The data.
    inner: &'a mut dyn Read,
    /// The bytes the header still promises.
    left: u64,
    /// The operation's control.
    control: &'b Control,
    /// Why reading stopped, where it failed.
    failure: Option<Failure>,
}

impl Read for Bounded<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Not `Interrupted`: the tar writer's copy reads again after an
        // interruption, and would never stop.
        if self.control.is_cancelled() {
            self.failure = Some(Failure::Cancelled);
            return Err(io::Error::other("the operation was stopped"));
        }
        let room = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        if room == 0 {
            return Ok(0);
        }
        match self.inner.read(&mut buffer[..room]) {
            Ok(read) => {
                let read_bytes = u64::try_from(read).unwrap_or(u64::MAX);
                self.left -= read_bytes.min(self.left);
                self.control.advance(read_bytes);
                Ok(read)
            }
            Err(error) => {
                let kind = error.kind();
                self.failure = Some(Failure::Unreadable(error));
                Err(kind.into())
            }
        }
    }
}

/// A ZIP archive being written.
struct Zip<'a> {
    /// The archive.
    writer: ZipWriter<File>,
    /// How hard it compresses.
    level: Level,
    /// Its path.
    path: PathBuf,
    /// The clock MS-DOS's local times are made by.
    clock: &'a dyn Clock,
    /// The operation's control.
    control: &'a Control,
}

impl Zip<'_> {
    /// The options of an entry with `meta`: deflated at the level, its
    /// MS-DOS time in the person's time zone and its extended timestamp in
    /// UTC, which every reader of this century prefers.
    fn options(&self, meta: Meta, size: u64) -> FullFileOptions<'static, 'static> {
        let simple = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(i64::from(self.level.deflate())))
            .unix_permissions(meta.mode & 0o7777)
            .large_file(size >= u64::from(u32::MAX));
        let simple = match self.clock.civil(meta.modified).and_then(|civil| {
            DateTime::from_date_and_time(
                civil.year,
                civil.month,
                civil.day,
                civil.hour,
                civil.minute,
                civil.second,
            )
            .ok()
        }) {
            Some(time) => simple.last_modified_time(time),
            None => simple,
        };
        let full = simple.into_full_options();
        match u32::try_from(meta.modified) {
            Ok(seconds) => full
                .clone()
                .with_extended_timestamp(Some(seconds), None, None)
                .unwrap_or(full),
            Err(_) => full,
        }
    }
}

impl Sink for Zip<'_> {
    fn put(&mut self, path: &EntryPath, meta: Meta, payload: Payload<'_>) -> Result<(), Error> {
        let unwritable = writer_error(&self.path);
        let name = utf8(path, path.as_bytes())?;
        match payload {
            Payload::Folder => self
                .writer
                .add_directory(name, self.options(meta, 0))
                .map_err(|error| unwritable(error.into())),
            Payload::File {
                size,
                data,
                unreadable,
            } => {
                self.writer
                    .start_file(name, self.options(meta, size))
                    .map_err(|error| unwritable(error.into()))?;
                let written = copied(
                    data,
                    &mut self.writer,
                    Some(size),
                    self.control,
                    unreadable,
                    &unwritable,
                )?;
                if written == size {
                    Ok(())
                } else {
                    Err(Error::Changed {
                        path: as_path(path).to_owned(),
                    })
                }
            }
            // A ZIP archive's link target is UTF-8 too: one that is not is
            // refused as a name is, never written as another (F23).
            Payload::Link(target) => self
                .writer
                .add_symlink(name, utf8(path, target)?, self.options(meta, 0))
                .map_err(|error| unwritable(error.into())),
        }
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        let unwritable = writer_error(&self.path);
        self.writer
            .finish()
            .map_err(io::Error::from)
            .and_then(|file| file.sync_all())
            .map_err(unwritable)
    }

    fn hard_link(&mut self, _: &EntryPath, _: Meta, _: &EntryPath) -> Result<bool, Error> {
        Ok(false)
    }
}

/// `bytes` of the entry `path` -- its name or its link's target -- as the
/// UTF-8 a ZIP archive holds; an entry whose bytes are not is refused.
fn utf8(path: &EntryPath, bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidName {
        name: path.to_string(),
        refusal: Refusal::Encoding,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::path::Path;

    use super::{Holder, Meta, Payload, Sink, sink};
    use crate::codec::Level;
    use crate::control::{Control, Limits};
    use crate::error::Error;
    use crate::format::Compression;
    use crate::path::EntryPath;
    use crate::time::Utc;

    /// A sink of `holder` into a file of the test's own.
    fn opened<'a>(holder: Holder, control: &'a Control) -> Box<dyn Sink + 'a> {
        let file =
            tempfile::tempfile().unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        sink(
            holder,
            Level::Fast,
            file,
            Path::new("archive"),
            &Utc,
            control,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    }

    /// The name `a.txt`.
    fn name() -> EntryPath {
        EntryPath::read(b"a.txt", &Limits::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"))
    }

    /// What a failed read is said as.
    fn unreadable(source: io::Error) -> Error {
        Error::Source {
            path: "a.txt".into(),
            source,
        }
    }

    /// A reader that fails.
    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    /// Puts a file of `size` bytes said, read from `data`.
    fn put(sink: &mut dyn Sink, size: u64, data: &mut dyn Read) -> Result<(), Error> {
        let meta = Meta {
            mode: 0o644,
            modified: 0,
        };
        sink.put(
            &name(),
            meta,
            Payload::File {
                size,
                data,
                unreadable: &unreadable,
            },
        )
    }

    #[test]
    fn a_file_shorter_than_its_size_is_said_to_have_changed() {
        for holder in [Holder::Tar(Compression::None), Holder::Zip] {
            let control = Control::new();
            let mut sink = opened(holder, &control);
            let result = put(sink.as_mut(), 10, &mut &b"short"[..]);
            assert!(
                matches!(result, Err(Error::Changed { .. })),
                "{holder:?}: {result:?}"
            );
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_said_as_its_own_failure() {
        for holder in [Holder::Tar(Compression::Gzip), Holder::Zip] {
            let control = Control::new();
            let mut sink = opened(holder, &control);
            let result = put(sink.as_mut(), 10, &mut Broken);
            assert!(
                matches!(result, Err(Error::Source { .. })),
                "{holder:?}: {result:?}"
            );
        }
    }

    #[test]
    fn a_stopped_operation_stops_a_tar_entry() {
        let control = Control::new();
        let mut sink = opened(Holder::Tar(Compression::None), &control);
        control.cancel();
        let result = put(sink.as_mut(), 5, &mut &b"words"[..]);
        assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    }
}
