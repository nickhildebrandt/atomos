// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a new archive's entries go: one [`Sink`] for each container, which
//! takes folders, files and links in order and is finished once.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use atomos_archive::name::Name;
use atomos_archive::tar::{self, Kind};
use atomos_archive::zip::{self, Method};
use atomos_archive_encoder::Encoder;

use crate::codec::{self, Level};
use crate::control::{Control, PIECE, copied};
use crate::error::Error;
use crate::format::{Compression, Container, Format};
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
    fn put(&mut self, path: &Name, meta: Meta, payload: Payload<'_>) -> Result<(), Error>;

    /// Writes a hard link to `original`, an entry already put; nothing,
    /// and `false`, where the format holds no hard link.
    fn hard_link(&mut self, path: &Name, meta: Meta, original: &Name) -> Result<bool, Error>;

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
    file: &'a File,
    path: &Path,
    clock: &'a dyn Clock,
    control: &'a Control,
) -> Result<Box<dyn Sink + 'a>, Error> {
    Ok(match holder {
        Holder::Tar(compression) => {
            let encoder = codec::encoder(compression, level, file).map_err(writer_error(path))?;
            Box::new(Tar {
                writer: tar::Writer::new(encoder, tar::Format::Pax),
                path: path.to_owned(),
                control,
            })
        }
        Holder::Zip => zip(
            zip::Writer::new(file).map_err(|error| zip_error(path, error))?,
            level,
            path,
            clock,
            control,
        ),
    })
}

/// Compresses the one file `addition` of `size` bytes into `file`, the
/// single compressed file at `path`.
pub(crate) fn compressed(
    addition: &Addition,
    size: u64,
    compression: Compression,
    level: Level,
    file: &File,
    path: &Path,
    control: &Control,
) -> Result<(), Error> {
    let unwritable = writer_error(path);
    let unreadable = super::unreadable_source(addition);
    let mut data = BufReader::with_capacity(PIECE, super::source_file(addition, size)?);
    let mut encoder = codec::encoder(compression, level, file).map_err(&unwritable)?;
    copied(
        &mut data,
        &mut encoder,
        Some(size),
        control,
        &unreadable,
        &unwritable,
    )?;
    encoder.finish().map_err(unwritable)?;
    Ok(())
}

/// The sink of a ZIP archive already being written by `writer`: a rewrite
/// copies the entries it keeps first, as they are stored.
pub(crate) fn zip<'a>(
    writer: zip::Writer<&'a File>,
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

/// What a failure of the ZIP writer at `path` is said as: the archive not
/// written, with the writer's error under it ([`zip_cause`]).
pub(crate) fn zip_error(path: &Path, error: zip::Error) -> Error {
    Error::Write {
        path: path.to_owned(),
        source: zip_cause(error, io::ErrorKind::Other),
    }
}

/// What a failure of the tar writer at `path` is said as: the archive not
/// written, with the writer's error under it ([`tar_cause`]).
fn tar_error(path: &Path, error: tar::Error) -> Error {
    Error::Write {
        path: path.to_owned(),
        source: tar_cause(error),
    }
}

/// The ZIP writer's `error`, as the error of `kind` under the archive it
/// failed on: said whole where it names no entry, and by what failed
/// alone where it does. The writer's words name the entry
/// (`atomos_archive`'s "the ZIP archive's entry `report.pdf` ..."), which no
/// error's text holds (CONTRIBUTING §12d, REQ-SEC-250); the system's reason
/// is said by its kind.
pub(crate) fn zip_cause(error: zip::Error, kind: io::ErrorKind) -> io::Error {
    let said = match error {
        zip::Error::Data { source, .. } => format!(
            "the data of an entry of the ZIP archive could not be read: {}",
            source.kind()
        ),
        zip::Error::Size { size, .. } => format!(
            "the data of an entry of the ZIP archive is not the {size} bytes it was said to be"
        ),
        zip::Error::Unwritable { why, .. } => format!("an entry of the ZIP archive {why}"),
        zip::Error::Long { what, limit, .. } => format!(
            "an entry of the ZIP archive has a {what} longer than the {limit} bytes a reader takes"
        ),
        unnamed @ (zip::Error::Read(_) | zip::Error::Short(_) | zip::Error::Write(_)) => {
            return io::Error::new(kind, unnamed);
        }
    };
    io::Error::new(kind, said)
}

/// The tar writer's `error`, as the error under the archive it failed on,
/// as [`zip_cause`] says the ZIP writer's: whole where it names no member,
/// by what failed alone where it does.
fn tar_cause(error: tar::Error) -> io::Error {
    let said = match error {
        tar::Error::Data { source, .. } => format!(
            "the data of a member of the tar archive could not be read: {}",
            source.kind()
        ),
        tar::Error::Short { size, got, .. } => {
            format!("the data of a member of the tar archive ended after {got} of its {size} bytes")
        }
        tar::Error::Unholdable { what, .. } => {
            format!("a member of the tar archive has a {what} ustar cannot hold")
        }
        tar::Error::Long { what, limit, .. } => format!(
            "a member of the tar archive has a {what} longer than the {limit} bytes a reader takes"
        ),
        tar::Error::Unwritable { .. } => {
            "a member of the tar archive is of a kind a writer does not write".to_owned()
        }
        tar::Error::Slashed { .. } => {
            "a member of the tar archive is a file whose name ends in a slash".to_owned()
        }
        unnamed @ tar::Error::Write(_) => return io::Error::other(unnamed),
    };
    io::Error::other(said)
}

/// An entry's name as a path, its bytes as they are.
fn as_path(path: &Name) -> &Path {
    Path::new(OsStr::from_bytes(path.as_bytes()))
}

/// A tar archive being written.
struct Tar<'a> {
    /// The archive, through its compression.
    writer: tar::Writer<Encoder<&'a File>>,
    /// Its path.
    path: PathBuf,
    /// The operation's control.
    control: &'a Control,
}

/// A file's data, and what a failure to read it is.
type Data<'d> = (&'d mut dyn Read, &'d dyn Fn(io::Error) -> Error);

impl Tar<'_> {
    /// Writes the member `header` says at `path`, with `data` where it is a
    /// file: read to the size `header` says, no more and no less.
    fn put_member(
        &mut self,
        path: &Name,
        header: &tar::Header<'_>,
        data: Option<Data<'_>>,
    ) -> Result<(), Error> {
        let Some((data, unreadable)) = data else {
            return self
                .writer
                .put(header, &mut io::empty())
                .map_err(|error| tar_error(&self.path, error));
        };
        let mut counted = Bounded {
            inner: data,
            left: header.size,
            control: self.control,
            failure: None,
        };
        let result = self.writer.put(header, &mut counted);
        if let Some(failure) = counted.failure.take() {
            return Err(failure.into_error(unreadable));
        }
        // Data that ends before the size its header said changed since.
        result.map_err(|error| match error {
            tar::Error::Short { .. } => Error::Changed {
                path: as_path(path).to_owned(),
            },
            other => tar_error(&self.path, other),
        })
    }
}

/// A header of `kind` named `path`, with `meta`: owned by nobody named,
/// as the archive's reader on another machine would map a name to another
/// account.
fn tar_header(path: &Name, kind: Kind, meta: Meta) -> tar::Header<'_> {
    tar::Header {
        kind,
        mode: meta.mode & 0o7777,
        mtime: meta.modified,
        ..tar::Header::file(path.as_bytes(), 0)
    }
}

impl Sink for Tar<'_> {
    fn put(&mut self, path: &Name, meta: Meta, payload: Payload<'_>) -> Result<(), Error> {
        match payload {
            Payload::Folder => {
                let mut name = path.as_bytes().to_vec();
                name.push(b'/');
                let header = tar::Header {
                    name: &name,
                    ..tar_header(path, Kind::Directory, meta)
                };
                self.put_member(path, &header, None)
            }
            Payload::File {
                size,
                data,
                unreadable,
            } => {
                let header = tar::Header {
                    size,
                    ..tar_header(path, Kind::Regular, meta)
                };
                self.put_member(path, &header, Some((data, unreadable)))
            }
            Payload::Link(target) => {
                let header = tar::Header {
                    link: target,
                    ..tar_header(path, Kind::Symlink, meta)
                };
                self.put_member(path, &header, None)
            }
        }
    }

    fn hard_link(&mut self, path: &Name, meta: Meta, original: &Name) -> Result<bool, Error> {
        let header = tar::Header {
            link: original.as_bytes(),
            ..tar_header(path, Kind::HardLink, meta)
        };
        self.put_member(path, &header, None).map(|()| true)
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        let encoder = self
            .writer
            .finish()
            .map_err(|error| tar_error(&self.path, error))?;
        encoder.finish().map_err(writer_error(&self.path))?;
        Ok(())
    }
}

/// Why reading an entry's data for an archive's writer stopped.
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

/// An entry's data handed to an archive's writer: at most the size its
/// header says, counted, and stopped where the operation is cancelled. A
/// failure is kept, so that it is said as itself and not as the writer's.
struct Bounded<'a, 'b> {
    /// The data.
    inner: &'a mut dyn Read,
    /// The bytes the header still promises: no more are read.
    left: u64,
    /// The operation's control.
    control: &'b Control,
    /// Why reading stopped, where it failed.
    failure: Option<Failure>,
}

impl Read for Bounded<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Not `Interrupted`: a writer's copy reads again after an
        // interruption, and would never stop.
        if self.control.is_cancelled() {
            self.failure = Some(Failure::Cancelled);
            return Err(io::Error::other("the operation was stopped"));
        }
        let room = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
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
    writer: zip::Writer<&'a File>,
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
    /// The header of the entry `name` of `kind` with `meta`: deflated at
    /// the level, its MS-DOS time in the person's time zone and its
    /// extended timestamp in UTC, which every reader of this century
    /// prefers.
    fn header<'b>(&self, name: &'b str, kind: zip::Kind, meta: Meta) -> zip::Header<'b> {
        zip::Header {
            name,
            kind,
            mode: meta.mode & 0o7777,
            mtime: Some(meta.modified),
            civil: self.clock.civil(meta.modified).map(|civil| zip::Civil {
                year: civil.year,
                month: civil.month,
                day: civil.day,
                hour: civil.hour,
                minute: civil.minute,
                second: civil.second,
            }),
            method: if kind == zip::Kind::File {
                Method::Deflated
            } else {
                Method::Stored
            },
            level: self.level.deflate(),
        }
    }
}

impl Sink for Zip<'_> {
    fn put(&mut self, path: &Name, meta: Meta, payload: Payload<'_>) -> Result<(), Error> {
        let name = utf8(path, path.as_bytes())?;
        match payload {
            Payload::Folder => {
                let header = self.header(&name, zip::Kind::Directory, meta);
                self.writer
                    .put(&header, &mut io::empty(), 0)
                    .map_err(|error| zip_error(&self.path, error))
            }
            Payload::File {
                size,
                data,
                unreadable,
            } => {
                let header = self.header(&name, zip::Kind::File, meta);
                let mut counted = Bounded {
                    inner: data,
                    left: size,
                    control: self.control,
                    failure: None,
                };
                let result = self.writer.put(&header, &mut counted, size);
                if let Some(failure) = counted.failure.take() {
                    return Err(failure.into_error(unreadable));
                }
                // Data that ends before the size its header said changed
                // since.
                result.map_err(|error| match error {
                    zip::Error::Size { .. } => Error::Changed {
                        path: as_path(path).to_owned(),
                    },
                    other => zip_error(&self.path, other),
                })
            }
            // A ZIP archive's link target is UTF-8 too: one that is not is
            // refused as a name is, never written as another (F23).
            Payload::Link(target) => {
                let target = utf8(path, target)?;
                let header = self.header(&name, zip::Kind::Symlink, meta);
                self.writer
                    .put(&header, &mut target.as_bytes(), target.len() as u64)
                    .map_err(|error| zip_error(&self.path, error))
            }
        }
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        self.writer
            .finish()
            .map_err(|error| zip_error(&self.path, error))?;
        Ok(())
    }

    fn hard_link(&mut self, _: &Name, _: Meta, _: &Name) -> Result<bool, Error> {
        Ok(false)
    }
}

/// `bytes` of the entry `path` -- its name or its link's target -- as the
/// UTF-8 a ZIP archive holds; an entry whose bytes are not is refused.
fn utf8(path: &Name, bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::NotUtf8 {
        name: path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{self, Read};
    use std::path::Path;

    use atomos_archive::name::{Bounds, Form, Name};
    use atomos_archive::{tar, zip};

    use super::{Holder, Meta, Payload, Sink, sink, tar_error, zip_error};
    use crate::codec::Level;
    use crate::control::Control;
    use crate::error::Error;
    use crate::format::Compression;
    use crate::time::Utc;

    /// A file of the test's own.
    fn scratch_file() -> File {
        tempfile::tempfile().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A sink of `holder` into `file`.
    fn opened<'a>(holder: Holder, file: &'a File, control: &'a Control) -> Box<dyn Sink + 'a> {
        sink(
            holder,
            Level::Fast,
            file,
            Path::new("archive"),
            &Utc,
            control,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The name `a.txt`.
    fn name() -> Name {
        Name::read(b"a.txt", Form::Normalised, Bounds::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"))
    }

    /// What a failed read is said as.
    fn unreadable(source: io::Error) -> Error {
        Error::Source {
            path: std::path::PathBuf::from("a.txt"),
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
            let file = scratch_file();
            let mut sink = opened(holder, &file, &control);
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
            let file = scratch_file();
            let mut sink = opened(holder, &file, &control);
            let result = put(sink.as_mut(), 10, &mut Broken);
            assert!(
                matches!(result, Err(Error::Source { .. })),
                "{holder:?}: {result:?}"
            );
        }
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- every failure of the
    /// tar and the ZIP writer that names an entry, and one of each that
    /// names none. Oracle: the journal's content rule (CONTRIBUTING §12d):
    /// the archive not written is said whole, exactly, by what failed --
    /// never the archive's path nor the entry's name.
    #[test]
    fn a_writer_s_failure_is_said_without_the_entry_it_failed_on() {
        let path = Path::new("/home/ada/letters.zip");
        let name = || "to Lovelace.txt".to_owned();
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let said = [
            (
                zip_error(
                    path,
                    zip::Error::Data {
                        name: name(),
                        source: denied(),
                    },
                ),
                "a file could not be written: the data of an entry of the ZIP archive could \
                 not be read: permission denied",
            ),
            (
                zip_error(
                    path,
                    zip::Error::Size {
                        name: name(),
                        size: 5,
                    },
                ),
                "a file could not be written: the data of an entry of the ZIP archive is not \
                 the 5 bytes it was said to be",
            ),
            (
                zip_error(
                    path,
                    zip::Error::Unwritable {
                        name: name(),
                        why: "has a name ZIP cannot hold",
                    },
                ),
                "a file could not be written: an entry of the ZIP archive has a name ZIP \
                 cannot hold",
            ),
            (
                zip_error(path, zip::Error::Short("entry")),
                "a file could not be written: the ZIP archive's entry is cut short or out of it",
            ),
            (
                tar_error(
                    path,
                    tar::Error::Data {
                        name: name(),
                        source: denied(),
                    },
                ),
                "a file could not be written: the data of a member of the tar archive could \
                 not be read: permission denied",
            ),
            (
                tar_error(
                    path,
                    tar::Error::Short {
                        name: name(),
                        size: 10,
                        got: 5,
                    },
                ),
                "a file could not be written: the data of a member of the tar archive ended \
                 after 5 of its 10 bytes",
            ),
            (
                tar_error(
                    path,
                    tar::Error::Unholdable {
                        name: name(),
                        what: "name",
                    },
                ),
                "a file could not be written: a member of the tar archive has a name ustar \
                 cannot hold",
            ),
            (
                tar_error(path, tar::Error::Unwritable { name: name() }),
                "a file could not be written: a member of the tar archive is of a kind a \
                 writer does not write",
            ),
            (
                tar_error(path, tar::Error::Slashed { name: name() }),
                "a file could not be written: a member of the tar archive is a file whose name \
                 ends in a slash",
            ),
            (
                tar_error(path, tar::Error::Write(denied())),
                "a file could not be written: the tar archive could not be written: \
                 permission denied",
            ),
        ];
        for (error, text) in said {
            assert_eq!(atomos_error::said(&error), text);
        }
    }

    #[test]
    fn a_stopped_operation_stops_a_tar_entry() {
        let control = Control::new();
        let file = scratch_file();
        let mut sink = opened(Holder::Tar(Compression::None), &file, &control);
        control.cancel();
        let result = put(sink.as_mut(), 5, &mut &b"words"[..]);
        assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    }

    /// A file opened for reading alone, which every write fails.
    fn read_only() -> File {
        let named = tempfile::NamedTempFile::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        File::open(named.path()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A sink of `holder` into `file`, opened for reading alone.
    fn unwritable<'a>(holder: Holder, file: &'a File, control: &'a Control) -> Box<dyn Sink + 'a> {
        sink(
            holder,
            Level::Fast,
            file,
            Path::new("archive"),
            &Utc,
            control,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn every_write_that_fails_is_said_as_the_archive_s() {
        let meta = Meta {
            mode: 0o644,
            modified: 0,
        };
        for holder in [Holder::Tar(Compression::None), Holder::Zip] {
            let control = Control::new();
            let file = read_only();
            let results = [
                unwritable(holder, &file, &control).put(&name(), meta, Payload::Folder),
                put(
                    unwritable(holder, &file, &control).as_mut(),
                    1,
                    &mut &b"a"[..],
                ),
                unwritable(holder, &file, &control).put(&name(), meta, Payload::Link(b"b")),
                unwritable(holder, &file, &control)
                    .hard_link(&name(), meta, &name())
                    .map(drop),
                unwritable(holder, &file, &control).finish(),
            ];
            for (at, result) in results.iter().enumerate() {
                // A ZIP archive holds no hard link: nothing is written.
                if matches!(holder, Holder::Zip) && at == 3 {
                    assert!(result.is_ok(), "{holder:?}: {result:?}");
                    continue;
                }
                assert!(
                    matches!(
                        result,
                        Err(Error::Write { path, .. }) if path == Path::new("archive")
                    ),
                    "{holder:?} {at}: {result:?}"
                );
            }
        }
    }
}
