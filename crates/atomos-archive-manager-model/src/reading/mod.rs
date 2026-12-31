// SPDX-License-Identifier: GPL-3.0-or-later

//! An archive opened: listed, and its entries' data read in the archive's
//! order (upstream's `fr_archive_open`, `fr_archive_list` and libarchive's
//! read loop in `src/fr-archive-libarchive.c`) -- by a reader of its own.
//!
//! The engine parses no archive itself (decision 0114 as amended
//! 2026-12-20, decision 0139). Each open archive has its reader,
//! `atomos-archive-reader`: a helper started through the desktop's
//! launcher with the archive as a read-only descriptor and a
//! `SOCK_SEQPACKET` channel, confined before it reads a byte -- its
//! limits, no new privileges, a Landlock domain without paths, its seccomp
//! list -- which tells the archive's format by its content, lists it and
//! decodes the entries asked for, and answers in the messages of
//! [`protocol`]. The engine checks every name, size and
//! link it answers again (`members`), holds each entry's data to the
//! size the listing said, and writes beneath its destination with
//! `openat2` as before (`extraction`). Whatever an archive does to a
//! decoder, it does it in a process that can open nothing, reach nobody
//! and use no more than its limits; the engine sees a refusal or a reader
//! that ended.
//!
//! The reader lives as long as its [`Archive`]: listing starts it, each
//! later read asks it again -- a compressed tar archive has no index to
//! seek by, so it reads the archive from its start -- and an archive
//! dropped ends it. A reader that is stopped, that says nothing for its
//! deadline ([`QUIET`]) or that answers out of turn is ended by `SIGKILL`,
//! and the next read starts another.

mod members;
mod session;

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::{self, BufRead, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use atomos_archive::zip::Kind as ZipKind;
use atomos_syscall::fs::{Mode, OFlags};

use crate::control::{Control, Limits};
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format::{self, Format};
use crate::listing::Listing;
use crate::protocol::{self, Answer, Mode as ReadMode, Record, Request};
use members::{Validation, Validator};
use session::Session;

pub use session::{ARGUMENTS, Breach, Failure, NAME, QUIET, Reader};

/// An archive, opened and listed, and the reader that reads it.
#[derive(Debug)]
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
    /// What reads it: its file and its reader.
    pub reading: Reading,
}

/// What reads an open archive: its file, opened read-only -- what every
/// reader is handed -- the file as it was listed, and its reader, started
/// while it lives. One read at a time asks it.
#[derive(Debug)]
pub struct Reading {
    /// The file.
    file: File,
    /// The file as it was listed: an operation reads it only while its
    /// path still names it unchanged.
    listed: Identity,
    /// The reader's program.
    reader: Reader,
    /// The reader started, while it lives.
    session: Mutex<Option<Session>>,
}

/// A file as one read of its metadata found it: which file it is, its size
/// and when it was last modified, to the nanosecond. Another file renamed
/// over the path finds another, as does the file written in place to
/// another size or at a later tick of the file system's clock; a ZIP
/// archive written over within one tick is found by its reader, which
/// holds each entry's local header to its directory at every read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    /// The device that holds it.
    device: u64,
    /// Its inode on that device.
    inode: u64,
    /// Its size.
    size: u64,
    /// When it was last modified: seconds and nanoseconds since the epoch.
    modified: (i64, i64),
}

impl Identity {
    /// The identity of the file `metadata` describes.
    fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
        }
    }
}

/// What reads an entry's data: the visitor of [`visit`] is handed one. Its
/// pieces are the reader's messages' own, taken where they were received
/// ([`BufRead`]), so that data written from them is copied nowhere on the
/// way.
pub type Data<'a> = dyn BufRead + 'a;

/// Opens the archive at `path` and lists it, by a reader started from
/// `reader`.
///
/// # Errors
///
/// [`Error::Open`] where the file cannot be opened, [`Error::Unsupported`]
/// where it is no archive of a type the reader reads, or no regular file;
/// [`Error::Damaged`] where it cannot be read through,
/// [`Error::TooManyEntries`] beyond the limit, [`Error::TooManyFolders`]
/// where its names make more folders than that, [`Error::NamesEncrypted`]
/// where its names are encrypted, [`Error::Reader`] where the reader
/// failed, and [`Error::Cancelled`] where `control` was cancelled.
pub fn open(
    reader: &Reader,
    path: &Path,
    limits: &Limits,
    control: &Control,
) -> Result<Archive, Error> {
    let (file, metadata) = opened(path)?;
    if !metadata.is_file() {
        return Err(Error::Unsupported);
    }
    let size = metadata.len();
    let modified = modified_of(&metadata);
    control.begin(size);
    let mut session =
        Session::start(reader, &file).map_err(|failure| Error::Reader { source: failure })?;
    let (format, entries, refused) = listed(&mut session, path, modified, limits, control)?;
    let listing = Listing::new(entries, refused, limits, control)?;
    Ok(Archive {
        path: path.to_owned(),
        format,
        listing,
        size,
        modified,
        modifiable: is_modifiable(path, format),
        reading: Reading {
            file,
            listed: Identity::of(&metadata),
            reader: reader.clone(),
            session: Mutex::new(Some(session)),
        },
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
/// [`Error::Damaged`] as [`open`], an encrypted entry among `positions` as
/// [`Error::Encrypted`], [`Error::Reader`], and what `visitor` returns.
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
    let wanted: Vec<(&Entry, &T)> = chosen
        .iter()
        .filter_map(|(position, value)| archive.listing.at(*position).map(|entry| (entry, value)))
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let positions: Vec<usize> = wanted.iter().map(|(entry, _)| entry.position).collect();
    archive.asking(control, |session| {
        read(session, archive, &positions, ReadMode::Decoded, control)?;
        for (entry, value) in &wanted {
            begun(session, archive, entry.position, control)?;
            let mut data = EntryData {
                session: &mut *session,
                archive,
                control,
                position: entry.position,
                size: entry.size,
                given: 0,
                piece: 0,
                at: 0,
                ended: false,
                failure: None,
            };
            let visited = visitor(entry, value, &mut data);
            if visited.is_ok() {
                data.drain();
            }
            if let Some(failure) = data.failure.take() {
                return Err(failure);
            }
            visited?;
        }
        done(session, archive, control)
    })
}

/// Reads every entry's data through, as extraction would but writing
/// nothing: each compression's and ZIP's checksums are checked on the way
/// by the reader, which sends none of the data (upstream's "Test
/// Integrity", which ran `7z t` or read through libarchive). Its progress
/// is the bytes of the archive read.
///
/// # Errors
///
/// [`Error::Damaged`] where the archive fails a check,
/// [`Error::Encrypted`] where an entry is encrypted, [`Error::Reader`]
/// where the reader failed, and [`Error::Cancelled`].
pub fn test(archive: &Archive, control: &Control) -> Result<(), Error> {
    if let Some(entry) = archive
        .listing
        .entries()
        .iter()
        .find(|entry| entry.encrypted)
    {
        return Err(Error::Encrypted {
            entry: entry.path.to_string(),
        });
    }
    let positions: Vec<usize> = archive
        .listing
        .entries()
        .iter()
        .map(|entry| entry.position)
        .collect();
    if positions.is_empty() {
        return Ok(());
    }
    control.begin(archive.size);
    archive.asking(control, |session| {
        read(session, archive, &positions, ReadMode::Checked, control)?;
        let mut progress = Progress::default();
        for &position in &positions {
            begun(session, archive, position, control)?;
            loop {
                match answer(session, archive, control)? {
                    Answer::Progress { bytes } => progress.advanced(bytes, control),
                    Answer::End { position: ended } if ended == as_u64(position) => break,
                    _ => return Err(out_of_turn("no end of a checked entry")),
                }
            }
        }
        done(session, archive, control)
    })
}

/// The ZIP entries of `archive` at `positions`, rising, as they are stored,
/// for a copy that does not decode them (`writing`): each record the reader
/// answered held to what the listing said of its entry -- its kind, its
/// size and the bytes it stores -- and its stored bytes to lie within the
/// archive's file. The bytes themselves are copied from the engine's own
/// descriptor ([`Archive::source`]), never parsed.
///
/// # Errors
///
/// [`Error::Damaged`], [`Error::Reader`] for a record that does not match,
/// and [`Error::Cancelled`].
pub(crate) fn records(
    archive: &Archive,
    positions: &[usize],
    control: &Control,
) -> Result<Vec<Record>, Error> {
    if positions.is_empty() {
        return Ok(Vec::new());
    }
    archive.asking(control, |session| {
        read(session, archive, positions, ReadMode::Stored, control)?;
        let mut records = Vec::with_capacity(positions.len());
        for &position in positions {
            let record = loop {
                match answer(session, archive, control)? {
                    Answer::Progress { .. } => {}
                    Answer::Stored(record) if record.position == as_u64(position) => break record,
                    _ => return Err(out_of_turn("no record of a stored entry")),
                }
            };
            let stored = &record.stored;
            let fits = stored
                .at
                .checked_add(stored.compressed)
                .is_some_and(|end| end <= archive.size);
            let listed = archive.listing.at(position).is_some_and(|entry| {
                let kind = matches!(
                    (&entry.kind, stored.kind),
                    (EntryKind::Folder, ZipKind::Directory)
                        | (EntryKind::File, ZipKind::File)
                        // A link the engine does not make -- its target
                        // empty, encrypted or too long -- is listed as a
                        // special file, and copied as it is stored.
                        | (
                            EntryKind::SymbolicLink(_) | EntryKind::Special,
                            ZipKind::Symlink
                        )
                );
                // A folder is listed without sizes: its record's, which a
                // writer may give a deflated nothing, are copied as they are.
                kind && stored.encryption.is_some() == entry.encrypted
                    && (entry.is_folder()
                        || (entry.size == Some(stored.size)
                            && entry.packed == Some(stored.compressed)))
            });
            if !fits || !listed {
                return Err(out_of_turn("a record unlike its entry's listing"));
            }
            records.push(record);
        }
        done(session, archive, control)?;
        Ok(records)
    })
}

impl Archive {
    /// The archive's own file, read where a record places its stored
    /// bytes: a reader of the descriptor every reader is handed, at a
    /// place of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Open`] and [`Error::Damaged`] where the archive's path no
    /// longer names the file listed, unchanged.
    pub(crate) fn source(&self) -> Result<Positioned<&File>, Error> {
        self.unchanged()?;
        Ok(Positioned::new(&self.reading.file, self.size))
    }

    /// Whether the archive's path still names the file that was listed,
    /// unchanged: an archive replaced, or written in place, since is
    /// neither read nor rewritten from what was listed, as the person
    /// would then act on a file other than the one at its path.
    ///
    /// # Errors
    ///
    /// [`Error::Open`] where its path names nothing now, and
    /// [`Error::Damaged`] where it names another file or a changed one.
    fn unchanged(&self) -> Result<(), Error> {
        let now = std::fs::metadata(&self.path).map_err(|source| Error::Open {
            path: self.path.clone(),
            source,
        })?;
        if Identity::of(&now) == self.reading.listed {
            return Ok(());
        }
        Err(damaged(
            &self.path,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the archive was replaced or changed since it was listed",
            ),
        ))
    }

    /// `work` done with the archive's reader -- the one that lives, or one
    /// started now -- which is kept where the work succeeds and ended
    /// where it fails, as its state is then not known.
    fn asking<R>(
        &self,
        control: &Control,
        work: impl FnOnce(&mut Session) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.unchanged()?;
        let reading = &self.reading;
        let mut held = reading
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut session = match held.take() {
            Some(session) => session,
            None => Session::start(&reading.reader, &reading.file)
                .map_err(|failure| Error::Reader { source: failure })?,
        };
        match work(&mut session) {
            Ok(done) => {
                *held = Some(session);
                Ok(done)
            }
            // Dropped: ended by SIGKILL and waited for.
            Err(error) => Err(settled(control, error)),
        }
    }
}

/// The format and entries of the archive `session` reads, each member
/// checked as it comes ([`Validator`]), and those whose names were
/// refused; its progress the bytes of the archive read.
fn listed(
    session: &mut Session,
    path: &Path,
    modified: Option<i64>,
    limits: &Limits,
    control: &Control,
) -> Result<(Format, Vec<Entry>, Vec<Refused>), Error> {
    let entries = u64::try_from(limits.entries).unwrap_or(u64::MAX);
    let named = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(format::by_name)
        .map(|(kind, _)| kind.format);
    sent(session, &Request::List { entries, named }, control)?;
    // A reader identifying a stream that decodes little from much -- empty
    // members of gzip, padding between xz streams -- says its progress
    // before it knows the format.
    let mut progress = Progress::default();
    let format = loop {
        match answered(session, control)? {
            Answer::Format(format) => break format,
            Answer::Progress { bytes } => progress.advanced(bytes, control),
            Answer::Failed(failure) => return Err(listing_refused(path, failure)),
            _ => return Err(out_of_turn("no format first")),
        }
    };
    let validated = |validation| match validation {
        Validation::Error(error) => error,
        Validation::Unexpected(said) => out_of_turn(said),
    };
    let mut validator = Validator::new(path, format, limits);
    loop {
        match answered(session, control)? {
            Answer::Member(member) => validator.take(member).map_err(validated)?,
            Answer::Progress { bytes } => progress.advanced(bytes, control),
            Answer::Listed { count } => {
                if count < validator.next_place() {
                    return Err(out_of_turn("a count below the places listed"));
                }
                if !session.answered_all() {
                    return Err(out_of_turn("answers after the end"));
                }
                let (entries, refused) = validator.finished(modified).map_err(validated)?;
                return Ok((format, entries, refused));
            }
            Answer::Failed(failure) => return Err(listing_refused(path, failure)),
            _ => return Err(out_of_turn("no member, progress or end of a listing")),
        }
    }
}

/// The read of the entries at `positions`, rising, asked for in `mode`.
fn read(
    session: &mut Session,
    archive: &Archive,
    positions: &[usize],
    mode: ReadMode,
    control: &Control,
) -> Result<(), Error> {
    control.checked()?;
    let positions = positions.iter().map(|&position| as_u64(position)).collect();
    sent(session, &Request::Choose { positions }, control)?;
    sent(
        session,
        &Request::Read {
            mode,
            format: archive.format,
        },
        control,
    )
}

/// The beginning of the entry at `position`, past any progress.
fn begun(
    session: &mut Session,
    archive: &Archive,
    position: usize,
    control: &Control,
) -> Result<(), Error> {
    loop {
        match answer(session, archive, control)? {
            Answer::Progress { .. } => {}
            Answer::Begin { position: begun } if begun == as_u64(position) => return Ok(()),
            _ => return Err(out_of_turn("no beginning of a chosen entry")),
        }
    }
}

/// The end of a read, past any progress.
fn done(session: &mut Session, archive: &Archive, control: &Control) -> Result<(), Error> {
    loop {
        match answer(session, archive, control)? {
            Answer::Progress { .. } => continue,
            Answer::Done => {}
            _ => return Err(out_of_turn("no end of a read")),
        }
        if session.answered_all() {
            return Ok(());
        }
        return Err(out_of_turn("answers after the end"));
    }
}

/// The next answer of the reader of `archive`, a failure said as the
/// engine's error.
fn answer<'s>(
    session: &'s mut Session,
    archive: &Archive,
    control: &Control,
) -> Result<Answer<'s>, Error> {
    match answered(session, control)? {
        Answer::Failed(failure) => Err(refused(&archive.path, &failure)),
        answer => Ok(answer),
    }
}

/// The next answer of the reader.
fn answered<'s>(session: &'s mut Session, control: &Control) -> Result<Answer<'s>, Error> {
    session.receive(control).map_err(interruption)
}

/// `request` sent to the reader, unless `control` is cancelled first.
fn sent(session: &mut Session, request: &Request, control: &Control) -> Result<(), Error> {
    session.send(request, control).map_err(interruption)
}

/// A wait that ended with no answer, as the engine's error: a stopped
/// operation as such, any other as the reader's failure.
fn interruption(failure: Failure) -> Error {
    match failure {
        Failure::Cancelled { .. } => Error::Cancelled,
        failure => Error::Reader { source: failure },
    }
}

/// What the engine says of an archive its reader found damaged, in place
/// of the reader's own words: those name the entry it failed on (a ZIP
/// archive's "entry `report.pdf` lies over another's bytes"), which no
/// error's text holds (CONTRIBUTING §12d, REQ-SEC-250).
const DAMAGED_UNSAID: &str =
    "the archive reader found it damaged, in words withheld as they may name an entry";

/// What the reader refused while it listed the archive at `path`: an
/// archive whose names are encrypted -- a 7z archive's header -- as
/// [`Error::NamesEncrypted`], all else as [`refused`] says it.
fn listing_refused(path: &Path, failure: protocol::Failure) -> Error {
    match failure {
        protocol::Failure::Encrypted => Error::NamesEncrypted {
            path: path.to_owned(),
        },
        other => refused(path, &other),
    }
}

/// What the reader refused, as the engine says it of the archive at
/// `path`.
fn refused(path: &Path, failure: &protocol::Failure) -> Error {
    match failure {
        protocol::Failure::Unsupported => Error::Unsupported,
        protocol::Failure::Damaged { .. } => damaged(
            path,
            io::Error::new(io::ErrorKind::InvalidData, DAMAGED_UNSAID),
        ),
        protocol::Failure::TooManyEntries { limit } => Error::TooManyEntries {
            limit: usize::try_from(*limit).unwrap_or(usize::MAX),
        },
        protocol::Failure::Changed => changed(path),
        protocol::Failure::Encrypted => out_of_turn("an encrypted entry it was not asked for"),
        protocol::Failure::Request => out_of_turn("a request refused"),
    }
}

/// The error of a reader that answered out of turn: it is ended.
fn out_of_turn(said: &'static str) -> Error {
    Error::Reader {
        source: Failure::Breach {
            helper: NAME,
            breach: Breach::OutOfTurn { said },
        },
    }
}

/// A place as the protocol says it.
fn as_u64(position: usize) -> u64 {
    u64::try_from(position).unwrap_or(u64::MAX)
}

/// The bytes of the archive the reader has said it read, counted on a
/// control as they rise.
#[derive(Debug, Default)]
struct Progress {
    /// The bytes it said last.
    said: u64,
}

impl Progress {
    /// `bytes` said: what they rose by counted on `control`; a fall is no
    /// progress.
    fn advanced(&mut self, bytes: u64, control: &Control) {
        if bytes > self.said {
            control.advance(bytes - self.said);
            self.said = bytes;
        }
    }
}

/// One entry's data, as the reader sends it: pieces until its end. A
/// failure of the reader is kept, so that the visit says it rather than
/// what the visitor made of the read that failed.
struct EntryData<'a> {
    /// The reader.
    session: &'a mut Session,
    /// The archive it reads.
    archive: &'a Archive,
    /// Whose cancel flag stops the wait.
    control: &'a Control,
    /// The entry's place.
    position: usize,
    /// Its size, where its listing said it: its data is exactly that long.
    size: Option<u64>,
    /// The bytes of its data the reader has given.
    given: u64,
    /// The length of the piece being read: the session's last data
    /// ([`Session::data`]), where its message was received.
    piece: usize,
    /// How much of it was.
    at: usize,
    /// Whether the entry's end came.
    ended: bool,
    /// What failed, where something did.
    failure: Option<Error>,
}

impl EntryData<'_> {
    /// The rest of the entry read and dropped, up to its end, for a
    /// visitor that takes no data, or not all of it -- or up to a failure,
    /// which a failed read always keeps.
    fn drain(&mut self) {
        while let Ok(piece @ 1..) = self.fill_buf().map(<[u8]>::len) {
            self.consume(piece);
        }
    }
}

impl Read for EntryData<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let piece = self.fill_buf()?;
        let count = buffer.len().min(piece.len());
        buffer[..count].copy_from_slice(&piece[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl BufRead for EntryData<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        loop {
            if self.at < self.piece {
                return Ok(&self.session.data()[self.at..]);
            }
            if self.ended {
                return Ok(&[]);
            }
            if self.failure.is_some() {
                return Err(io::Error::other("the archive reader failed"));
            }
            let answer = answer(self.session, self.archive, self.control);
            match answer {
                Ok(Answer::Data(piece)) => {
                    let piece = piece.len();
                    self.given = self.given.saturating_add(as_u64(piece));
                    if self.size.is_some_and(|size| self.given > size) {
                        let error = out_of_turn("more data than its size");
                        return Err(self.failed(error));
                    }
                    self.piece = piece;
                    self.at = 0;
                }
                Ok(Answer::Progress { .. }) => {}
                Ok(Answer::End { position }) if position == as_u64(self.position) => {
                    if self.size.is_some_and(|size| self.given != size) {
                        let error = out_of_turn("less data than its size");
                        return Err(self.failed(error));
                    }
                    self.ended = true;
                }
                Ok(_) => {
                    let error = out_of_turn("no data or end of an entry");
                    return Err(self.failed(error));
                }
                Err(error) => return Err(self.failed(error)),
            }
        }
    }

    fn consume(&mut self, amount: usize) {
        self.at = self.at.saturating_add(amount).min(self.piece);
    }
}

impl EntryData<'_> {
    /// `error` kept as what failed, and the read's error that says it.
    fn failed(&mut self, error: Error) -> io::Error {
        let said = io::Error::new(io::ErrorKind::InvalidData, error.to_string());
        self.failure = Some(error);
        said
    }
}

/// A reader of a file at a place of its own: each read a `pread(2)` from
/// it, each seek a move of it, so that two readers of one open file --
/// the engine's and its archive reader's, which share the file's offset --
/// never move each other. Its length is the file's when it was made. The
/// file is owned or borrowed: a confined reader closes no descriptor.
#[derive(Debug)]
pub struct Positioned<F = File> {
    /// The file.
    file: F,
    /// Where the next read starts.
    at: u64,
    /// The file's length.
    length: u64,
}

impl<F: Borrow<File>> Positioned<F> {
    /// A reader of `file`, `length` bytes long, at its start.
    #[must_use]
    pub fn new(file: F, length: u64) -> Self {
        Self {
            file,
            at: 0,
            length,
        }
    }

    /// The reader moved back to the file's start, which it always may be.
    pub fn restart(&mut self) {
        self.at = 0;
    }
}

impl<F: Borrow<File>> Read for Positioned<F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.file.borrow().read_at(buffer, self.at)?;
        self.at = self
            .at
            .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        Ok(read)
    }
}

impl<F> Seek for Positioned<F> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let moved = match position {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => self.length.checked_add_signed(by),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
        };
        self.at = moved.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a seek before the file's start or past what a place can hold",
            )
        })?;
        Ok(self.at)
    }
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

/// The file at `path`, opened for reading -- no terminal taken, and
/// without waiting where it is a pipe -- and what it is.
pub(crate) fn opened(path: &Path) -> Result<(File, Metadata), Error> {
    let flags = OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK;
    atomos_syscall::fs::open(path, flags, Mode::empty())
        .map(File::from)
        .map_err(io::Error::from)
        .and_then(|file| file.metadata().map(|metadata| (file, metadata)))
        .map_err(|source| Error::Open {
            path: path.to_owned(),
            source,
        })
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

/// A reader that fails once its operation is stopped, so that a copy of a
/// large entry ends at its next read. The failure is no `Interrupted`,
/// which `io::copy` and the readers above it would retry for ever (the
/// porting specification, F27); [`settled`] says it as
/// [`Error::Cancelled`].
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
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read, Seek as _, SeekFrom};
    use std::path::Path;

    use super::{Positioned, Progress, Stoppable, listing_refused, refused, settled};
    use crate::control::Control;
    use crate::error::Error;
    use crate::protocol::{self, Failure};

    /// Verifies: REQ-SEC-250. Technique: partition -- a damaged archive
    /// the reader says in words that name an entry, and an archive of no
    /// type it reads. Oracle: the journal's content rule (CONTRIBUTING
    /// §12d): the engine's error, said whole with every cause under it, is
    /// exactly the engine's own words, which name neither the archive nor
    /// the entry.
    #[test]
    fn a_reader_s_words_of_a_damaged_archive_are_never_said_on() {
        let archive = Path::new("/home/ada/letters.zip");
        let damaged = refused(
            archive,
            &protocol::Failure::damaged(
                "the ZIP archive's entry `to Lovelace.txt` lies over another's bytes",
            ),
        );
        assert_eq!(
            atomos_error::said(&damaged),
            "the archive could not be read: the archive reader found it damaged, in words \
             withheld as they may name an entry"
        );
        match &damaged {
            Error::Damaged { path, .. } => assert_eq!(path, archive),
            other => panic!("not damaged: {other:?}"),
        }
        let unsupported = refused(archive, &protocol::Failure::Unsupported);
        assert_eq!(
            atomos_error::said(&unsupported),
            "the file is no archive of a type that can be read"
        );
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
        assert_eq!(stopped.seek(SeekFrom::Start(3)).ok(), Some(3));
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
        control.cancel();
        assert!(matches!(
            settled(&control, Error::AddedToItself),
            Error::Cancelled
        ));
    }

    #[test]
    fn progress_counts_what_the_reader_s_bytes_rose_by_and_never_a_fall() {
        let control = Control::new();
        control.begin(100);
        let mut progress = Progress::default();
        progress.advanced(40, &control);
        progress.advanced(30, &control);
        progress.advanced(70, &control);
        assert_eq!(control.progress(), Some((70, 100)));
    }

    #[test]
    fn a_positioned_reader_reads_at_its_own_place_whatever_the_file_s_offset() {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("file");
        std::fs::write(&path, b"0123456789")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut file = std::fs::File::open(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let shared = file
            .try_clone()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut positioned = Positioned::new(shared, 10);
        // The shared offset moved by another reader moves nothing here.
        file.seek(SeekFrom::Start(7))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut read = [0_u8; 3];
        positioned
            .read_exact(&mut read)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(&read, b"012");
        assert_eq!(positioned.seek(SeekFrom::End(-2)).ok(), Some(8));
        assert_eq!(positioned.seek(SeekFrom::Current(-1)).ok(), Some(7));
        let mut rest = Vec::new();
        positioned
            .read_to_end(&mut rest)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(rest, b"789");
        for refused in [SeekFrom::End(-11), SeekFrom::Current(i64::MIN)] {
            assert_eq!(
                positioned.seek(refused).map_err(|error| error.kind()),
                Err(io::ErrorKind::InvalidInput)
            );
        }
    }

    #[test]
    fn a_listing_refused_as_encrypted_names_the_archive_and_all_else_is_refused() {
        let encrypted = listing_refused(Path::new("/home/hidden.7z"), Failure::Encrypted);
        assert!(
            matches!(&encrypted, Error::NamesEncrypted { path } if path == Path::new("/home/hidden.7z")),
            "{}",
            atomos_error::said(&encrypted)
        );
        let unsupported = listing_refused(Path::new("/home/odd.7z"), Failure::Unsupported);
        assert!(
            matches!(&unsupported, Error::Unsupported),
            "{}",
            atomos_error::said(&unsupported)
        );
    }
}
