// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! 7z archives, as 7-Zip's `DOC/7zFormat.txt` lays them out, read from
//! their headers and decoded folder by folder, each solid folder once.
//!
//! [`read`] reads the signature header and the header it points to -- the
//! one a folder of its own packs and its CRC-32 holds where 7-Zip
//! compresses it, as it does by default -- and believes nothing it has not
//! checked:
//!
//! - both headers' CRC-32s, through atomos's one CRC-32 (decision 0234);
//! - the next header and every packed stream inside the file;
//! - every count of things that each take bytes of the header no larger
//!   than the bytes left can state; the folders and the files within
//!   [`Limits::entries`] alone -- a file with data may take no byte of the
//!   files' part, so a few bytes may state as many files as that bound,
//!   which the caller sets (the reader program: the entries the engine
//!   asks for) --, and their names within [`Limits::name_bytes`];
//! - every folder's coders and their inputs no more than 7-Zip's 64, as
//!   they are read, the coders a tree from the folder's output, no binding
//!   twice and none in a circle ([`Error::Cycle`]), and the memory they
//!   state together within [`Limits::memory`], what they leave shared
//!   among them;
//! - the substreams' sizes within their folder's, and as many files with
//!   data as substreams;
//! - each entry, and all of them together, within their bounds, and no
//!   folder expanding by more than [`Limits::ratio`] times what it packs.
//!
//! An entry's data is decoded by [`Archive::extract`]: for the entries
//! asked for, in the archive's order, each folder decoded once as far as
//! the last of them in it -- a solid folder holds many files in one stream,
//! and decoding it again for each would take its whole length each time --
//! and each entry's data held to its size and its CRC-32. A folder that
//! decodes to less than it states, or more, is refused as itself.
//!
//! The coders are the module `folder`'s. 7z's AES is recognised, and an encrypted
//! archive listed with its entries said to be encrypted and their data
//! refused, or, where its header is encrypted too, refused whole
//! ([`Error::EncryptedHeader`]): reading them waits for the format's
//! cryptography (roadmap M12.29's second part). Anti-items, which an
//! update archive holds to delete a file, are said as such
//! ([`Kind::Anti`]), with no data.

mod bcj2;
mod folder;
#[cfg(feature = "harness")]
pub mod harness;
mod header;
mod ppmd;

use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use crate::limits::Limits;
use folder::{Building, Folder};
use header::{Cursor, Item, SIGNATURE_HEADER, Streams, id};

pub use header::SIGNATURE;

/// How many times a header may be packed in a folder of its own: 7-Zip
/// packs it once; a header that packs itself again and again ends here.
const MOST_PACKINGS: usize = 4;

/// The Unix mode's file type bits, `S_IFMT`, and a symbolic link's.
const FILE_TYPE: u32 = 0o170_000;
/// `S_IFLNK`.
const SYMBOLIC_LINK: u32 = 0o120_000;

/// The attribute 7-Zip sets where the high half holds a Unix mode,
/// `FILE_ATTRIBUTE_UNIX_EXTENSION`.
const UNIX_EXTENSION: u32 = 0x8000;

/// Seconds from Windows' epoch, 1601-01-01, to Unix's, 1970-01-01.
const EPOCHS_APART: i64 = 11_644_473_600;

/// A Windows `FILETIME`'s ticks in a second: it counts 100 ns.
const TICKS: u64 = 10_000_000;

/// Why a 7z archive could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The archive could not be read, or what a coder decodes of it was
    /// refused.
    #[error("the 7z archive could not be read")]
    Read(#[source] io::Error),
    /// The file does not begin with 7z's signature.
    #[error("the file is no 7z archive: it does not begin with 7z's signature")]
    Signature,
    /// A major version other than 0, the only one there is.
    #[error(
        "the 7z archive is of version {major}.{minor}, which no reader of 7z's version 0 reads"
    )]
    Version {
        /// The major version.
        major: u8,
        /// The minor version.
        minor: u8,
    },
    /// A header, or a folder's data, whose CRC-32 is not the one stated.
    #[error("the 7z archive's {0} is not the CRC-32 its header states")]
    Checksum(&'static str),
    /// A header or a packed stream said to lie past the file's end.
    #[error("the 7z archive's {0} lies outside the file")]
    Outside(&'static str),
    /// A header that ends before what it states.
    #[error("the 7z archive's header is cut short")]
    Short,
    /// A property where another belongs.
    #[error("the 7z archive's header holds the property {found:#04x} where {wanted:#04x} belongs")]
    Property {
        /// The property found.
        found: u8,
        /// The one that belongs there.
        wanted: u8,
    },
    /// A header that states something no archive is.
    #[error("the 7z archive's header holds {0}")]
    Malformed(&'static str),
    /// A folder whose bindings lead in a circle, or leave a coder aside.
    #[error("the 7z archive binds the coders of a folder in a circle")]
    Cycle,
    /// A header larger than the reader holds in memory.
    #[error("the 7z archive's header is larger than the {limit} bytes it may be")]
    Metadata {
        /// The bound.
        limit: u64,
    },
    /// More entries than the reader counts.
    #[error("the 7z archive holds more than the {limit} entries it may hold")]
    Entries {
        /// The bound.
        limit: usize,
    },
    /// A name longer than the reader takes.
    #[error("the 7z archive has a name longer than the {limit} bytes it may have")]
    Name {
        /// The bound.
        limit: usize,
    },
    /// An entry larger than the reader hands on.
    #[error("the 7z archive's entry `{name}` is larger than the {limit} bytes it may be")]
    Large {
        /// The entry.
        name: String,
        /// The bound.
        limit: u64,
    },
    /// Entries larger together than the reader hands on.
    #[error("the 7z archive's entries are larger together than the {limit} bytes they may be")]
    Expanded {
        /// The bound.
        limit: u64,
    },
    /// A folder that says it expands by more than its ratio.
    #[error("the 7z archive has a folder that expands by more than {limit} times what it packs")]
    Ratio {
        /// The bound.
        limit: u64,
    },
    /// A folder's coders that state more memory together than they may
    /// take.
    #[error("the 7z archive's coders state more than the {limit} bytes of memory they may take")]
    Memory {
        /// The bound.
        limit: u64,
    },
    /// An entry's data that 7z's AES encrypts.
    #[error("the 7z archive's data is encrypted, which is not read here")]
    Encrypted,
    /// A header that 7z's AES encrypts: the names, too, are hidden.
    #[error("the 7z archive's header is encrypted: its names are hidden, which is not read here")]
    EncryptedHeader,
    /// A method, or a chain of coders, no coder here decodes.
    #[error("the 7z archive uses {0}, which is not read here")]
    Unsupported(String),
    /// A coder's properties its method does not take.
    #[error("the 7z archive's {0} coder has properties its method does not take")]
    Properties(String),
    /// An entry's data that is not what its header states.
    #[error("the 7z archive's entry `{name}` {why}")]
    Contents {
        /// The entry.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// An entry's data that its coders refuse, or that could not be read.
    #[error("the 7z archive's entry `{name}` could not be decoded")]
    Data {
        /// The entry.
        name: String,
        /// Why: the coder's refusal, or the archive's read that failed.
        #[source]
        source: io::Error,
    },
    /// Entries asked for that are none of the archive's, or not in its
    /// order.
    #[error("the 7z archive was asked for entries that it does not hold in that order")]
    Asked,
}

/// A read's failure as the reader says it: the refusal it carries where it
/// is one of this reader's -- an entry's data not its size or its CRC-32,
/// met by a caller's read in [`Archive::extract`] -- [`Error::Read`]
/// otherwise.
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        error.downcast::<Self>().unwrap_or_else(Self::Read)
    }
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A file: its data, or none for an empty one.
    File,
    /// A folder.
    Directory,
    /// A symbolic link, its data the target, as 7-Zip stores one where it
    /// keeps a Unix mode.
    SymbolicLink,
    /// An anti-item: the mark of a file or folder an update deleted, which
    /// holds nothing.
    Anti,
}

/// Where an entry's data lies: its folder, and its offset in what the
/// folder decodes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    /// The folder.
    folder: usize,
    /// The offset.
    offset: u64,
}

/// One entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name, as the archive writes it, parted by `/`.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// The size of its data.
    pub size: u64,
    /// What its folder packs it in, where the folder holds it alone.
    pub packed: Option<u64>,
    /// The CRC-32 of its data, where the header states it.
    pub crc: Option<u32>,
    /// When it was made, as a Windows `FILETIME`: 100 ns since 1601.
    pub created: Option<u64>,
    /// When it was last read, alike.
    pub accessed: Option<u64>,
    /// When it was last written, alike.
    pub modified: Option<u64>,
    /// Its Windows attributes, with a Unix mode in the high half where
    /// `0x8000` says so.
    pub attributes: Option<u32>,
    /// Whether 7z's AES encrypts its data.
    pub encrypted: bool,
}

impl Entry {
    /// Its Unix permission bits, where its attributes keep a Unix mode.
    #[must_use]
    pub fn unix_mode(&self) -> Option<u32> {
        self.attributes
            .filter(|attributes| attributes & UNIX_EXTENSION != 0)
            .map(|attributes| (attributes >> 16) & 0o7777)
    }

    /// When it was last written, in seconds since Unix's epoch, rounded
    /// down.
    #[must_use]
    pub fn modified_unix(&self) -> Option<i64> {
        self.modified.map(unix_seconds)
    }
}

/// The seconds since Unix's epoch of a Windows `FILETIME`, rounded down.
#[must_use]
pub fn unix_seconds(filetime: u64) -> i64 {
    // At most 2^64 / 10^7, which an i64 holds.
    i64::try_from(filetime / TICKS).unwrap_or(i64::MAX) - EPOCHS_APART
}

/// An archive, read: its entries, and the folders their data lies in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// The entries, in the archive's order.
    entries: Vec<Entry>,
    /// Where each entry's data lies; nothing for one with none.
    places: Vec<Option<Place>>,
    /// The packed streams, each where it lies and how long it is.
    packed: Vec<(u64, u64)>,
    /// The folders.
    folders: Vec<Folder>,
    /// The memory a folder's coders may take together.
    memory: u64,
}

/// The archive `source` holds, held to `limits`.
///
/// # Errors
///
/// Any of [`Error`]'s refusals of the headers, the folders and the
/// entries.
pub fn read<R: Read + Seek>(source: &mut R, limits: &Limits) -> Result<Archive, Error> {
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    let mut head = [0_u8; 32];
    let mut read = 0;
    while read < head.len() {
        match source.read(&mut head[read..])? {
            0 => break,
            more => read += more,
        }
    }
    if read < header::SIGNATURE.len() || head[..6] != header::SIGNATURE {
        return Err(Error::Signature);
    }
    if read < head.len() {
        return Err(Error::Outside("signature header"));
    }
    let start = header::start(&head)?;
    let mut archive = Archive {
        entries: Vec::new(),
        places: Vec::new(),
        packed: Vec::new(),
        folders: Vec::new(),
        memory: limits.memory,
    };
    // An archive of nothing: 7-Zip writes no next header.
    if start.size == 0 {
        return Ok(archive);
    }
    if start.size > limits.metadata_bytes {
        return Err(Error::Metadata {
            limit: limits.metadata_bytes,
        });
    }
    let at = SIGNATURE_HEADER
        .checked_add(start.offset)
        .filter(|at| at.checked_add(start.size).is_some_and(|end| end <= length))
        .ok_or(Error::Outside("next header"))?;
    let mut bytes =
        vec![0_u8; usize::try_from(start.size).map_err(|_| Error::Outside("next header"))?];
    source.seek(SeekFrom::Start(at))?;
    source.read_exact(&mut bytes)?;
    if atomos_checksum::IEEE.checksum(&bytes) != start.crc {
        return Err(Error::Checksum("next header"));
    }
    let shared = Rc::new(RefCell::new(source));
    for _ in 0..=MOST_PACKINGS {
        let mut cursor = Cursor::new(&bytes);
        match cursor.byte()? {
            id::HEADER => {
                let (streams, files) = main(&mut cursor, length, limits)?;
                (archive.entries, archive.places) = entries(&streams, files, limits)?;
                archive.packed = streams.packed;
                archive.folders = streams.folders;
                return Ok(archive);
            }
            id::ENCODED_HEADER => {
                let streams = header::streams(&mut cursor, length, limits)?;
                bytes = unpacked(&streams, &shared, limits)?;
            }
            found => {
                return Err(Error::Property {
                    found,
                    wanted: id::HEADER,
                });
            }
        }
    }
    Err(Error::Malformed(
        "a header packed more often than 7-Zip packs one",
    ))
}

/// The header a folder of its own packs, decoded whole and held to its
/// CRC-32.
fn unpacked<R: Read + Seek>(
    streams: &Streams,
    source: &Rc<RefCell<&mut R>>,
    limits: &Limits,
) -> Result<Vec<u8>, Error> {
    let [folder] = streams.folders.as_slice() else {
        return Err(Error::Malformed("a packed header of other than one folder"));
    };
    if folder.is_encrypted() {
        return Err(Error::EncryptedHeader);
    }
    let size = folder.size();
    if size > limits.metadata_bytes {
        return Err(Error::Metadata {
            limit: limits.metadata_bytes,
        });
    }
    let mut stream = Building {
        folder,
        packed: &streams.packed,
        source: Rc::clone(source),
        memory: limits.memory,
    }
    .stream()?;
    let mut bytes = Vec::new();
    stream
        .by_ref()
        .take(size)
        .read_to_end(&mut bytes)
        .map_err(|error| of_data("header", error))?;
    if bytes.len() as u64 != size {
        return Err(Error::Malformed(
            "a packed header shorter than its folder states",
        ));
    }
    // A folder that decodes past the size it states lies about it: its
    // last coder refuses the byte past, as an entry's folder does.
    io::copy(&mut stream.take(1), &mut io::sink()).map_err(|error| of_data("header", error))?;
    if folder
        .crc
        .is_some_and(|crc| atomos_checksum::IEEE.checksum(&bytes) != crc)
    {
        return Err(Error::Checksum("packed header"));
    }
    Ok(bytes)
}

/// The main header after its `kHeader`: its streams and its files.
fn main(
    cursor: &mut Cursor<'_>,
    length: u64,
    limits: &Limits,
) -> Result<(Streams, Vec<Item>), Error> {
    let mut next = cursor.byte()?;
    if next == id::ARCHIVE_PROPERTIES {
        header::archive_properties(cursor)?;
        next = cursor.byte()?;
    }
    if next == id::ADDITIONAL_STREAMS {
        return Err(Error::Unsupported("additional streams".to_owned()));
    }
    let mut streams = Streams::default();
    if next == id::MAIN_STREAMS {
        streams = header::streams(cursor, length, limits)?;
        next = cursor.byte()?;
    }
    let mut files = Vec::new();
    if next == id::FILES {
        files = header::files(cursor, limits)?;
        next = cursor.byte()?;
    }
    if next != id::END {
        return Err(Error::Property {
            found: next,
            wanted: id::END,
        });
    }
    Ok((streams, files))
}

/// The entries of `files`, each with data placed in the substreams of
/// `streams` in turn, held to `limits`.
fn entries(
    streams: &Streams,
    files: Vec<Item>,
    limits: &Limits,
) -> Result<(Vec<Entry>, Vec<Option<Place>>), Error> {
    for folder in &streams.folders {
        if folder.size() > packed(streams, folder).saturating_mul(limits.ratio) {
            return Err(Error::Ratio {
                limit: limits.ratio,
            });
        }
    }
    let mut substreams = streams
        .substreams
        .iter()
        .enumerate()
        .flat_map(|(folder, substreams)| {
            let alone = substreams.len() == 1;
            let mut offset = 0_u64;
            substreams.iter().map(move |substream| {
                let place = Place { folder, offset };
                offset += substream.size;
                (place, substream.size, substream.crc, alone)
            })
        });
    let mut entries = Vec::with_capacity(files.len());
    let mut places = Vec::with_capacity(files.len());
    let mut expanded = 0_u64;
    for file in files {
        let (place, size, crc, alone) = if file.stream {
            let (place, size, crc, alone) = substreams
                .next()
                .ok_or(Error::Malformed("more files with data than substreams"))?;
            (Some(place), size, crc, alone)
        } else {
            (None, 0, None, false)
        };
        if size > limits.entry_bytes {
            return Err(Error::Large {
                name: file.name,
                limit: limits.entry_bytes,
            });
        }
        expanded = expanded
            .checked_add(size)
            .filter(|expanded| *expanded <= limits.expanded_bytes)
            .ok_or(Error::Expanded {
                limit: limits.expanded_bytes,
            })?;
        let mode = file
            .attributes
            .filter(|attributes| attributes & UNIX_EXTENSION != 0)
            .map(|attributes| attributes >> 16);
        let kind = match (file.stream, file.anti, file.empty_file) {
            (true, ..) if mode.is_some_and(|mode| mode & FILE_TYPE == SYMBOLIC_LINK) => {
                Kind::SymbolicLink
            }
            (true, ..) | (false, false, true) => Kind::File,
            (false, true, _) => Kind::Anti,
            (false, false, false) => Kind::Directory,
        };
        let folder = place.map(|place| &streams.folders[place.folder]);
        let packed = folder
            .filter(|_| alone)
            .map(|folder| packed(streams, folder));
        entries.push(Entry {
            name: file.name,
            kind,
            size,
            packed,
            crc,
            created: file.created,
            accessed: file.accessed,
            modified: file.modified,
            attributes: file.attributes,
            encrypted: folder.is_some_and(Folder::is_encrypted),
        });
        places.push(place);
    }
    if substreams.next().is_some() {
        return Err(Error::Malformed("more substreams than files with data"));
    }
    Ok((entries, places))
}

/// What `folder` packs its data in: its packed streams' lengths together.
fn packed(streams: &Streams, folder: &Folder) -> u64 {
    streams.packed[folder.first_packed..folder.first_packed + folder.packed.len()]
        .iter()
        .map(|(_, size)| *size)
        .sum()
}

/// An entry's data held to its size and its CRC-32: it hands on no byte
/// past the size, and fails, as [`io::ErrorKind::InvalidData`] with an
/// [`Error::Contents`], where its folder's stream ends before the size or
/// the data does not sum to the CRC-32.
struct Checked<'r, 's> {
    /// The folder's stream, at the entry's data.
    inner: &'r mut (dyn Read + 's),
    /// The entry's name, for an error.
    name: &'r str,
    /// What is left of the size.
    left: u64,
    /// The CRC-32 the data must have, where one is stated.
    crc: Option<u32>,
    /// The CRC-32's register over what was read.
    sum: u32,
}

impl Checked<'_, '_> {
    /// The refusal `why` of the entry.
    fn refused(&self, why: &'static str) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            Error::Contents {
                name: self.name.to_owned(),
                why,
            },
        )
    }

    /// The rest of the data read through, and checked.
    fn finish(&mut self) -> Result<(), Error> {
        io::copy(self, &mut io::sink())
            .map(|_| ())
            .map_err(|error| of_data(self.name, error))
    }
}

impl Read for Checked<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            if self.crc.is_some_and(|crc| !self.sum != crc) {
                return Err(self.refused("is not the CRC-32 its header states"));
            }
            return Ok(0);
        }
        let room = usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let got = self.inner.read(&mut buffer[..room])?;
        if got == 0 {
            return Err(self.refused("ends before the size its header states"));
        }
        self.sum = atomos_checksum::IEEE.update(self.sum, &buffer[..got]);
        self.left -= got as u64;
        Ok(got)
    }
}

/// The refusal of `name`'s data that `error` says: the [`Error`] it carries
/// where it is one of this reader's, the coder's or the read's otherwise.
fn of_data(name: &str, error: io::Error) -> Error {
    error
        .downcast::<Error>()
        .unwrap_or_else(|error| Error::Data {
            name: name.to_owned(),
            source: error,
        })
}

/// The folder open for decoding: its number, its stream and how far it is
/// decoded.
struct Open<'s> {
    /// The folder's number.
    folder: usize,
    /// What it decodes to.
    stream: Box<dyn Read + 's>,
    /// How many of its bytes are read.
    at: u64,
}

impl Archive {
    /// The entries, in the archive's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The data of the entries `wanted`, by their numbers in
    /// [`Archive::entries`], rising: each handed to `visit` in turn with
    /// its number and its data, held to its size and its CRC-32. Each
    /// folder is decoded once, as far as the last entry wanted in it: the
    /// entries between are decoded through and passed over. What `visit`
    /// leaves of an entry's data is read through and checked after it.
    ///
    /// # Errors
    ///
    /// [`Error::Asked`] for numbers that are not the archive's or not
    /// rising; a folder's refusal ([`Error::Encrypted`],
    /// [`Error::Unsupported`], [`Error::Properties`], [`Error::Memory`]);
    /// an entry's data that its coders refuse ([`Error::Data`]) or that is
    /// not its size or CRC-32 ([`Error::Contents`]), and a folder that
    /// decodes to more than it states; and what `visit` returns.
    pub fn extract<R, E>(
        &self,
        source: &mut R,
        wanted: &[usize],
        mut visit: impl FnMut(usize, &mut dyn Read) -> Result<(), E>,
    ) -> Result<(), E>
    where
        R: Read + Seek,
        E: From<Error>,
    {
        let shared = Rc::new(RefCell::new(source));
        let mut open: Option<Open<'_>> = None;
        let mut last = None;
        for &number in wanted {
            let entry = self
                .entries
                .get(number)
                .filter(|_| last.is_none_or(|last| number > last))
                .ok_or(Error::Asked)?;
            last = Some(number);
            let Some(place) = self.places[number] else {
                visit(number, &mut io::empty())?;
                continue;
            };
            let folder = &self.folders[place.folder];
            let current = match open.take() {
                Some(current) if current.folder == place.folder => current,
                _ => Open {
                    folder: place.folder,
                    stream: Building {
                        folder,
                        packed: &self.packed,
                        source: Rc::clone(&shared),
                        memory: self.memory,
                    }
                    .stream()?,
                    at: 0,
                },
            };
            let current = open.insert(current);
            // The entries between, decoded through.
            let between = place.offset - current.at;
            let passed = io::copy(&mut current.stream.as_mut().take(between), &mut io::sink())
                .map_err(|error| of_data(&entry.name, error))?;
            if passed != between {
                return Err(Error::Contents {
                    name: entry.name.clone(),
                    why: "lies past the end of what its folder decodes to",
                }
                .into());
            }
            let mut checked = Checked {
                inner: current.stream.as_mut(),
                name: &entry.name,
                left: entry.size,
                crc: entry.crc,
                sum: !0,
            };
            visit(number, &mut checked)?;
            checked.finish()?;
            current.at = place.offset + entry.size;
            if current.at == folder.size() {
                // Every coder's output refuses the byte past its size, or
                // has none: one byte more asked of the folder says whether
                // it ends where it states.
                io::copy(&mut current.stream.as_mut().take(1), &mut io::sink())
                    .map_err(|error| of_data(&entry.name, error))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
