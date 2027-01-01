// SPDX-License-Identifier: Apache-2.0

//! Follows `rar-reader`: `src/lib.rs`; errors that say what was found and what
//! the format allows, and the two ways in, `read` and `read_volumes`.
//!
//! RAR archives, read and never written ([decision
//! 0339](../../../../docs/decisions/0339-the-rar-reader-adopted-from-rar-reader.md)):
//! RAR 1.5 to 4.x and RAR 5, single archives and multi-volume sets, solid
//! or not, after a self-extractor's executable stub or at the start.
//! RARLAB's licence for unRAR forbids its code to make a RAR-compatible
//! archiver, so nothing here comes from it: this is rar-reader 0.1.0,
//! itself libarchive 3.8.11's RAR readers ported to Rust, adopted as
//! atomos's own (roadmap M12.27; `ATTRIBUTION.md` names every file).
//!
//! **Reading.** [`read`] reads every header of an archive, and
//! [`read_volumes`] of every volume of a set, and believes none of them
//! alone: each header is held to its CRC, every length to what is left of
//! its header and of its volume, every entry's parts across volumes to
//! one name, and the whole to the [`Limits`] -- entries, a name's bytes, a
//! header's, volumes. Nothing is decompressed then.
//!
//! [`Archive::extract`] writes one entry's data: stored, or decoded by
//! RAR 4's LZSS with its Huffman tables, its PPMd blocks and its five
//! standard filters, or by RAR 5's LZSS and
//! its delta, x86 and ARM filters -- and in a RAR 5 solid stream the
//! entries before it too. The decoder holds no more than
//! [`Limits::memory`] for its dictionary, its model and its filters; the
//! data is held to the size its header states, which no byte passes, and
//! to its CRC-32 where its header stores one. That size is held at
//! [`read`] to [`Limits::entry_bytes`], [`Limits::expanded_bytes`] and,
//! against the bytes the volumes hold of it -- across a solid stream or for
//! one entry -- to [`Limits::ratio`]. A self-extractor's stub is searched
//! within a fixed 4 MiB, read at once with 4 KiB past it. A RAR 5 entry
//! may store a BLAKE2sp digest instead: this crate computes no digest --
//! cryptography is `atomos-cryptography`'s, which this crate does not
//! reach (CONTRIBUTING §4, §5) -- so the digest is carried, unchecked, as
//! an [`UncheckedBlake2sp`], and such an entry's data is held to its size
//! alone: the owner decided so (D-20261224-1353-2, answering Q-658: "the
//! rare BLAKE2sp checksum is not supported; such archives open, and atomos
//! says their content could not be checked").
//!
//! **Progress.** The progress point of a reader confined with a
//! no-progress deadline (roadmap M12.26, the sandboxed reader of block
//! archiverar) is the reading of the source the caller hands in, and
//! nothing besides: [`Archive::extract`] reads it chunk by chunk
//! throughout, the entries of a solid stream it passes on the way to the
//! one asked for included, whose data is written nowhere. Between two
//! reads the decoders do the work of at most one block of compressed data
//! -- RAR 5's at most 16 MiB, RAR 4's a bit reader's 64 KiB -- every loop
//! of theirs reading input or making output. An extraction's writes are
//! no progress point: passing a solid stream's first entries writes
//! nothing. An entry's name is handed on as its bytes and as text; it becomes a path
//! only in the crate that writes it. An encrypted entry, or an archive
//! whose headers are encrypted, is recognised and refused by name.

mod archive;
mod bits;
mod entry;
mod packed;
mod rar4;
mod rar5;
mod signature;
mod time;
mod volume;

#[cfg(feature = "harness")]
pub mod harness;

use std::fmt;
use std::io::{self, Read, Seek};

use crate::limits::Limits;

pub use archive::Archive;
pub use entry::{Entry, Kind, Method, System, UncheckedBlake2sp};
pub use time::Time;
pub use volume::volume_name;

/// RAR's two archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// RAR 1.5 to 4.x: the signature `Rar!\x1a\x07\x00`.
    Rar4,
    /// RAR 5: the signature `Rar!\x1a\x07\x01\x00`.
    Rar5,
}

/// The archive `first` holds -- at its position, or after a
/// self-extractor's executable stub there -- with every header held to
/// `limits`; no entry's data. An archive that says it is a volume of a set
/// is read as far as this volume holds: [`read_volumes`] reads the rest.
///
/// # Errors
///
/// [`Error`], naming what is wrong.
pub fn read<R: Read + Seek>(first: R, limits: &Limits) -> Result<Archive<R>, Error> {
    archive::read(first, |_| Ok(None), limits)
}

/// The archive of a set of volumes, `first` its first: `next(n)` hands the
/// volume of index `n` -- 1, 2, and on -- or none where there is no such
/// volume. It is asked while the volume before says another follows: RAR
/// 5's end of archive says so, and RAR 4's is asked while its volumes are
/// marked as a set's, its last found where `next` hands none.
///
/// # Errors
///
/// [`Error`], naming what is wrong; [`Error::Volume`] where `next` fails.
pub fn read_volumes<R, F>(first: R, next: F, limits: &Limits) -> Result<Archive<R>, Error>
where
    R: Read + Seek,
    F: FnMut(u32) -> Result<Option<R>, io::Error>,
{
    archive::read(first, next, limits)
}

atomos_error::error! {
    /// Why a RAR archive could not be read, or an entry of it not extracted.
    #[derive(Debug)]
    pub enum Error {
        /// The archive could not be read.
        #[error("the RAR archive could not be read")]
        Read(#[source] io::Error),
        /// The volume of an index could not be opened.
        #[error("volume {volume} of the RAR archive could not be opened")]
        Volume {
            /// Its index, 0 for the first.
            volume: u32,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// An entry's data could not be written where it was to go.
        #[error("the RAR archive's entry `{name}` could not be written")]
        Write {
            /// The entry.
            name: String,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// No RAR signature at the start, nor after an executable stub within
        /// the bytes a self-extractor is searched in.
        #[error(
            "no RAR archive: no signature at its start, nor after an executable stub within {searched} bytes"
        )]
        Signature {
            /// How far after a stub it is searched for, however long the
            /// source; 0 where the source begins with no stub.
            searched: u64,
        },
        /// An archive or a structure that ends before its data does.
        #[error("the RAR archive ends inside its {0}")]
        Short(&'static str),
        /// A header whose CRC is not its bytes'.
        #[error(
            "the RAR archive's {header} stores the CRC {stored:#06x}, and its bytes have {computed:#06x}"
        )]
        HeaderChecksum {
            /// Which header.
            header: &'static str,
            /// The CRC it stores.
            stored: u32,
            /// The CRC of its bytes.
            computed: u32,
        },
        /// A field that holds a value the format does not allow there.
        #[error("the RAR archive's {structure} gives its {field} as {found}, where {expected}")]
        Field {
            /// Which structure.
            structure: &'static str,
            /// Which field.
            field: &'static str,
            /// What it holds.
            found: u64,
            /// What the format allows.
            expected: &'static str,
        },
        /// A structure the format does not allow, said in words: what was met
        /// where what was expected.
        #[error("the RAR archive's {structure} {fault}")]
        Malformed {
            /// Which structure.
            structure: &'static str,
            /// What is wrong with it.
            fault: &'static str,
        },
        /// A feature of the format this reader recognises and does not read.
        #[error("the RAR archive uses {0}, which is not read here")]
        Unsupported(Unsupported),
        /// An archive whose headers are encrypted: not even its names can be
        /// read without its password.
        #[error("the RAR archive's headers are encrypted, which is not read here")]
        EncryptedHeaders,
        /// An encrypted entry's data, asked for.
        #[error("the RAR archive's entry `{name}` is encrypted, which is not read here")]
        Encrypted {
            /// The entry.
            name: String,
        },
        /// An entry of a RAR 5 solid stream after one that could not be
        /// decoded: its data lies past that entry's, which the stream must go
        /// through first.
        #[error(
            "the RAR archive's solid stream could not be decoded at its entry `{failed}`, which this one follows"
        )]
        Broken {
            /// The entry the stream could not be decoded at.
            failed: String,
        },
        /// More entries than the reader counts.
        #[error("the RAR archive holds more than the {limit} entries it may hold")]
        Entries {
            /// The bound.
            limit: usize,
        },
        /// A name or a link's target longer than the reader takes.
        #[error("the RAR archive has a name of {found} bytes, longer than the {limit} it may have")]
        Name {
            /// Its length.
            found: usize,
            /// The bound.
            limit: usize,
        },
        /// A header larger than the reader holds in memory.
        #[error("the RAR archive has a header of {found} bytes, larger than the {limit} it may be")]
        Metadata {
            /// Its size.
            found: u64,
            /// The bound.
            limit: u64,
        },
        /// More volumes than the reader takes.
        #[error("the RAR archive spans more than the {limit} volumes it may span")]
        Volumes {
            /// The bound.
            limit: usize,
        },
        /// An entry larger than the reader hands on.
        #[error("the RAR archive's entry `{name}` is larger than the {limit} bytes it may be")]
        Large {
            /// The entry.
            name: String,
            /// The bound.
            limit: u64,
        },
        /// Entries larger together than the reader hands on.
        #[error("the RAR archive's entries are larger together than the {limit} bytes they may be")]
        Expanded {
            /// The bound.
            limit: u64,
        },
        /// An entry, or the solid stream it ends, that expands by more than its
        /// ratio.
        #[error("the RAR archive's entry `{name}` expands by more than {limit} times what it stores")]
        Ratio {
            /// The entry.
            name: String,
            /// The bound.
            limit: u64,
        },
        /// A decoder that would need more memory than it may hold.
        #[error(
            "the RAR archive's {what} needs {found} bytes, more than the {limit} a decoder may hold"
        )]
        Memory {
            /// What needs it: a dictionary, a PPMd model, a filter's block.
            what: &'static str,
            /// How much.
            found: u64,
            /// The bound.
            limit: u64,
        },
        /// The first volume of a set that is not one.
        #[error("the RAR archive is volume {found} of a set, not its first")]
        NotFirst {
            /// The index it says, 0 for the first; 1 where a part of an entry
            /// begins it.
            found: u32,
        },
        /// A volume the archive continues in that is not there.
        #[error("the RAR archive continues in volume {volume}, which is not there")]
        MissingVolume {
            /// Its index, 0 for the first.
            volume: u32,
        },
        /// A volume that is not the next one of the set.
        #[error("volume {expected} of the RAR archive says it is volume {found}")]
        WrongVolume {
            /// The index it was handed for.
            expected: u32,
            /// The index it says.
            found: u32,
        },
        /// No entry of the index asked for.
        #[error("the RAR archive has no entry {index}")]
        NoEntry {
            /// The index.
            index: usize,
        },
        /// An entry that has no data: a directory or a link.
        #[error("the RAR archive's entry `{name}` is no file")]
        NotFile {
            /// The entry.
            name: String,
        },
        /// An entry's data whose CRC-32 is not the one its header stores.
        #[error(
            "the RAR archive's entry `{name}` stores the CRC-32 {stored:#010x}, and its data has {computed:#010x}"
        )]
        Checksum {
            /// The entry.
            name: String,
            /// What its header stores.
            stored: u32,
            /// What its data has.
            computed: u32,
        },
        /// An entry's data that ends before the size its header states, or
        /// would pass it.
        #[error("the RAR archive's entry `{name}` states {stated} bytes, and its data {found}")]
        Size {
            /// The entry.
            name: String,
            /// The size its header states.
            stated: u64,
            /// What its data came to, or would.
            found: u64,
        },
        /// An entry's data that could not be decoded.
        #[error("the RAR archive's entry `{name}` could not be decoded")]
        Entry {
            /// The entry.
            name: String,
            /// Why.
            #[source]
            source: Box<Error>,
        },
    }
}

impl From<io::Error> for Error {
    /// An archive that ends early is short; any other failure a read's.
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Short("data")
        } else {
            Self::Read(error)
        }
    }
}

/// A feature of the format this reader recognises and does not read --
/// what libarchive, whose readers it ports, does not read either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsupported {
    /// A RAR 4 entry that continues the solid stream of the entries before
    /// it.
    Rar4Solid,
    /// A RAR 4 entry compressed by RAR 1.5 or 2.x: its unpack version.
    OldCompression(u8),
    /// A compression method other than the format's own.
    Method(u8),
    /// A RAR 5 compression version other than 0: version 1 is RAR 7's.
    Rar5Version(u8),
    /// A RAR 4 filter whose program is none of the standard filters.
    VirtualMachine,
    /// A RAR 4 PPMd block that carries a filter.
    PpmdFilter,
    /// A RAR 5 filter type other than delta, x86 and ARM.
    Filter(u8),
    /// A RAR 5 file whose unpacked size is not stated.
    UnknownSize,
    /// A RAR 5 hash other than BLAKE2sp.
    Hash(u64),
    /// A RAR 4 entry made on a system the format does not name.
    System(u8),
    /// A RAR 5 entry made on a system the format does not name.
    Rar5System(u64),
}

impl fmt::Display for Unsupported {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rar4Solid => formatter.write_str("a RAR 4 solid stream after its first entry"),
            Self::OldCompression(version) => write!(
                formatter,
                "RAR {}.{}'s compression",
                version / 10,
                version % 10
            ),
            Self::Method(method) => write!(formatter, "the compression method {method:#04x}"),
            Self::Rar5Version(version) => {
                write!(formatter, "RAR 5's compression version {version}")
            }
            Self::VirtualMachine => {
                formatter.write_str("a RAR 4 filter program that is no standard filter")
            }
            Self::PpmdFilter => formatter.write_str("a filter in a PPMd block"),
            Self::Filter(filter) => write!(formatter, "RAR 5's filter type {filter}"),
            Self::UnknownSize => formatter.write_str("an entry of unstated size"),
            Self::Hash(hash) => write!(formatter, "RAR 5's hash type {hash}"),
            Self::System(system) => write!(formatter, "RAR 4's host system {system}"),
            Self::Rar5System(system) => write!(formatter, "RAR 5's host system {system}"),
        }
    }
}
