// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is read in, decoded by Debian's library of it
//! ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)):
//! gzip, zlib and raw deflate by zlib; xz and lzma by liblzma, and raw LZMA
//! and LZMA2 chains under Delta and the eight branch converters (x86,
//! PowerPC, IA-64, ARM, ARM-Thumb, ARM64, SPARC, RISC-V) by liblzma's raw
//! filters ([`Raw`], [`Filter`], [`Architecture`]) -- the one
//! implementation of each for atomos, as 7z's folders use them; Zstandard
//! by libzstd, bzip2 by libbz2 -- every decoder of atomos, each within
//! [`Bounds`] and nothing that encodes.
//!
//! A decoder of a stream from outside is the shortest way from a few bytes
//! to a large demand: a kilobyte of deflate expands to a megabyte, a few
//! bytes of an xz header ask for gibibytes of dictionary. So a stream is
//! decoded here alone, the same way for every reader of one (roadmap
//! M4.80): a [`Decoder`] hands on at most [`Bounds::expanded_bytes`] and,
//! where the stream goes on past them, refuses at the byte past the bound
//! with [`Error::Expanded`] -- it asks the library for that one byte more,
//! so that a stream exactly as long as its bound is whole, and a longer one
//! is never handed on cut short as if it were whole. A stream that names
//! more memory than [`Bounds::memory_bytes`] -- an xz or lzma dictionary
//! with the decoder's state, a Zstandard window -- is refused before the
//! memory is taken, with [`Error::Memory`]. Every refusal names its bound,
//! and once a stream is refused every later read refuses it again: no read
//! after a refusal makes the stream look ended.
//!
//! A reader names its stream's format by a type -- [`Gzip`], [`Xz`],
//! [`Zstd`] and the others, each a [`Format`] -- and not by a value: a
//! program then links the libraries of the formats it reads and no other,
//! as it did when it called the library itself. A reader whose format is
//! known only when it runs chooses among the ones it reads, and links those
//! ([`Encoding`] names a format in what is said of it). bzip2 is a feature
//! of the crate, `bzip2`, so that a program that reads no bzip2 also builds
//! without libbz2's headers.
//!
//! The encoders are `atomos-archive-encoder`'s. The two are crates of their
//! own because the Archive Manager's engine writes compressed archives and
//! must decode none (decision 0114 as amended 2026-12-20): it depends on the
//! encoders' crate and can name no decoder; its archive reader, a confined
//! process of its own, decodes through this one.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;

use library::{Library, Tapped, Want};

/// The memory a stream may make its decoder take where its reader has no
/// reason for another bound: the most the formats' own settings ask for.
/// xz's and lzma's largest preset, `-9`, decodes in 65 MiB; Zstandard's
/// largest level, `--ultra -22`, names a window of 128 MiB, the most
/// libzstd's own decoder takes unless told otherwise. A reader whose
/// streams name more -- Rust's release tarballs name a dictionary of 128
/// MiB -- gives a bound of its own, measured.
pub const PRESET_MEMORY: u64 = 128 << 20;

/// The most of the deflate framings: RFC 1951's window of 32 KiB, which no
/// stream raises.
const DEFLATE_MEMORY: u64 = 32 << 10;

/// The most bzip2 takes to decode: 100 kB and four bytes for each byte of
/// its largest block, 900 kB (bzip2's manual, "Memory management"), which no
/// stream raises.
const BZIP2_MEMORY: u64 = 100_000 + 4 * 900_000;

/// The piece [`decode`] reads a stream in: 64 KiB, what the libraries'
/// own buffers hold.
const PIECE: usize = 64 << 10;

/// The smallest window Zstandard has, 1 KiB (RFC 8878, 3.1.1.1.2).
const ZSTD_SMALLEST_WINDOW: u64 = 1 << 10;

/// The largest window libzstd decodes on a 64-bit machine: 2^31 bytes.
const ZSTD_LARGEST_WINDOW_LOG: u32 = 31;

/// How a stream is compressed, as what is said of it names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// Not compressed ([`Plain`]).
    Plain,
    /// gzip ([`Gzip`]).
    Gzip,
    /// zlib ([`Zlib`]).
    Zlib,
    /// Raw deflate ([`Deflate`]).
    Deflate,
    /// xz ([`Xz`]).
    Xz,
    /// The raw LZMA stream of LZMA Utils ([`Lzma`]).
    Lzma,
    /// Zstandard ([`Zstd`]).
    Zstd,
    /// bzip2 (`Bzip2`, with the feature `bzip2`).
    Bzip2,
    /// A raw LZMA stream under its filters ([`Raw`] of [`Coder::Lzma`]).
    RawLzma,
    /// A raw LZMA2 stream under its filters ([`Raw`] of
    /// [`Coder::Lzma2`]).
    RawLzma2,
}

impl Encoding {
    /// The memory the format takes whatever the stream says: below it, no
    /// stream of the format decodes. For deflate's framings and bzip2 it is
    /// the most too, which no stream raises; the others name theirs.
    #[must_use]
    pub fn least_memory(self) -> u64 {
        match self {
            Self::Plain | Self::Xz | Self::Lzma | Self::RawLzma | Self::RawLzma2 => 0,
            Self::Gzip | Self::Zlib | Self::Deflate => DEFLATE_MEMORY,
            Self::Zstd => ZSTD_SMALLEST_WINDOW,
            Self::Bzip2 => BZIP2_MEMORY,
        }
    }
}

/// The format's name, as its own documentation writes it.
impl fmt::Display for Encoding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Plain => "uncompressed",
            Self::Gzip => "gzip",
            Self::Zlib => "zlib",
            Self::Deflate => "deflate",
            Self::Xz => "xz",
            Self::Lzma => "lzma",
            Self::Zstd => "Zstandard",
            Self::Bzip2 => "bzip2",
            Self::RawLzma => "raw LZMA",
            Self::RawLzma2 => "raw LZMA2",
        })
    }
}

/// What a stream may make its decoder hand on and take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes the stream may decode to. A stream of exactly as many
    /// is whole; one that goes on is refused at the byte past them.
    pub expanded_bytes: u64,
    /// The most memory the stream may make its decoder take for what it
    /// names: liblzma's memory limit for xz and lzma, which counts the
    /// dictionary and the decoder's state; for Zstandard, the largest
    /// window, a power of two, it holds -- the decoder's own buffers and
    /// context come on top; a Zstandard frame that names its size and fits
    /// whole in the room it is read into is decoded there at once, taking
    /// no window, and is not refused for the window it names. Deflate's
    /// framings, bzip2 and Zstandard have a least the format always
    /// takes -- a window of 32 KiB, blocks of at most 900 kB, a window of
    /// 1 KiB -- and refuse a bound below it before they read a byte.
    pub memory_bytes: u64,
}

/// Why a stream was refused.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The stream decodes to more than it may.
    #[error("the {encoding} stream decodes to more than the {limit} bytes it may")]
    Expanded {
        /// How it is compressed.
        encoding: Encoding,
        /// The bound it went past.
        limit: u64,
    },
    /// The stream asks its decoder for more memory than it may take.
    #[error(
        "the {encoding} stream needs more than the {limit} bytes of memory its decoder may take"
    )]
    Memory {
        /// How it is compressed.
        encoding: Encoding,
        /// The bound it asked past.
        limit: u64,
    },
    /// The stream is not one of its format: its library refuses it.
    #[error("the {encoding} stream does not decode")]
    Damaged {
        /// How it is compressed.
        encoding: Encoding,
        /// What the library said.
        #[source]
        why: Arc<io::Error>,
    },
    /// Bytes follow the end of a stream that ends by itself, read whole.
    #[error("the {encoding} stream is followed by bytes that are none of it")]
    Trailing {
        /// How it is compressed.
        encoding: Encoding,
    },
    /// The decoder's library could not take the memory it needed.
    #[error("the {encoding} decoder could not take the memory it needs")]
    Allocation {
        /// How it is compressed.
        encoding: Encoding,
    },
    /// The input the stream is read from failed.
    #[error("the {encoding} stream could not be read")]
    Unread {
        /// How it is compressed.
        encoding: Encoding,
        /// What the input said.
        #[source]
        why: Arc<io::Error>,
    },
}

impl Error {
    /// The refusal `error` carries, where it is one of a [`Decoder`]'s.
    #[must_use]
    pub fn of(error: &io::Error) -> Option<&Self> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
    }
}

/// A refusal as a [`Read`] says it: of the input's own kind where the input
/// failed, [`io::ErrorKind::OutOfMemory`] where the library had no memory,
/// [`io::ErrorKind::InvalidData`] for anything the stream did.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::Unread { why, .. } => why.kind(),
            Error::Allocation { .. } => io::ErrorKind::OutOfMemory,
            Error::Expanded { .. }
            | Error::Memory { .. }
            | Error::Damaged { .. }
            | Error::Trailing { .. } => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// A format a [`Decoder`] reads: [`Plain`], [`Gzip`], [`Zlib`],
/// [`Deflate`], [`Xz`], [`Lzma`], [`Zstd`], [`Raw`], and `Bzip2` with the
/// feature `bzip2`. Each is its library's alone: a program that names one
/// links that library, and no other.
pub trait Format: library::Begin {}

/// Not compressed: the stream is what it holds, held to the same bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plain;

/// gzip (RFC 1952), by zlib: every member of the file, one after the
/// other, as gzip itself reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gzip;

/// zlib (RFC 1950), by zlib: one stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zlib;

/// Raw deflate (RFC 1951), by zlib: one stream, as ZIP's method 8 stores
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deflate;

/// xz (the .xz file format 1.2.1), by liblzma: every stream of the file and
/// the padding between them, each block's check verified, and a check
/// liblzma does not know refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xz;

/// The raw LZMA stream of LZMA Utils' `.lzma`, by liblzma: one stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lzma;

/// Zstandard (RFC 8878), by libzstd: every frame of the file, skippable
/// ones skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zstd;

/// bzip2, by libbz2: every stream of the file, one after the other, as
/// bzip2 itself reads it.
#[cfg(feature = "bzip2")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2;

/// A raw chain of liblzma's filters, by liblzma's raw decoder: an LZMA or
/// LZMA2 stream with no header of its own -- its properties are the
/// container's, as a 7z folder's coders state them -- and up to
/// [`Raw::MOST_FILTERS`] filters over what it decodes to, Delta and the
/// branch converters of machine code, in the order of liblzma's chain:
/// the filter whose output is the chain's first.
///
/// The memory the stream names is its dictionary, as LZMA's five bytes of
/// properties or LZMA2's one byte state it; where the container says the
/// size the coder decodes to and it is smaller, the dictionary is cut to
/// it, at least liblzma's least of 4 KiB. That decodes alike: a match
/// reaches back no further than the bytes decoded before it, and liblzma
/// refuses one that does whatever the dictionary, so a small entry of an
/// archive written with a dictionary of gibibytes decodes in the room it
/// needs. Held to [`Bounds::memory_bytes`] as Zstandard's window is: the
/// decoder's own state comes on top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    /// The filters, the chain's output first.
    filters: Vec<Filter>,
    /// The coder beneath them.
    coder: Coder,
    /// The size the coder decodes to, where the container says it.
    size: Option<u64>,
}

/// The coder at the bottom of a [`Raw`] chain, with its properties as a
/// 7z coder's properties state them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coder {
    /// LZMA: its byte of literal context, literal position and position
    /// bits, then its dictionary's size, four bytes little-endian. A
    /// stream without the end marker ends at the size the chain was given,
    /// as 7z's LZMA streams do; one given none ends at its marker.
    Lzma([u8; 5]),
    /// LZMA2: its byte of the dictionary's size, 0 to 40.
    Lzma2(u8),
}

/// A filter of a [`Raw`] chain, with its properties as a 7z coder's
/// properties state them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// Delta: the byte of its distance less one.
    Delta(u8),
    /// A branch converter of machine code, from the offset it starts
    /// counting at -- 0 where the coder states none.
    Branch {
        /// The instruction set it converts.
        architecture: Architecture,
        /// The offset it starts at.
        start: u32,
    },
}

/// The instruction sets liblzma's branch converters know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Architecture {
    /// x86, 32 and 64 bits: BCJ.
    X86,
    /// PowerPC, big-endian.
    PowerPc,
    /// Itanium.
    Ia64,
    /// ARM, little-endian.
    Arm,
    /// ARM's Thumb, little-endian.
    ArmThumb,
    /// ARM64.
    Arm64,
    /// SPARC.
    Sparc,
    /// RISC-V.
    RiscV,
}

impl Raw {
    /// The most filters a chain has over its coder: liblzma's chain holds
    /// four.
    pub const MOST_FILTERS: usize = 3;

    /// The chain of `filters`, the one whose output is the chain's first,
    /// over `coder`, which decodes to `size` bytes where the container says
    /// so; nothing for more than [`Self::MOST_FILTERS`] filters.
    #[must_use]
    pub fn new(filters: Vec<Filter>, coder: Coder, size: Option<u64>) -> Option<Self> {
        (filters.len() <= Self::MOST_FILTERS).then_some(Self {
            filters,
            coder,
            size,
        })
    }

    /// The memory the chain is held to: its dictionary, cut to the size it
    /// decodes to; nothing for an LZMA2 dictionary byte past 40, which no
    /// stream states and the decoder refuses.
    #[must_use]
    pub fn memory(&self) -> Option<u64> {
        self.cut().map(|(_, dictionary)| dictionary)
    }

    /// The coder's properties with its dictionary cut to the size it
    /// decodes to, and the dictionary's size; nothing for an LZMA2
    /// dictionary byte past 40, which no stream states.
    fn cut(&self) -> Option<(Coder, u64)> {
        let size = self.size.unwrap_or(u64::MAX).max(LEAST_DICTIONARY);
        match self.coder {
            Coder::Lzma(properties) => {
                let [_, a, b, c, d] = properties;
                let stated = u64::from(u32::from_le_bytes([a, b, c, d]));
                let cut = stated.min(size);
                let mut kept = properties;
                // At most the stated u32.
                kept[1..].copy_from_slice(&u32::try_from(cut).unwrap_or(u32::MAX).to_le_bytes());
                Some((Coder::Lzma(kept), cut))
            }
            Coder::Lzma2(stated) => {
                let whole = lzma2_dictionary(stated)?;
                let cut = (0..=stated)
                    .find(|byte| {
                        lzma2_dictionary(*byte).is_some_and(|bytes| bytes >= whole.min(size))
                    })
                    .unwrap_or(stated);
                Some((Coder::Lzma2(cut), lzma2_dictionary(cut).unwrap_or(whole)))
            }
        }
    }
}

/// liblzma's least dictionary, `LZMA_DICT_SIZE_MIN`: 4 KiB, which it takes
/// for any smaller one.
const LEAST_DICTIONARY: u64 = 4 << 10;

/// The dictionary LZMA2's byte of properties states: 2 or 3 times a power
/// of two from 4 KiB, and 4 GiB less a byte at 40; nothing past 40.
fn lzma2_dictionary(byte: u8) -> Option<u64> {
    match byte {
        40 => Some(u64::from(u32::MAX)),
        0..40 => Some((2 | u64::from(byte & 1)) << (byte / 2 + 11)),
        _ => None,
    }
}

impl Format for Plain {}
impl Format for Gzip {}
impl Format for Zlib {}
impl Format for Deflate {}
impl Format for Xz {}
impl Format for Lzma {}
impl Format for Zstd {}
#[cfg(feature = "bzip2")]
impl Format for Bzip2 {}
impl Format for Raw {}

/// What the formats are to the crate alone: how each begins over its input,
/// and its library's decoder as the [`Decoder`] reads it.
mod library {
    use std::io::{self, Read};

    use super::{Bounds, Encoding, Error, refusal, window_log};

    /// The input of a decoder, telling apart a failure of its own from the
    /// decoder's -- a library hands its input's error on as it is -- and
    /// reading again where a read was interrupted, before a library sees
    /// it: zlib's gzip reader takes any failure of the header's read for
    /// the end of its stream at the read after.
    #[derive(Debug)]
    pub struct Tapped<R> {
        /// The input.
        inner: R,
        /// Whether its last read failed.
        failed: bool,
    }

    impl<R> Tapped<R> {
        /// `inner`, not yet read.
        pub fn new(inner: R) -> Self {
            Self {
                inner,
                failed: false,
            }
        }
    }

    impl<R: Read> Read for Tapped<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            loop {
                let read = self.inner.read(buffer);
                match &read {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    _ => {
                        self.failed = read.is_err();
                        return read;
                    }
                }
            }
        }
    }

    /// What a library's own word says of memory.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Want {
        /// The stream asked for more than its bound.
        Bounded,
        /// The library could not take what it needed.
        Untaken,
    }

    /// A library's decoder over its [`Tapped`] input.
    pub trait Library: Read {
        /// Whether the input's last read failed.
        fn input_failed(&self) -> bool;

        /// How many bytes of the input a format that ends by itself took to
        /// its end; nothing for one read to the end of its input.
        fn consumed(&self) -> Option<u64> {
            None
        }

        /// What `error`, the library's own, says of memory, where it says
        /// anything.
        fn want(&self, _error: &io::Error) -> Option<Want> {
            None
        }
    }

    /// How a format begins.
    pub trait Begin {
        /// Its name.
        fn encoding(&self) -> Encoding;

        /// Its library's decoder over `input`, held to `bounds`' memory.
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error>;
    }

    impl<R: Read> Library for Tapped<R> {
        fn input_failed(&self) -> bool {
            self.failed
        }
    }

    impl Begin for super::Plain {
        fn encoding(&self) -> Encoding {
            Encoding::Plain
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(input))
        }
    }

    impl<R: Read> Library for flate2::read::MultiGzDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }
    }

    impl Begin for super::Gzip {
        fn encoding(&self) -> Encoding {
            Encoding::Gzip
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(flate2::read::MultiGzDecoder::new(input)))
        }
    }

    impl<R: Read> Library for flate2::read::ZlibDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }

        fn consumed(&self) -> Option<u64> {
            Some(self.total_in())
        }
    }

    impl Begin for super::Zlib {
        fn encoding(&self) -> Encoding {
            Encoding::Zlib
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(flate2::read::ZlibDecoder::new(input)))
        }
    }

    impl<R: Read> Library for flate2::read::DeflateDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }

        fn consumed(&self) -> Option<u64> {
            Some(self.total_in())
        }
    }

    impl Begin for super::Deflate {
        fn encoding(&self) -> Encoding {
            Encoding::Deflate
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(flate2::read::DeflateDecoder::new(input)))
        }
    }

    /// What liblzma's `error` says of memory: its limit met, or none to
    /// take.
    pub(crate) fn lzma_want(error: &io::Error) -> Option<Want> {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<liblzma::stream::Error>())
        {
            Some(liblzma::stream::Error::MemLimit) => Some(Want::Bounded),
            Some(liblzma::stream::Error::Mem) => Some(Want::Untaken),
            _ => None,
        }
    }

    /// What liblzma's `error` says of a stream of `encoding` held to
    /// `bounds`.
    pub(crate) fn lzma_refusal(encoding: Encoding, bounds: Bounds, error: io::Error) -> Error {
        refusal(encoding, bounds, lzma_want(&error), error)
    }

    impl<R: Read> Library for liblzma::read::XzDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }

        fn consumed(&self) -> Option<u64> {
            Some(self.total_in())
        }

        fn want(&self, error: &io::Error) -> Option<Want> {
            lzma_want(error)
        }
    }

    /// liblzma's decoder of `stream` over `input`, or why it could not
    /// begin.
    pub(crate) fn lzma<'a, R: Read + 'a>(
        encoding: Encoding,
        input: Tapped<R>,
        bounds: Bounds,
        stream: Result<liblzma::stream::Stream, liblzma::stream::Error>,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        let stream = stream.map_err(|error| lzma_refusal(encoding, bounds, error.into()))?;
        Ok(Box::new(liblzma::read::XzDecoder::new_stream(
            input, stream,
        )))
    }

    impl Begin for super::Xz {
        fn encoding(&self) -> Encoding {
            Encoding::Xz
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let flags = liblzma::stream::CONCATENATED | liblzma::stream::TELL_UNSUPPORTED_CHECK;
            let stream = liblzma::stream::Stream::new_stream_decoder(bounds.memory_bytes, flags);
            lzma(self.encoding(), input, bounds, stream)
        }
    }

    impl Begin for super::Lzma {
        fn encoding(&self) -> Encoding {
            Encoding::Lzma
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let stream = liblzma::stream::Stream::new_lzma_decoder(bounds.memory_bytes);
            lzma(self.encoding(), input, bounds, stream)
        }
    }

    /// A raw LZMA stream held to the size its container states: liblzma's
    /// decoder, which ends where the size is reached, and where its
    /// stream's end marker comes, if before.
    struct Ended<R: Read> {
        /// liblzma's decoder.
        decoder: liblzma::read::XzDecoder<Tapped<R>>,
        /// What is still to be decoded.
        left: u64,
    }

    impl<R: Read> Read for Ended<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let room =
                usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
            let read = self.decoder.read(&mut buffer[..room])?;
            self.left -= read as u64;
            Ok(read)
        }
    }

    impl<R: Read> Library for Ended<R> {
        fn input_failed(&self) -> bool {
            self.decoder.get_ref().failed
        }

        fn want(&self, error: &io::Error) -> Option<Want> {
            lzma_want(error)
        }
    }

    /// `filter` laid on `chain`, or why liblzma refuses its properties.
    fn laid(
        chain: &mut liblzma::stream::Filters,
        filter: super::Filter,
    ) -> Result<(), liblzma::stream::Error> {
        use super::Architecture;
        match filter {
            super::Filter::Delta(distance) => chain.delta_properties(&[distance]).map(|_| ()),
            super::Filter::Branch {
                architecture,
                start,
            } => {
                let start = start.to_le_bytes();
                // A start of 0 is stated by no properties at all.
                let properties: &[u8] = if start == [0; 4] { &[] } else { &start };
                match architecture {
                    Architecture::X86 => chain.x86_properties(properties),
                    Architecture::PowerPc => chain.powerpc_properties(properties),
                    Architecture::Ia64 => chain.ia64_properties(properties),
                    Architecture::Arm => chain.arm_properties(properties),
                    Architecture::ArmThumb => chain.arm_thumb_properties(properties),
                    Architecture::Arm64 => chain.arm64_properties(properties),
                    Architecture::Sparc => chain.sparc_properties(properties),
                    Architecture::RiscV => chain.riscv_properties(properties),
                }
                .map(|_| ())
            }
        }
    }

    impl Begin for super::Raw {
        fn encoding(&self) -> Encoding {
            match self.coder {
                super::Coder::Lzma(_) => Encoding::RawLzma,
                super::Coder::Lzma2(_) => Encoding::RawLzma2,
            }
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let encoding = self.encoding();
            let refused =
                |error: liblzma::stream::Error| lzma_refusal(encoding, bounds, error.into());
            let (coder, dictionary) = self
                .cut()
                .ok_or_else(|| refused(liblzma::stream::Error::Options))?;
            if dictionary > bounds.memory_bytes {
                return Err(Error::Memory {
                    encoding,
                    limit: bounds.memory_bytes,
                });
            }
            let mut chain = liblzma::stream::Filters::new();
            for filter in self.filters {
                laid(&mut chain, filter).map_err(refused)?;
            }
            match coder {
                super::Coder::Lzma(properties) => chain.lzma1_properties(&properties),
                super::Coder::Lzma2(properties) => chain.lzma2_properties(&[properties]),
            }
            .map_err(refused)?;
            let stream = liblzma::stream::Stream::new_raw_decoder(&chain).map_err(refused)?;
            let decoder = liblzma::read::XzDecoder::new_stream(input, stream);
            Ok(match (coder, self.size) {
                (super::Coder::Lzma(_), Some(left)) => Box::new(Ended { decoder, left }),
                _ => Box::new(decoder),
            })
        }
    }

    /// libzstd's decoder over a [`Tapped`] input.
    pub(crate) type ZstdDecoder<R> = zstd::stream::read::Decoder<'static, io::BufReader<Tapped<R>>>;

    impl<R: Read> Library for ZstdDecoder<R> {
        fn input_failed(&self) -> bool {
            self.get_ref().get_ref().failed
        }

        /// A window past the largest it was let take; in the decoder of the
        /// input's type alone, so that libzstd is linked where it is read.
        fn want(&self, error: &io::Error) -> Option<Want> {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<zstd::Error>())
                .is_some_and(|refused| {
                    refused.is(
                        zstd::zstd_safe::zstd_sys::ZSTD_ErrorCode::ZSTD_error_frameParameter_windowTooLarge,
                    )
                })
                .then_some(Want::Bounded)
        }
    }

    /// libzstd's `decoder`, held to the largest window within `bounds`'
    /// memory, or why it could not begin: no memory for it, or a bound
    /// below the least window libzstd takes, which [`super::Decoder::new`]
    /// refuses before it asks.
    pub(crate) fn zstd<'a, R: Read + 'a>(
        bounds: Bounds,
        decoder: Result<ZstdDecoder<R>, io::Error>,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        let memory = Error::Memory {
            encoding: Encoding::Zstd,
            limit: bounds.memory_bytes,
        };
        let mut decoder = decoder.map_err(|error| refusal(Encoding::Zstd, bounds, None, error))?;
        decoder
            .window_log_max(window_log(bounds.memory_bytes))
            .map_err(|_| memory)?;
        Ok(Box::new(decoder))
    }

    impl Begin for super::Zstd {
        fn encoding(&self) -> Encoding {
            Encoding::Zstd
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            zstd(bounds, zstd::stream::read::Decoder::new(input))
        }
    }

    #[cfg(feature = "bzip2")]
    impl<R: Read> Library for bzip2::read::MultiBzDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }
    }

    #[cfg(feature = "bzip2")]
    impl Begin for super::Bzip2 {
        fn encoding(&self) -> Encoding {
            Encoding::Bzip2
        }

        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(bzip2::read::MultiBzDecoder::new(input)))
        }
    }
}

/// The largest window log of Zstandard within `memory`: the largest power
/// of two at most it, no larger than libzstd decodes.
fn window_log(memory: u64) -> u32 {
    (u64::BITS - 1 - memory.leading_zeros()).min(ZSTD_LARGEST_WINDOW_LOG)
}

/// What `error`, a library's own, says of a stream of `encoding` held to
/// `bounds`, where the library said `want` of memory: a limit of memory it
/// met; memory it could not take; otherwise a stream it refuses.
fn refusal(encoding: Encoding, bounds: Bounds, want: Option<Want>, error: io::Error) -> Error {
    match want {
        Some(Want::Bounded) => Error::Memory {
            encoding,
            limit: bounds.memory_bytes,
        },
        Some(Want::Untaken) => Error::Allocation { encoding },
        None if error.kind() == io::ErrorKind::OutOfMemory => Error::Allocation { encoding },
        None => Error::Damaged {
            encoding,
            why: Arc::new(error),
        },
    }
}

/// A stream being decoded within its [`Bounds`], from an input that lives
/// for `'a`.
///
/// It hands on what the stream decodes to, at most
/// [`Bounds::expanded_bytes`]; past them, where the stream is not one of its
/// format or asks for more memory than it may take, and where its input
/// fails, a read fails with an [`io::Error`] that carries the [`Error`]
/// ([`Error::of`]) -- [`Error::Unread`], of the input's own kind, for the
/// input's failure -- and so does every read after it: the libraries do not
/// all take a read again after a failure, and one that took it as the
/// stream's end would hand on part of a stream as all of it. A read the
/// input says was interrupted is read again.
pub struct Decoder<'a> {
    /// How the stream is compressed.
    encoding: Encoding,
    /// Its bounds.
    bounds: Bounds,
    /// The library's decoder; why the stream was refused, once it was.
    state: Result<Box<dyn Library + 'a>, Error>,
    /// What may still be handed on.
    left: u64,
}

impl<'a> Decoder<'a> {
    /// The stream `input`, compressed in the format `F`, to be decoded
    /// within `bounds`. A decoder that cannot begin -- a bound of memory
    /// below what every stream of the format takes, a library that could
    /// not take the memory to begin -- refuses at its first read, as a
    /// stream refused at its first byte.
    pub fn new<F: Format, R: Read + 'a>(format: F, input: R, bounds: Bounds) -> Self {
        let encoding = format.encoding();
        let state = if bounds.memory_bytes < encoding.least_memory() {
            Err(Error::Memory {
                encoding,
                limit: bounds.memory_bytes,
            })
        } else {
            format.begin(Tapped::new(input), bounds)
        };
        Self {
            encoding,
            bounds,
            state,
            left: bounds.expanded_bytes,
        }
    }

    /// How many bytes it has handed on.
    #[must_use]
    pub fn expanded(&self) -> u64 {
        self.bounds.expanded_bytes - self.left
    }

    /// Why the stream was refused, once it was: for a reader of it whose
    /// own error says only that its input failed.
    #[must_use]
    pub fn refused(&self) -> Option<&Error> {
        self.state.as_ref().err()
    }
}

impl Decoder<'_> {
    /// The next bytes of the stream into `buffer`, how many; none at its
    /// end; or why it is refused, now and at every read after.
    fn next(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        let library = match &mut self.state {
            Ok(library) => library,
            Err(refused) => return Err(refused.clone()),
        };
        if buffer.is_empty() {
            return Ok(0);
        }
        let room = usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
        // At the bound, one byte more, asked of the decoder alone, says
        // whether the stream ends there or goes on past it.
        let read = if room == 0 {
            library.read(&mut [0_u8; 1])
        } else {
            library.read(&mut buffer[..room])
        };
        let refused = match read {
            Ok(0) => return Ok(0),
            Ok(read) if room != 0 => {
                self.left -= read as u64;
                return Ok(read);
            }
            Ok(_) => Error::Expanded {
                encoding: self.encoding,
                limit: self.bounds.expanded_bytes,
            },
            Err(error) if library.input_failed() => Error::Unread {
                encoding: self.encoding,
                why: Arc::new(error),
            },
            Err(error) => refusal(self.encoding, self.bounds, library.want(&error), error),
        };
        // Refused for good: the library's decoder, and what it holds, go.
        self.state = Err(refused.clone());
        Err(refused)
    }
}

impl Read for Decoder<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.next(buffer).map_err(io::Error::from)
    }
}

/// A decoder is said by its encoding, its bounds and how far it is: the
/// library's state is its own.
impl fmt::Debug for Decoder<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Decoder")
            .field("encoding", &self.encoding)
            .field("bounds", &self.bounds)
            .field("left", &self.left)
            .field("refused", &self.refused())
            .finish_non_exhaustive()
    }
}

/// What `input`, a stream in the format `F` and nothing else, decodes to
/// within `bounds`: all of it, or a refusal -- never a part.
///
/// # Errors
///
/// What [`Decoder`] refuses; and [`Error::Trailing`] where a zlib, raw
/// deflate or lzma stream, which ends by itself, ends before `input` does.
/// The formats of several members read every member to `input`'s end, and
/// refuse what is none.
pub fn decode<F: Format>(format: F, input: &[u8], bounds: Bounds) -> Result<Vec<u8>, Error> {
    let mut decoder = Decoder::new(format, input, bounds);
    // Read piece by piece and kept, so that every failure is the decoder's
    // refusal: growing what is kept takes the memory or ends the process,
    // and never ends the stream early as a failed reservation would.
    let mut out = Vec::new();
    let mut piece = vec![0_u8; PIECE];
    loop {
        let read = decoder.next(&mut piece)?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&piece[..read]);
    }
    if decoder
        .state
        .as_ref()
        .ok()
        .and_then(|library| library.consumed())
        .is_some_and(|consumed| consumed != input.len() as u64)
    {
        return Err(Error::Trailing {
            encoding: decoder.encoding,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};

    #[cfg(feature = "bzip2")]
    use super::BZIP2_MEMORY;
    use super::library::{Begin, Library, Tapped, Want, lzma, lzma_refusal, zstd};
    use super::{
        Bounds, DEFLATE_MEMORY, Decoder, Encoding, Error, PRESET_MEMORY, decode, refusal,
        window_log,
    };

    /// A decoder of `input` in the format `encoding` names: the formats are
    /// types, and the tests go through each.
    fn decoder<'a>(encoding: Encoding, input: impl Read + 'a, bounds: Bounds) -> Decoder<'a> {
        match encoding {
            Encoding::Plain => Decoder::new(super::Plain, input, bounds),
            Encoding::Gzip => Decoder::new(super::Gzip, input, bounds),
            Encoding::Zlib => Decoder::new(super::Zlib, input, bounds),
            Encoding::Deflate => Decoder::new(super::Deflate, input, bounds),
            Encoding::Xz => Decoder::new(super::Xz, input, bounds),
            Encoding::Lzma => Decoder::new(super::Lzma, input, bounds),
            Encoding::Zstd => Decoder::new(super::Zstd, input, bounds),
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2 => Decoder::new(super::Bzip2, input, bounds),
            #[cfg(not(feature = "bzip2"))]
            Encoding::Bzip2 => unreachable!("bzip2 is a feature"),
            Encoding::RawLzma | Encoding::RawLzma2 => Decoder::new(raw(encoding), input, bounds),
        }
    }

    /// What `input` in the format `encoding` names decodes to, read whole.
    fn decoded(encoding: Encoding, input: &[u8], bounds: Bounds) -> Result<Vec<u8>, Error> {
        match encoding {
            Encoding::Plain => decode(super::Plain, input, bounds),
            Encoding::Gzip => decode(super::Gzip, input, bounds),
            Encoding::Zlib => decode(super::Zlib, input, bounds),
            Encoding::Deflate => decode(super::Deflate, input, bounds),
            Encoding::Xz => decode(super::Xz, input, bounds),
            Encoding::Lzma => decode(super::Lzma, input, bounds),
            Encoding::Zstd => decode(super::Zstd, input, bounds),
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2 => decode(super::Bzip2, input, bounds),
            #[cfg(not(feature = "bzip2"))]
            Encoding::Bzip2 => unreachable!("bzip2 is a feature"),
            Encoding::RawLzma | Encoding::RawLzma2 => decode(raw(encoding), input, bounds),
        }
    }

    /// LZMA's byte of literal context bits 3, literal position bits 0 and
    /// position bits 2, liblzma's presets' own: (2 * 5 + 0) * 9 + 3.
    const LCLPPB: u8 = 93;

    /// LZMA2's byte of the 8 MiB dictionary of liblzma's preset 6: 2 <<
    /// (22 / 2 + 11).
    const PRESET_DICTIONARY: u8 = 22;

    /// The raw chain of no filters over the coder `encoding` names, with
    /// the dictionary of liblzma's preset 6 and no size: an LZMA stream
    /// ends at its marker, which liblzma's raw encoder writes.
    fn raw(encoding: Encoding) -> super::Raw {
        let coder = if encoding == Encoding::RawLzma {
            let mut properties = [LCLPPB, 0, 0, 0, 0];
            properties[1..].copy_from_slice(&(8_u32 << 20).to_le_bytes());
            super::Coder::Lzma(properties)
        } else {
            super::Coder::Lzma2(PRESET_DICTIONARY)
        };
        super::Raw::new(Vec::new(), coder, None).expect("no filters")
    }

    /// `bytes` encoded by liblzma's raw encoder of `chain`.
    fn raw_encoded(chain: &liblzma::stream::Filters, bytes: &[u8]) -> Vec<u8> {
        let stream = liblzma::stream::Stream::new_raw_encoder(chain).expect("an encoder");
        written(
            liblzma::write::XzEncoder::new_stream(Vec::new(), stream),
            bytes,
            liblzma::write::XzEncoder::finish,
        )
    }

    /// `bytes` compressed as `encoding` says, by the libraries' own
    /// encoders.
    fn encoded(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
        match encoding {
            Encoding::Plain => bytes.to_vec(),
            Encoding::Gzip => written(
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()),
                bytes,
                flate2::write::GzEncoder::finish,
            ),
            Encoding::Zlib => written(
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default()),
                bytes,
                flate2::write::ZlibEncoder::finish,
            ),
            Encoding::Deflate => written(
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default()),
                bytes,
                flate2::write::DeflateEncoder::finish,
            ),
            Encoding::Xz => written(
                liblzma::write::XzEncoder::new(Vec::new(), 6),
                bytes,
                liblzma::write::XzEncoder::finish,
            ),
            Encoding::Lzma => {
                let options = liblzma::stream::LzmaOptions::new_preset(6).expect("options");
                let stream =
                    liblzma::stream::Stream::new_lzma_encoder(&options).expect("an encoder");
                written(
                    liblzma::write::XzEncoder::new_stream(Vec::new(), stream),
                    bytes,
                    liblzma::write::XzEncoder::finish,
                )
            }
            Encoding::Zstd => zstd::bulk::compress(bytes, 3).expect("compressed"),
            Encoding::RawLzma | Encoding::RawLzma2 => {
                let options = liblzma::stream::LzmaOptions::new_preset(6).expect("options");
                let mut chain = liblzma::stream::Filters::new();
                if encoding == Encoding::RawLzma {
                    chain.lzma1(&options);
                } else {
                    chain.lzma2(&options);
                }
                raw_encoded(&chain, bytes)
            }
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2 => written(
                bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best()),
                bytes,
                bzip2::write::BzEncoder::finish,
            ),
        }
    }

    /// `bytes` written into `encoder`, and what `finish` makes of it.
    fn written<W: Write>(
        mut encoder: W,
        bytes: &[u8],
        finish: impl FnOnce(W) -> io::Result<Vec<u8>>,
    ) -> Vec<u8> {
        encoder.write_all(bytes).expect("written");
        finish(encoder).expect("finished")
    }

    /// Every encoding this build of the crate has.
    fn encodings() -> Vec<Encoding> {
        vec![
            Encoding::Plain,
            Encoding::Gzip,
            Encoding::Zlib,
            Encoding::Deflate,
            Encoding::Xz,
            Encoding::Lzma,
            Encoding::Zstd,
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2,
            Encoding::RawLzma,
            Encoding::RawLzma2,
        ]
    }

    /// Bounds of `expanded` bytes and the formats' own memory.
    fn bounded(expanded: u64) -> Bounds {
        Bounds {
            expanded_bytes: expanded,
            memory_bytes: PRESET_MEMORY,
        }
    }

    /// A text a compressor shrinks, of `length` bytes.
    fn text(length: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog "
            .iter()
            .copied()
            .cycle()
            .take(length)
            .collect()
    }

    /// What a decoder of `stream` hands on in reads of `piece` bytes, and
    /// how it ends.
    fn pieces(
        encoding: Encoding,
        stream: &[u8],
        bounds: Bounds,
        piece: usize,
    ) -> (Vec<u8>, io::Result<()>) {
        let mut decoder = decoder(encoding, stream, bounds);
        let mut out = Vec::new();
        let mut buffer = vec![0_u8; piece];
        loop {
            match decoder.read(&mut buffer) {
                Ok(0) => return (out, Ok(())),
                Ok(read) => out.extend_from_slice(&buffer[..read]),
                Err(error) => return (out, Err(error)),
            }
        }
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_stream_as_long_as_its_bound_is_whole_and_one_byte_longer_is_refused() {
        let bytes = text(100_000);
        let length = bytes.len() as u64;
        for encoding in encodings() {
            let stream = encoded(encoding, &bytes);
            assert_eq!(
                decoded(encoding, &stream, bounded(length)).ok(),
                Some(bytes.clone()),
                "{encoding}"
            );
            assert_eq!(
                decoded(encoding, &stream, bounded(u64::MAX)).ok(),
                Some(bytes.clone()),
                "{encoding}"
            );
            for piece in [1, 4096, 1 << 20] {
                let (out, ended) = pieces(encoding, &stream, bounded(length), piece);
                assert!(
                    ended.is_ok() && out == bytes,
                    "{encoding} in pieces of {piece}"
                );
                let (out, ended) = pieces(encoding, &stream, bounded(length - 1), piece);
                let refused = ended.expect_err("refused");
                assert_eq!(
                    out,
                    bytes[..bytes.len() - 1],
                    "{encoding} in pieces of {piece}"
                );
                assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
                assert!(
                    matches!(Error::of(&refused), Some(Error::Expanded { encoding: said, limit }) if *said == encoding && *limit == length - 1),
                    "{encoding}: {refused:?}"
                );
            }
            assert!(matches!(
                decoded(encoding, &stream, bounded(0)),
                Err(Error::Expanded { limit: 0, .. })
            ));
            assert_eq!(
                decoded(encoding, &encoded(encoding, b""), bounded(0)).ok(),
                Some(Vec::new()),
                "{encoding}"
            );
        }
    }

    /// Verifies: REQ-SEC-12. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_refused_stream_is_refused_again_on_every_read_after() {
        let bytes = text(1000);
        for encoding in encodings() {
            let stream = encoded(encoding, &bytes);
            let mut decoder = decoder(encoding, stream.as_slice(), bounded(999));
            let mut out = vec![0_u8; 999];
            decoder.read_exact(&mut out).expect("the bound's bytes");
            assert_eq!(decoder.expanded(), 999);
            // The byte past the bound is the last of the stream: a read
            // after its refusal must not find the stream ended.
            for buffer in [&mut [0_u8; 8][..], &mut [][..]] {
                let refused = decoder.read(buffer).expect_err("refused");
                assert!(
                    matches!(
                        Error::of(&refused),
                        Some(Error::Expanded { limit: 999, .. })
                    ),
                    "{encoding}"
                );
            }
            assert!(format!("{decoder:?}").contains("Expanded"), "{decoder:?}");
        }
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_buffer_reads_nothing_and_takes_nothing() {
        let stream = encoded(Encoding::Gzip, b"ab");
        let mut decoder = decoder(Encoding::Gzip, stream.as_slice(), bounded(2));
        assert_eq!(decoder.read(&mut []).ok(), Some(0));
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).expect("read");
        assert_eq!((out.as_slice(), decoder.expanded()), (&b"ab"[..], 2));
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_stream_that_names_a_dictionary_past_its_memory_is_refused_before_it_decodes() {
        let bytes = text(10_000);
        // xz's and lzma's preset 6 names a dictionary of 8 MiB, which
        // liblzma decodes in a little over 8 MiB.
        for encoding in [Encoding::Xz, Encoding::Lzma] {
            let stream = encoded(encoding, &bytes);
            let bounds = Bounds {
                expanded_bytes: u64::MAX,
                memory_bytes: 8 << 20,
            };
            assert!(
                matches!(
                    decoded(encoding, &stream, bounds),
                    Err(Error::Memory { limit, encoding: said }) if limit == 8 << 20 && said == encoding
                ),
                "{encoding}"
            );
            let (out, ended) = pieces(encoding, &stream, bounds, 4096);
            assert!(out.is_empty() && ended.is_err(), "{encoding}");
            let bounds = Bounds {
                memory_bytes: 9 << 20,
                ..bounds
            };
            assert_eq!(
                decoded(encoding, &stream, bounds).ok(),
                Some(bytes.clone()),
                "{encoding}"
            );
        }
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_zstandard_frame_whose_window_is_past_its_memory_is_refused_before_it_decodes() {
        let bytes = text(10_000);
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).expect("an encoder");
        // A window of 8 MiB, named in the frame's header: the size is not
        // pledged, so the frame keeps the window the encoder was given.
        encoder.window_log(23).expect("a window");
        let stream = written(encoder, &bytes, zstd::Encoder::finish);
        let held = |memory_bytes| {
            decoded(
                Encoding::Zstd,
                &stream,
                Bounds {
                    expanded_bytes: u64::MAX,
                    memory_bytes,
                },
            )
        };
        assert!(
            matches!(held((8 << 20) - 1), Err(Error::Memory { limit, .. }) if limit == (8 << 20) - 1)
        );
        assert_eq!(held(8 << 20).ok(), Some(bytes.clone()));
        assert_eq!(held(u64::MAX).ok(), Some(bytes));
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_bound_of_memory_below_what_a_format_always_takes_is_refused_before_a_byte_is_read() {
        let fixed = [
            (Encoding::Gzip, DEFLATE_MEMORY),
            (Encoding::Zlib, DEFLATE_MEMORY),
            (Encoding::Deflate, DEFLATE_MEMORY),
            (Encoding::Zstd, 1 << 10),
            #[cfg(feature = "bzip2")]
            (Encoding::Bzip2, BZIP2_MEMORY),
        ];
        for (encoding, least) in fixed {
            let stream = encoded(encoding, b"a little");
            let bounds = |memory_bytes| Bounds {
                expanded_bytes: 8,
                memory_bytes,
            };
            let refused = decoder(encoding, stream.as_slice(), bounds(least - 1))
                .read(&mut [0_u8; 8])
                .expect_err("refused");
            assert!(
                matches!(Error::of(&refused), Some(Error::Memory { limit, .. }) if *limit == least - 1),
                "{encoding}"
            );
            assert_eq!(
                decoded(encoding, &stream, bounds(least)).ok(),
                Some(b"a little".to_vec()),
                "{encoding}"
            );
        }
        assert_eq!(
            decoded(
                Encoding::Plain,
                b"plain",
                Bounds {
                    expanded_bytes: 5,
                    memory_bytes: 0
                }
            )
            .ok(),
            Some(b"plain".to_vec())
        );
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_zstandard_window_is_the_largest_power_of_two_within_the_memory_up_to_libzstd_s_own() {
        assert_eq!(
            [
                1 << 10,
                (1 << 11) - 1,
                1 << 11,
                PRESET_MEMORY,
                1 << 31,
                u64::MAX
            ]
            .map(window_log),
            [10, 10, 11, 27, 31, 31]
        );
    }

    /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
    #[test]
    fn bytes_after_a_stream_that_ends_by_itself_are_refused_when_it_is_read_whole() {
        for encoding in [Encoding::Zlib, Encoding::Deflate, Encoding::Lzma] {
            let mut stream = encoded(encoding, b"whole");
            stream.push(0);
            assert!(
                matches!(
                    decoded(encoding, &stream, bounded(5)),
                    Err(Error::Trailing { encoding: said }) if said == encoding
                ),
                "{encoding}"
            );
            // As a stream within another, it ends where it ends.
            let (out, ended) = pieces(encoding, &stream, bounded(5), 64);
            assert!(ended.is_ok() && out == b"whole", "{encoding}");
        }
        // The formats of several members take what follows as a member,
        // and refuse what is none.
        let several = [
            Encoding::Gzip,
            Encoding::Xz,
            Encoding::Zstd,
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2,
        ];
        for encoding in several {
            let mut stream = encoded(encoding, b"one ");
            stream.extend(encoded(encoding, b"two"));
            assert_eq!(
                decoded(encoding, &stream, bounded(7)).ok(),
                Some(b"one two".to_vec()),
                "{encoding}"
            );
            stream.extend(b"none");
            assert!(
                matches!(
                    decoded(encoding, &stream, bounded(7)),
                    Err(Error::Damaged { encoding: said, .. }) if said == encoding
                ),
                "{encoding}"
            );
        }
    }

    /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_stream_cut_short_or_not_of_its_format_is_refused_by_its_library_s_word() {
        for encoding in encodings()
            .into_iter()
            .filter(|encoding| *encoding != Encoding::Plain)
        {
            let stream = encoded(encoding, &text(1000));
            for damaged in [
                &stream[..stream.len() / 2],
                &b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8not a stream"[..],
            ] {
                let refused = decoded(encoding, damaged, bounded(u64::MAX)).expect_err("refused");
                assert!(
                    matches!(&refused, Error::Damaged { encoding: said, .. } if *said == encoding),
                    "{encoding}: {refused:?}"
                );
                assert!(std::error::Error::source(&refused).is_some(), "{refused:?}");
            }
        }
    }

    /// An input that fails once with `kind`, then reads `bytes`.
    struct Failing<'a> {
        kind: Option<io::ErrorKind>,
        bytes: &'a [u8],
    }

    impl Read for Failing<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.kind.take() {
                Some(kind) => Err(io::Error::new(kind, "the input's own")),
                None => self.bytes.read(buffer),
            }
        }
    }

    /// Verifies: REQ-SEC-14. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_input_s_failure_is_said_with_its_kind_and_ends_the_stream_for_good() {
        let bytes = text(5000);
        for encoding in encodings() {
            let stream = encoded(encoding, &bytes);
            let input = Failing {
                kind: Some(io::ErrorKind::ConnectionReset),
                bytes: &stream,
            };
            let mut decoder = decoder(encoding, input, bounded(5000));
            for _ in 0..2 {
                let failed = decoder.read(&mut [0_u8; 64]).expect_err("the input failed");
                assert_eq!(failed.kind(), io::ErrorKind::ConnectionReset, "{encoding}");
                let Some(Error::Unread {
                    encoding: said,
                    why,
                }) = Error::of(&failed)
                else {
                    panic!("{encoding}: {failed:?}");
                };
                assert_eq!(
                    (*said, why.to_string()),
                    (encoding, "the input's own".to_owned())
                );
            }
        }
    }

    /// Verifies: REQ-SEC-14. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_read_the_input_says_was_interrupted_is_read_again() {
        let bytes = text(5000);
        for encoding in encodings() {
            let stream = encoded(encoding, &bytes);
            let input = Failing {
                kind: Some(io::ErrorKind::Interrupted),
                bytes: &stream,
            };
            let mut decoder = decoder(encoding, input, bounded(5000));
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).expect("read");
            assert!(out == bytes, "{encoding}");
        }
    }

    /// Verifies: REQ-SEC-13. Technique: fault-injection. Oracle: specification.
    #[test]
    fn each_failure_a_library_says_is_the_refusal_of_its_kind() {
        let bounds = bounded(1);
        let lzma_said =
            |error: liblzma::stream::Error| lzma_refusal(Encoding::Xz, bounds, error.into());
        assert!(
            matches!(lzma_said(liblzma::stream::Error::MemLimit), Error::Memory { limit, .. } if limit == PRESET_MEMORY)
        );
        assert!(matches!(
            lzma_said(liblzma::stream::Error::Mem),
            Error::Allocation { .. }
        ));
        assert!(matches!(
            lzma_said(liblzma::stream::Error::Data),
            Error::Damaged { .. }
        ));
        let of = |want, error: io::Error| refusal(Encoding::Zstd, bounds, want, error);
        assert!(matches!(
            of(Some(Want::Untaken), io::Error::other("none")),
            Error::Allocation { .. }
        ));
        assert!(matches!(
            of(None, io::ErrorKind::OutOfMemory.into()),
            Error::Allocation { .. }
        ));
        // libzstd's word for a window past its bound is its own; no other
        // error says it.
        let zstd_decoder =
            zstd::stream::read::Decoder::new(Tapped::new(&b""[..])).expect("a decoder");
        assert_eq!(
            zstd_decoder.want(&io::Error::other("a window too large")),
            None
        );
        let allocation: io::Error = Error::Allocation {
            encoding: Encoding::Zstd,
        }
        .into();
        assert_eq!(allocation.kind(), io::ErrorKind::OutOfMemory);
    }

    /// Verifies: REQ-SEC-13. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_library_that_cannot_begin_refuses_the_stream_by_its_word() {
        // liblzma with no memory to begin.
        let begun = lzma(
            Encoding::Xz,
            Tapped::new(&b""[..]),
            bounded(1),
            Err(liblzma::stream::Error::Mem),
        );
        assert!(matches!(
            begun,
            Err(Error::Allocation {
                encoding: Encoding::Xz
            })
        ));
        // libzstd with none, and held to a window below the least it takes.
        let begun = zstd::<&[u8]>(bounded(1), Err(io::ErrorKind::OutOfMemory.into()));
        assert!(matches!(
            begun,
            Err(Error::Allocation {
                encoding: Encoding::Zstd
            })
        ));
        let small = Bounds {
            expanded_bytes: 1,
            memory_bytes: 32,
        };
        let begun = zstd(
            small,
            zstd::stream::read::Decoder::new(Tapped::new(&b""[..])),
        );
        assert!(matches!(
            begun,
            Err(Error::Memory {
                encoding: Encoding::Zstd,
                limit: 32
            })
        ));
    }

    /// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification.
    #[test]
    fn each_refusal_says_its_format_and_its_bound() {
        let said = [
            Error::Expanded {
                encoding: Encoding::Gzip,
                limit: 7,
            }
            .to_string(),
            Error::Memory {
                encoding: Encoding::Zstd,
                limit: 1024,
            }
            .to_string(),
            Error::Trailing {
                encoding: Encoding::Zlib,
            }
            .to_string(),
            Error::Allocation {
                encoding: Encoding::Lzma,
            }
            .to_string(),
            Error::Unread {
                encoding: Encoding::Xz,
                why: io::Error::other("x").into(),
            }
            .to_string(),
            Error::Damaged {
                encoding: Encoding::Plain,
                why: io::Error::other("x").into(),
            }
            .to_string(),
        ];
        assert_eq!(
            said,
            [
                "the gzip stream decodes to more than the 7 bytes it may",
                "the Zstandard stream needs more than the 1024 bytes of memory its decoder may take",
                "the zlib stream is followed by bytes that are none of it",
                "the lzma decoder could not take the memory it needs",
                "the xz stream could not be read",
                "the uncompressed stream does not decode",
            ]
        );
        let names = [
            Encoding::Plain,
            Encoding::Gzip,
            Encoding::Zlib,
            Encoding::Deflate,
            Encoding::Xz,
            Encoding::Lzma,
            Encoding::Zstd,
            Encoding::Bzip2,
            Encoding::RawLzma,
            Encoding::RawLzma2,
        ]
        .map(|encoding| encoding.to_string());
        assert_eq!(
            names,
            [
                "uncompressed",
                "gzip",
                "zlib",
                "deflate",
                "xz",
                "lzma",
                "Zstandard",
                "bzip2",
                "raw LZMA",
                "raw LZMA2"
            ]
        );
    }

    /// Bytes as a pseudo-random generator gives them, the same at every
    /// run: in 64 KiB of them each branch converter finds instructions to
    /// convert, so that a chain decoded with another's filter would differ.
    fn noise(length: usize) -> Vec<u8> {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[3]
            })
            .collect()
    }

    /// Verifies: REQ-SEC-12. Technique: partition (each filter, with and
    /// without a start). Oracle: liblzma's raw encoder of the same chain.
    #[test]
    fn a_raw_chain_decodes_what_liblzma_s_raw_encoder_of_the_same_filters_wrote() {
        use super::{Architecture, Coder, Filter, Raw};
        let bytes = noise(64 << 10);
        let options = liblzma::stream::LzmaOptions::new_preset(1).expect("options");
        let architectures = [
            Architecture::X86,
            Architecture::PowerPc,
            Architecture::Ia64,
            Architecture::Arm,
            Architecture::ArmThumb,
            Architecture::Arm64,
            Architecture::Sparc,
            Architecture::RiscV,
        ];
        for architecture in architectures {
            for start in [0_u32, 0x1000] {
                let mut chain = liblzma::stream::Filters::new();
                let properties: &[u8] = &start.to_le_bytes();
                let properties = if start == 0 { &[][..] } else { properties };
                match architecture {
                    Architecture::X86 => chain.x86_properties(properties),
                    Architecture::PowerPc => chain.powerpc_properties(properties),
                    Architecture::Ia64 => chain.ia64_properties(properties),
                    Architecture::Arm => chain.arm_properties(properties),
                    Architecture::ArmThumb => chain.arm_thumb_properties(properties),
                    Architecture::Arm64 => chain.arm64_properties(properties),
                    Architecture::Sparc => chain.sparc_properties(properties),
                    Architecture::RiscV => chain.riscv_properties(properties),
                }
                .expect("a filter");
                chain.delta_properties(&[3]).expect("a delta");
                chain.lzma2(&options);
                let stream = raw_encoded(&chain, &bytes);
                let raw = Raw::new(
                    vec![
                        Filter::Branch {
                            architecture,
                            start,
                        },
                        Filter::Delta(3),
                    ],
                    // Preset 1's dictionary, 1 MiB: 2 << (18 / 2 + 11).
                    Coder::Lzma2(18),
                    Some(bytes.len() as u64),
                )
                .expect("two filters");
                assert_eq!(raw.encoding(), Encoding::RawLzma2);
                let back = decode(raw, &stream, bounded(bytes.len() as u64)).ok();
                assert!(
                    back.as_deref() == Some(&bytes[..]),
                    "{architecture:?} at {start}"
                );
            }
        }
        // A converter decodes no other's: the noise holds instructions of
        // each.
        let mut chain = liblzma::stream::Filters::new();
        chain.arm();
        chain.lzma2(&options);
        let stream = raw_encoded(&chain, &bytes);
        let other = Raw::new(
            vec![Filter::Branch {
                architecture: Architecture::ArmThumb,
                start: 0,
            }],
            Coder::Lzma2(18),
            None,
        )
        .expect("a filter");
        assert_ne!(
            decode(other, &stream, bounded(u64::MAX)).ok(),
            Some(bytes.clone())
        );
        assert!(
            Raw::new(vec![Filter::Delta(0); 4], Coder::Lzma2(18), None).is_none(),
            "liblzma's chain holds three filters and its coder"
        );
        assert!(Raw::new(vec![Filter::Delta(0); 3], Coder::Lzma2(18), None).is_some());
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification
    /// (an LZMA stream of 7z's ends at the size its folder states).
    #[test]
    fn a_raw_lzma_stream_ends_at_the_size_its_container_states_and_its_bound_holds_past_it() {
        use super::{Coder, Raw};
        let bytes = text(10_000);
        let stream = encoded(Encoding::RawLzma, &bytes);
        let mut properties = [LCLPPB, 0, 0, 0, 0];
        properties[1..].copy_from_slice(&(8_u32 << 20).to_le_bytes());
        let sized = |size| Raw::new(Vec::new(), Coder::Lzma(properties), Some(size)).expect("raw");
        assert_eq!(
            decode(sized(6000), &stream[..], bounded(6000)).ok(),
            Some(bytes[..6000].to_vec()),
            "ended at its size, the rest of the stream unread"
        );
        let mut decoder = Decoder::new(sized(6000), &stream[..], bounded(5999));
        let mut out = Vec::new();
        let refused = decoder.read_to_end(&mut out).expect_err("past its bound");
        assert!(matches!(
            Error::of(&refused),
            Some(Error::Expanded {
                limit: 5999,
                encoding: Encoding::RawLzma
            })
        ));
        assert_eq!(
            decode(sized(10_000), &stream[..], bounded(10_000)).ok(),
            Some(bytes.clone())
        );
        // A size past the stream: its end marker ends it short of it.
        assert_eq!(
            decode(sized(20_000), &stream[..], bounded(20_000)).ok(),
            Some(bytes)
        );
        // Its input failing, said as the input's; its stream damaged -- its
        // range coder's first byte, which is 0 -- refused as the stream's.
        let failing = Failing {
            kind: Some(io::ErrorKind::ConnectionReset),
            bytes: &stream,
        };
        let failed = Decoder::new(sized(6000), failing, bounded(6000))
            .read_to_end(&mut Vec::new())
            .expect_err("failed");
        assert!(
            matches!(Error::of(&failed), Some(Error::Unread { .. })),
            "{failed:?}"
        );
        let mut damaged = stream.clone();
        damaged[0] = 0xff;
        let refused = decode(sized(6000), &damaged[..], bounded(6000)).expect_err("refused");
        assert!(matches!(refused, Error::Damaged { .. }), "{refused:?}");
        assert_eq!(sized(6000).memory(), Some(6000));
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification
    /// (the dictionary LZMA's and LZMA2's properties state).
    #[test]
    fn a_raw_chain_s_dictionary_is_held_to_its_memory_cut_to_the_size_it_decodes_to() {
        use super::{Coder, Raw};
        let bytes = text(3000);
        let small = liblzma::stream::LzmaOptions::new_preset(0).expect("options");
        let mut chain = liblzma::stream::Filters::new();
        chain.lzma2(&small);
        let stream = raw_encoded(&chain, &bytes);
        let memory = |memory_bytes| Bounds {
            expanded_bytes: 3000,
            memory_bytes,
        };
        // 4 GiB less a byte, stated; 4 KiB, cut to the 3000 bytes it
        // decodes to and raised to liblzma's least.
        let whole = Raw::new(Vec::new(), Coder::Lzma2(40), None).expect("raw");
        assert_eq!(whole.cut(), Some((Coder::Lzma2(40), u64::from(u32::MAX))));
        let refused = decode(whole, &stream, memory(1 << 30)).expect_err("past its memory");
        assert!(matches!(
            refused,
            Error::Memory {
                encoding: Encoding::RawLzma2,
                limit
            } if limit == 1 << 30
        ));
        let cut = Raw::new(Vec::new(), Coder::Lzma2(40), Some(3000)).expect("raw");
        assert_eq!(cut.cut(), Some((Coder::Lzma2(0), 4096)));
        assert_eq!(
            decode(cut.clone(), &stream, memory(4096)).ok(),
            Some(bytes.clone())
        );
        assert!(matches!(
            decode(cut, &stream, memory(4095)),
            Err(Error::Memory { limit: 4095, .. })
        ));
        // 5000 bytes take 6 KiB, LZMA2's next dictionary: 3 << 11.
        let between = Raw::new(Vec::new(), Coder::Lzma2(40), Some(5000)).expect("raw");
        assert_eq!(between.cut(), Some((Coder::Lzma2(1), 6144)));
        // LZMA states its dictionary in four bytes, cut alike.
        let mut properties = [LCLPPB, 0xff, 0xff, 0xff, 0xff];
        let lzma = Raw::new(Vec::new(), Coder::Lzma(properties), Some(3000)).expect("raw");
        properties[1..].copy_from_slice(&4096_u32.to_le_bytes());
        assert_eq!(lzma.cut(), Some((Coder::Lzma(properties), 4096)));
        let mut small_dictionary = [LCLPPB, 0, 0, 0, 0];
        small_dictionary[1..].copy_from_slice(&1024_u32.to_le_bytes());
        let kept = Raw::new(Vec::new(), Coder::Lzma(small_dictionary), Some(3000)).expect("raw");
        assert_eq!(kept.cut(), Some((Coder::Lzma(small_dictionary), 1024)));
    }

    /// Verifies: REQ-SEC-12. Technique: partition (each property out of
    /// its range). Oracle: specification (liblzma's property decoders).
    #[test]
    fn a_raw_chain_whose_properties_no_stream_states_is_refused_by_liblzma_s_word() {
        use super::{Coder, Raw};
        let bytes = text(100);
        let stream = encoded(Encoding::RawLzma2, &bytes);
        let damaged = |raw: Raw| {
            let encoding = raw.encoding();
            let refused = decode(raw, &stream, bounded(100)).expect_err("refused");
            assert!(
                matches!(&refused, Error::Damaged { encoding: said, .. } if *said == encoding),
                "{refused:?}"
            );
        };
        // LZMA2's dictionary byte past 40.
        damaged(Raw::new(Vec::new(), Coder::Lzma2(41), None).expect("raw"));
        // LZMA's literal and position bits past (4 * 5 + 4) * 9 + 8.
        damaged(Raw::new(Vec::new(), Coder::Lzma([225, 0, 0, 1, 0]), None).expect("raw"));
    }
}
