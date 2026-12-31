// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is read in -- gzip, zlib and raw deflate, xz
//! and lzma, raw LZMA and LZMA2 under Delta and the eight branch converters
//! as 7z's folders chain them, Zstandard, bzip2, Brotli and LZW -- each a
//! feature of its own, decoded within [`Bounds`]: every decoder of atomos, and nothing that
//! encodes. The C libraries beneath are the ones atomos links (decision
//! 0039 as amended by decision 0300): zlib's and libbz2's C interfaces built
//! from their Rust ports, zlib-rs and libbz2-rs, each through atomos's own
//! binding of it (`atomos-zlib`, `atomos-bzip2`, decision 0422), liblzma and
//! libzstd; Brotli is decoded by `brotli-decompressor` (decision 0254) and
//! LZW by the crate's own code, adopted from the PDF engine.
//!
//! A decoder of a stream from outside is the shortest way from a few bytes
//! to a large demand: a kilobyte of deflate expands to a megabyte, a few
//! bytes of an xz header ask for gibibytes of dictionary. So a stream is
//! decoded here alone, the same way for every reader of one (roadmap
//! M4.80, C-TECHNOLOGIES-1): a [`Decoder`] hands on at most
//! [`Bounds::expanded_bytes`], piece by piece as its reader asks, and,
//! where the stream goes on past them, refuses at the byte past the bound
//! with [`Error::Expanded`] -- it asks the library for that one byte more,
//! so that a stream exactly as long as its bound is whole, and a longer one
//! is never handed on cut short as if it were whole. What it handed on
//! before a refusal stands, counted by [`Decoder::expanded`], for a reader
//! that keeps what was decoded and says the rest (the PDF engine,
//! REQ-PDF-5). A stream that names more memory than [`Bounds::memory_bytes`]
//! -- an xz or lzma dictionary with the decoder's state, a Zstandard window,
//! Brotli's ring buffer and tables, zlib's and libbzip2's every allocation
//! -- is refused before the memory is taken, with [`Error::Memory`]. Every
//! refusal names its bound, and once a stream is refused every later read
//! refuses it again: no read after a refusal makes the stream look ended.
//!
//! A reader names its stream's format by a type -- `Gzip`, `Xz`, `Zstd`
//! and the others, each a [`Format`] -- or, where the format is known only
//! when it runs, by its [`Encoding`], a [`Format`] too, told by the stream's
//! first bytes with [`Encoding::of`], the one table of them in atomos. The
//! types are atomos-archive-methods', the encoder's too: one name of each
//! method, which both sides select by, and no set of the decoder's own (the
//! coordinator's ruling R1 of 2026-12-27). A type's level or settings are
//! how a stream is written; a decoder reads every stream of its method,
//! whatever it was written with, so that a reader names `Gzip::default()`.
//! The decoder's own types are the readings no encoder writes:
//! `DeflateZeroDictionary`, `Lzw`, and `Raw`, a raw chain of liblzma's
//! filters whose properties its container states -- its `Coder`, its
//! `Filter`s and their `Architecture`s. Each format family is a cargo
//! feature of the crate, none on by default: `deflate` (gzip, zlib, raw
//! deflate), `xz` (xz, lzma, the raw chains), `zstd`, `bzip2`, `brotli` and
//! `lzw`. A program names
//! the families it reads and links their libraries alone; the types of a
//! family left off do not exist, and an [`Encoding`] of one is refused at
//! the first read with [`Error::Unbuilt`], which names the feature.
//!
//! The encoders are `atomos-archive-encoder`'s. The two are crates of their
//! own because the Archive Manager's engine writes compressed archives and
//! must decode none (decision 0114 as amended 2026-12-20): it depends on the
//! encoders' crate and can name no decoder; its archive reader, a confined
//! process of its own, decodes through this one.

#![forbid(unsafe_code)]

#[cfg(feature = "brotli")]
mod brotli;
mod library;
#[cfg(feature = "lzw")]
mod lzw;
#[cfg(any(feature = "bzip2", feature = "deflate"))]
mod streams;
#[cfg(feature = "zstd")]
mod zstandard;

use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;

#[cfg(feature = "brotli")]
use atomos_archive_methods::Brotli;
#[cfg(feature = "bzip2")]
use atomos_archive_methods::Bzip2;
use atomos_archive_methods::Plain;
#[cfg(feature = "zstd")]
use atomos_archive_methods::Zstd;
#[cfg(feature = "deflate")]
use atomos_archive_methods::{Deflate, Gzip, Zlib};
#[cfg(feature = "xz")]
use atomos_archive_methods::{Lzma, Xz};

use library::{Library, Tapped, Want};

#[cfg(feature = "lzw")]
pub use lzw::{BitOrder, EndOfData, Lzw};

/// The memory a stream may make its decoder take where its reader has no
/// reason for another bound: the most the formats' own settings ask for.
/// xz's and lzma's largest preset, `-9`, decodes in 65 MiB; Zstandard's
/// largest level, `--ultra -22`, names a window of 128 MiB, the most
/// libzstd's own decoder takes unless told otherwise. A reader whose
/// streams name more -- Rust's release tarballs name a dictionary of 128
/// MiB -- gives a bound of its own, measured.
pub const PRESET_MEMORY: u64 = 128 << 20;

/// The most of the deflate framings, as zlib's allocator hooks count it,
/// and the least bound of memory a deflate stream decodes in: RFC 1951's
/// window of 32 KiB, which no stream raises, and the inflater's state.
/// Measured 2026-12-31 through atomos-zlib's account (roadmap M3.308):
/// zlib 1.3.1 takes 39,928 bytes (a state of 7,160 and the window) and
/// zlib-rs 0.6.10, the base's libz.so.1, 47,561, whatever the framing,
/// level or room; the larger is the bound. A reader that bounds an
/// inflation by deflate's least names it. A test holds it to the version
/// of zlib-rs's recipe: another version is measured again before it builds.
pub const DEFLATE_MEMORY: u64 = 47_561;

/// The most bzip2 takes to decode: 100 kB and four bytes for each byte of
/// its largest block, 900 kB (bzip2's manual, "Memory management"), which no
/// stream raises. Measured 2026-12-31 through atomos-bzip2's account
/// (roadmap M3.308): a stream of 900 kB blocks takes 3,664,144 bytes of
/// libbzip2 1.0.8 and 3,660,952 of libbz2-rs 0.2.8, the base's
/// libbz2.so.1.0, each within it.
const BZIP2_MEMORY: u64 = 100_000 + 4 * 900_000;

/// The piece [`decode`] reads a stream in: 64 KiB, what the libraries'
/// own buffers hold.
const PIECE: usize = 64 << 10;

/// The smallest window Zstandard has, 1 KiB (RFC 8878, 3.1.1.1.2).
const ZSTD_SMALLEST_WINDOW: u64 = 1 << 10;

/// How a stream is compressed, as what is said of it names it; and, as a
/// [`Format`], the format of a stream known only when it runs.
///
/// A list of its own beside atomos-archive-encoder's `Encoding`, not that
/// one: it names LZW, which no encoder writes, and it is what the first
/// bytes of a stream are told by ([`Encoding::of`]), which no encoder
/// needs. It carries no settings, as a decoder takes none; the encoder's
/// wraps the types of atomos-archive-methods, levels and all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// Not compressed ([`Plain`]).
    Plain,
    /// gzip (`Gzip`, with the feature `deflate`).
    Gzip,
    /// zlib (`Zlib`, with the feature `deflate`).
    Zlib,
    /// Raw deflate (`Deflate`, with the feature `deflate`).
    Deflate,
    /// xz (`Xz`, with the feature `xz`).
    Xz,
    /// The raw LZMA stream of LZMA Utils (`Lzma`, with the feature `xz`).
    Lzma,
    /// Zstandard (`Zstd`, with the feature `zstd`).
    Zstd,
    /// bzip2 (`Bzip2`, with the feature `bzip2`).
    Bzip2,
    /// Brotli (`Brotli`, with the feature `brotli`).
    Brotli,
    /// LZW (`Lzw`, with the feature `lzw`); as an encoding alone, PDF's
    /// `LZWDecode` with its default parameters.
    Lzw,
    /// A raw LZMA stream under its filters (`Raw` of `Coder::Lzma`, with
    /// the feature `xz`); as an encoding alone, `Raw::LZMA`.
    RawLzma,
    /// A raw LZMA2 stream under its filters (`Raw` of `Coder::Lzma2`, with
    /// the feature `xz`); as an encoding alone, `Raw::LZMA2`.
    RawLzma2,
}

impl Encoding {
    /// The compression the first bytes of a stream say, by the magic numbers
    /// of the formats' own specifications, as `file(1)` tells them: gzip
    /// (RFC 1952, `1f 8b`), bzip2 (`BZh` and its block size's digit, 1 to
    /// 9), xz (`fd 37 7a 58 5a 00`, the .xz file format 1.2.1) and
    /// Zstandard (`28 b5 2f fd`, RFC 8878). Nothing for a stream none says:
    /// one not compressed, or of a format that has no magic number -- raw
    /// lzma, zlib, raw deflate, Brotli, LZW.
    #[must_use]
    pub fn of(head: &[u8]) -> Option<Self> {
        match head {
            [0x1f, 0x8b, ..] => Some(Self::Gzip),
            [b'B', b'Z', b'h', b'1'..=b'9', ..] => Some(Self::Bzip2),
            [0xfd, b'7', b'z', b'X', b'Z', 0x00, ..] => Some(Self::Xz),
            [0x28, 0xb5, 0x2f, 0xfd, ..] => Some(Self::Zstd),
            _ => None,
        }
    }

    /// The feature of the crate that decodes it; nothing for a stream not
    /// compressed, which every build reads.
    #[must_use]
    pub const fn feature(self) -> Option<&'static str> {
        match self {
            Self::Plain => None,
            Self::Gzip | Self::Zlib | Self::Deflate => Some("deflate"),
            Self::Xz | Self::Lzma | Self::RawLzma | Self::RawLzma2 => Some("xz"),
            Self::Zstd => Some("zstd"),
            Self::Bzip2 => Some("bzip2"),
            Self::Brotli => Some("brotli"),
            Self::Lzw => Some("lzw"),
        }
    }

    /// The memory the format takes whatever the stream says: below it, no
    /// stream of the format decodes. For deflate's framings and bzip2 it is
    /// the most too, which no stream raises, so that a container that
    /// shares memory among its coders -- 7z's folder -- counts theirs by
    /// it; the others name theirs. LZW's depends on its parameters, and is
    /// held where it begins.
    #[must_use]
    pub const fn least_memory(self) -> u64 {
        match self {
            Self::Plain
            | Self::Xz
            | Self::Lzma
            | Self::RawLzma
            | Self::RawLzma2
            | Self::Brotli
            | Self::Lzw => 0,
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
            Self::Brotli => "Brotli",
            Self::Lzw => "LZW",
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
    /// context come on top --, every frame refused at its header for the
    /// window it names, however it is read: a frame of one segment names
    /// its content size as its window (RFC 8878, 3.1.1.1.2); for Brotli,
    /// every allocation of its decoder, counted as it takes it; for LZW, its
    /// table. Deflate's framings, bzip2 and Zstandard have a least the
    /// format always takes -- a window of 32 KiB and the inflater's state,
    /// blocks of at most 900 kB, a window of 1 KiB -- and refuse a bound
    /// below it before they read a byte.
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
    /// The stream is not one of its format: its library refuses it, or for
    /// Zstandard the crate's reading of its frames.
    #[error("the {encoding} stream does not decode")]
    Damaged {
        /// How it is compressed.
        encoding: Encoding,
        /// What the library, or the reading of the frames, said.
        #[source]
        why: Arc<io::Error>,
    },
    /// Bytes follow the end of a stream that ends by itself, read whole.
    #[error("the {encoding} stream is followed by bytes that are none of it")]
    Trailing {
        /// How it is compressed.
        encoding: Encoding,
    },
    /// The stream is in a format of its kind from before the format's
    /// standard, which is not read: a Zstandard frame of versions 0.1 to
    /// 0.7, from before RFC 8878.
    #[error("the {encoding} stream is in a format older than its standard")]
    Predating {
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
    /// The stream's format is one this build of the crate does not decode:
    /// its feature is off.
    #[error(
        "the {encoding} stream is not decoded by this build: atomos-archive-decoder's feature `{feature}` is off"
    )]
    Unbuilt {
        /// How it is compressed.
        encoding: Encoding,
        /// The feature that decodes it.
        feature: &'static str,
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
/// [`io::ErrorKind::Unsupported`] for a format this build does not decode,
/// [`io::ErrorKind::InvalidData`] for anything the stream did.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::Unread { why, .. } => why.kind(),
            Error::Allocation { .. } => io::ErrorKind::OutOfMemory,
            Error::Unbuilt { .. } => io::ErrorKind::Unsupported,
            Error::Expanded { .. }
            | Error::Memory { .. }
            | Error::Damaged { .. }
            | Error::Trailing { .. }
            | Error::Predating { .. } => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// A format a [`Decoder`] reads: atomos-archive-methods' types -- [`Plain`];
/// `Gzip`, `Zlib` and `Deflate` with the feature `deflate`; `Xz` and `Lzma`
/// with `xz`; `Zstd` with `zstd`; `Bzip2` with `bzip2`; `Brotli` with
/// `brotli` -- each read whatever level or settings it was written with;
/// the readings no encoder writes, `DeflateZeroDictionary` with `deflate`,
/// `Raw` with `xz` and `Lzw` with `lzw`; and an [`Encoding`], the format of a stream known
/// only when it runs. Each type is its library's alone: a program that
/// names one links that library, and no other.
pub trait Format: Copy + library::Begin {}

/// Raw deflate (RFC 1951) whose references before the stream's start read
/// a window of zeros, by zlib with deflate's whole window of zeros as its
/// preset dictionary: the lenient reading of the PDF engine alone, whose
/// documents' writers make such references and whose readers -- pdf.js,
/// MuPDF, Poppler -- read them as zeros. A stream without such references
/// decodes to what [`Deflate`] decodes it to; one with them, which
/// [`Deflate`] refuses, decodes. A reading, not a method: no encoder writes
/// it, so that it is the decoder's own type.
#[cfg(feature = "deflate")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeflateZeroDictionary;

/// A raw chain of liblzma's filters, by liblzma's raw decoder: an LZMA or
/// LZMA2 stream with no header of its own -- its properties are the
/// container's, as a 7z folder's coders state them -- and up to
/// [`Raw::MOST_FILTERS`] filters over what it decodes to, Delta and the
/// branch converters of machine code, in the order of liblzma's chain:
/// the filter whose output is the chain's first. A reading, not a method:
/// no encoder writes it, so that it is the decoder's own type.
///
/// The memory the stream names is its dictionary, as LZMA's five bytes of
/// properties or LZMA2's one byte state it; where the container says the
/// size the coder decodes to and it is smaller, the dictionary is cut to
/// it, at least liblzma's least of 4 KiB. That decodes alike: a match
/// reaches back no further than the bytes decoded before it, and liblzma
/// refuses one that does whatever the dictionary, so a small entry of an
/// archive written with a dictionary of gibibytes decodes in the room it
/// needs. Held to [`Bounds::memory_bytes`] as Zstandard's window is, before
/// liblzma is asked for any: the decoder's own state comes on top.
#[cfg(feature = "xz")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raw {
    /// The filters, the chain's output first; as many as the chain has.
    filters: [Option<Filter>; FILTERS],
    /// The coder beneath them.
    coder: Coder,
    /// The size the coder decodes to, where the container says it.
    size: Option<u64>,
}

/// The most filters a [`Raw`] chain has over its coder.
#[cfg(feature = "xz")]
const FILTERS: usize = 3;

/// The coder at the bottom of a [`Raw`] chain, with its properties as a
/// 7z coder's properties state them.
#[cfg(feature = "xz")]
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
#[cfg(feature = "xz")]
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
#[cfg(feature = "xz")]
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

#[cfg(feature = "xz")]
impl Raw {
    /// The most filters a chain has over its coder: liblzma's chain holds
    /// four.
    pub const MOST_FILTERS: usize = FILTERS;

    /// LZMA alone, with the properties of liblzma's preset 6 -- literal
    /// context bits 3, literal position bits 0, position bits 2, a
    /// dictionary of 8 MiB -- ended by its marker: [`Encoding::RawLzma`]
    /// as an encoding alone.
    pub const LZMA: Self = Self {
        filters: [None; FILTERS],
        coder: Coder::Lzma([LCLPPB, 0, 0, 0x80, 0]),
        size: None,
    };

    /// LZMA2 alone, with the dictionary of liblzma's preset 6, 8 MiB:
    /// [`Encoding::RawLzma2`] as an encoding alone.
    pub const LZMA2: Self = Self {
        filters: [None; FILTERS],
        coder: Coder::Lzma2(22),
        size: None,
    };

    /// The chain of `filters`, the one whose output is the chain's first,
    /// over `coder`, which decodes to `size` bytes where the container says
    /// so; nothing for more than [`Self::MOST_FILTERS`] filters.
    #[must_use]
    pub fn new(filters: &[Filter], coder: Coder, size: Option<u64>) -> Option<Self> {
        if filters.len() > FILTERS {
            return None;
        }
        let mut held = [None; FILTERS];
        for (slot, filter) in held.iter_mut().zip(filters) {
            *slot = Some(*filter);
        }
        Some(Self {
            filters: held,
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

/// LZMA's byte of literal context bits 3, literal position bits 0 and
/// position bits 2, liblzma's presets' own: (2 * 5 + 0) * 9 + 3.
#[cfg(feature = "xz")]
const LCLPPB: u8 = 93;

/// liblzma's least dictionary, `LZMA_DICT_SIZE_MIN`: 4 KiB, which it takes
/// for any smaller one.
#[cfg(feature = "xz")]
const LEAST_DICTIONARY: u64 = 4 << 10;

/// The dictionary LZMA2's byte of properties states: 2 or 3 times a power
/// of two from 4 KiB, and 4 GiB less a byte at 40; nothing past 40.
#[cfg(feature = "xz")]
fn lzma2_dictionary(byte: u8) -> Option<u64> {
    match byte {
        40 => Some(u64::from(u32::MAX)),
        0..40 => Some((2 | u64::from(byte & 1)) << (byte / 2 + 11)),
        _ => None,
    }
}

/// Brotli's decoder's most memory for a stream that begins with `head`, in
/// bytes: the window its first byte names (RFC 7932 section 9.1), with the
/// ring buffer's growth to it, and the most its prefix codes and context
/// maps take. A caller that holds an account of memory reserves this much
/// before it decodes, and gives it as [`Bounds::memory_bytes`], so that the
/// decoder is held to what it drew.
#[cfg(feature = "brotli")]
#[must_use]
pub const fn brotli_memory(head: &[u8]) -> u64 {
    brotli::memory(head)
}

impl Format for Encoding {}
impl Format for Plain {}
#[cfg(feature = "deflate")]
impl Format for Gzip {}
#[cfg(feature = "deflate")]
impl Format for Zlib {}
#[cfg(feature = "deflate")]
impl Format for Deflate {}
#[cfg(feature = "deflate")]
impl Format for DeflateZeroDictionary {}
#[cfg(feature = "xz")]
impl Format for Xz {}
#[cfg(feature = "xz")]
impl Format for Lzma {}
#[cfg(feature = "xz")]
impl Format for Raw {}
#[cfg(feature = "zstd")]
impl Format for Zstd {}
#[cfg(feature = "bzip2")]
impl Format for Bzip2 {}
#[cfg(feature = "brotli")]
impl Format for Brotli {}
#[cfg(feature = "lzw")]
impl Format for Lzw {}

/// What `error`, a library's own, says of a stream of `encoding` held to
/// `bounds`, where the library said `want` of memory: the refusal the
/// crate's own reading of the stream said, where it said one; a limit of
/// memory it met; memory it could not take; otherwise a stream it refuses.
fn refusal(encoding: Encoding, bounds: Bounds, want: Option<Want>, error: io::Error) -> Error {
    if let Some(said) = Error::of(&error) {
        return said.clone();
    }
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
    /// The stream `input`, compressed in the format `format`, to be decoded
    /// within `bounds`. A decoder that cannot begin -- a bound of memory
    /// below what every stream of the format takes, a library that could
    /// not take the memory to begin, a format this build does not decode --
    /// refuses at its first read, as a stream refused at its first byte.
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

    /// How many bytes of its input a stream that ends by itself -- zlib,
    /// raw deflate -- has taken, to its end once it was read to it: for a
    /// reader of a format that frames the stream among other bytes, whose
    /// decoder reads its input ahead of what the stream takes (a Git pack's
    /// object, its trailer after it). None for a format read to its input's
    /// end, and once the stream was refused.
    #[must_use]
    pub fn consumed(&self) -> Option<u64> {
        self.state
            .as_ref()
            .ok()
            .and_then(|library| library.consumed())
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
/// deflate, lzma or Brotli stream, which ends by itself, ends before
/// `input` does.
/// The formats of several members read every member to `input`'s end, and
/// refuse what is none.
pub fn decode<F: Format>(format: F, input: &[u8], bounds: Bounds) -> Result<Vec<u8>, Error> {
    let encoding = format.encoding();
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
        return Err(Error::Trailing { encoding });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
