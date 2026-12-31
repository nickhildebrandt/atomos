// SPDX-License-Identifier: Apache-2.0

//! zlib's binding (decision 0422): deflate's three framings -- zlib's (RFC
//! 1950), gzip's (RFC 1952) and the raw stream (RFC 1951) -- inflated and
//! deflated by the shared `libz.so.1`, and its `crc32()`. The references
//! below are zlib's manual, its header `zlib.h` of release 1.3.1, which the
//! declarations are generated from; on an image the library is zlib-rs's C
//! interface, built to the same header (decision 0300's plan of
//! 2026-12-24, form A: one zlib, the shared one, for the C programs and
//! atomos's own).
//!
//! The binding is shaped like the library: a stream is an [`Inflate`] or a
//! [`Deflate`], each call hands it a piece of input and room for output
//! and answers what it took and wrote ([`Step`]), as `inflate()` and
//! `deflate()` do. What atomos makes of it -- a stream held to a bound of
//! what it expands to, gzip's members one after another, a writer -- is
//! `atomos-archive-decoder`'s and `atomos-archive-encoder`'s, the binding's
//! two dependents.
//!
//! Every block zlib allocates for a stream is taken through the stream's
//! own account, its `zalloc` and `zfree` (zlib.h, "zalloc"): an inflater is
//! made with a bound of what its allocations may hold at once, and an
//! allocation past it is refused, at the byte past, as [`Error::Bounded`]
//! -- not as the memory the machine has not, [`Error::Unallocated`].
//!
//! ```
//! use atomos_zlib::{Deflate, Framing, Inflate};
//!
//! let mut deflate = Deflate::new(Framing::Zlib, 6).expect("a deflater");
//! let mut stream = vec![0_u8; 64];
//! let step = deflate.deflate(b"hello, zlib", &mut stream, true);
//! assert_eq!(step.ended, Ok(true));
//! stream.truncate(step.written);
//!
//! let mut inflate = Inflate::new(Framing::Zlib, 1 << 20).expect("an inflater");
//! let mut out = [0_u8; 64];
//! let step = inflate.inflate(&stream, &mut out);
//! assert_eq!((step.ended, &out[..step.written]), (Ok(true), &b"hello, zlib"[..]));
//! ```

#![deny(unsafe_code)]

mod raw;

use std::ffi::c_int;

use atomos_foreign::Failure;

/// How a deflate stream is framed: the window bits its stream is made
/// with (zlib.h, `inflateInit2` and `deflateInit2`), always deflate's
/// largest window, 32 KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// zlib's (RFC 1950): a header of two bytes, and an Adler-32 after.
    Zlib,
    /// gzip's (RFC 1952), one member, inflated alone: its header and its
    /// CRC-32 and length after, each checked by zlib. Deflated, it is no
    /// framing of zlib's: a gzip member is written as a raw stream between
    /// a header and a trailer of its writer's, its CRC-32 by [`crc32`].
    Gzip,
    /// The raw stream (RFC 1951), framed by its container: ZIP's method 8.
    Raw,
}

impl Framing {
    /// The window bits that say it: 15, 15 with 16 for gzip, -15 for none.
    fn window_bits(self) -> c_int {
        match self {
            Self::Zlib => 15,
            Self::Gzip => 15 + 16,
            Self::Raw => -15,
        }
    }
}

/// Why zlib could not make a stream, or a stream cannot go on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The stream asked for more memory than its bound: an allocation past
    /// it was refused.
    #[error("zlib asked for more than the {limit} bytes of memory its stream may hold")]
    Bounded {
        /// The bound.
        limit: u64,
    },
    /// zlib could not take the memory it asked for, within its bound.
    #[error("zlib could not take the memory it asked for")]
    Unallocated(#[source] Failure),
    /// The stream is not one of its framing, or is broken.
    #[error("the stream is not one zlib inflates")]
    Data(#[source] Failure),
    /// zlib refused the call: a level or a framing it does not have, or a
    /// stream in no state to take it.
    #[error("zlib refused the call")]
    Refused(#[source] Failure),
    /// The library is older than the series the binding is generated from.
    #[error("zlib {found} is older than {needed}, the series atomos-zlib is generated from")]
    Older {
        /// Its version, as `zlibVersion()` says it.
        found: String,
        /// The series it is held to.
        needed: &'static str,
    },
}

/// What one call made of a stream's input and output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The bytes of the input the call took.
    pub read: usize,
    /// The bytes of the output it wrote.
    pub written: usize,
    /// Whether the stream ended with them, or why it cannot go on: what
    /// zlib wrote before it found a stream broken is in the output all the
    /// same, counted by [`Step::written`].
    pub ended: Result<bool, Error>,
}

/// zlib's inflater of one stream: `inflate()` over the pieces it is handed
/// (zlib.h, "inflate").
#[derive(Debug)]
pub struct Inflate {
    /// The library's stream.
    raw: raw::Inflating,
}

impl Inflate {
    /// `inflateInit2()`: an inflater of `framing`, whose allocations may
    /// hold `limit` bytes at once.
    ///
    /// # Errors
    ///
    /// [`Error::Bounded`] where `limit` is below what zlib takes to begin;
    /// [`Error::Unallocated`] where the machine has not the memory;
    /// [`Error::Older`] for a library older than zlib 1.3.
    #[doc(alias = "inflateInit2_")]
    pub fn new(framing: Framing, limit: u64) -> Result<Self, Error> {
        Ok(Self {
            raw: raw::Inflating::new(framing.window_bits(), limit)?,
        })
    }

    /// `inflateSetDictionary()`: `dictionary` as the window a raw stream's
    /// first references read, set before its first byte.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the stream is in no state to take it.
    #[doc(alias = "inflateSetDictionary")]
    pub fn set_dictionary(&mut self, dictionary: &[u8]) -> Result<(), Error> {
        self.raw.set_dictionary(dictionary)
    }

    /// `inflate()` with `Z_NO_FLUSH`: as much of `input` as inflates into
    /// `output`, and whether the stream ended. A call that took and wrote
    /// nothing, and did not end, could make no progress: its input was
    /// spent, or its output had no room.
    pub fn inflate(&mut self, input: &[u8], output: &mut [u8]) -> Step {
        let made = self.raw.inflate(input, output);
        let (read, written) = (made.read, made.written);
        Step {
            read,
            written,
            ended: self.raw.said("inflate", made),
        }
    }

    /// `inflateReset()`: the stream begun again for the next member, its
    /// framing and its window's memory kept.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the stream is in no state to take it.
    #[doc(alias = "inflateReset")]
    pub fn reset(&mut self) -> Result<(), Error> {
        self.raw.reset()
    }
}

/// zlib's deflater of one stream: `deflate()` over the pieces it is handed
/// (zlib.h, "deflate"), at zlib's default memory level and strategy.
#[derive(Debug)]
pub struct Deflate {
    /// The library's stream.
    raw: raw::Deflating,
}

impl Deflate {
    /// `deflateInit2()`: a deflater of `framing` at `level`, 0 to 9; gzip's
    /// framing is the raw stream, which its writer frames.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a level zlib does not have; [`Error::Older`]
    /// for a library older than zlib 1.3.
    #[doc(alias = "deflateInit2_")]
    pub fn new(framing: Framing, level: u32) -> Result<Self, Error> {
        let window_bits = match framing {
            Framing::Gzip => Framing::Raw.window_bits(),
            Framing::Zlib | Framing::Raw => framing.window_bits(),
        };
        let level = c_int::try_from(level).unwrap_or(c_int::MAX);
        Ok(Self {
            raw: raw::Deflating::new(level, window_bits)?,
        })
    }

    /// `deflate()`: as much of `input` as compresses into `output`, with
    /// `Z_FINISH` where `finish` -- the stream's end, handed all its input
    /// and called until it ends -- and `Z_NO_FLUSH` else.
    pub fn deflate(&mut self, input: &[u8], output: &mut [u8], finish: bool) -> Step {
        let made = self.raw.deflate(input, output, finish);
        let (read, written) = (made.read, made.written);
        Step {
            read,
            written,
            ended: self.raw.said("deflate", made),
        }
    }
}

/// zlib's `crc32()` of `bytes`, carried on from `crc`, the CRC-32 of the
/// bytes before them (0 for none): gzip's check (RFC 1952 section 8).
#[must_use]
pub fn crc32(crc: u32, bytes: &[u8]) -> u32 {
    raw::crc32(crc, bytes)
}

#[cfg(test)]
mod tests;
