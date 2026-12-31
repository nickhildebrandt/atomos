// SPDX-License-Identifier: Apache-2.0

//! libbzip2's binding (decision 0422): bzip2 streams decompressed and
//! compressed by the shared `libbz2.so.1.0`, through its low-level
//! interface. The references below are libbzip2's manual and its header
//! `bzlib.h` of release 1.0.8, which the declarations are generated from;
//! on an image the library is libbz2-rs's C interface, built to the same
//! header (decision 0300's plan of 2026-12-24, form A: one libbz2, the
//! shared one, for the C programs and atomos's own).
//!
//! The binding is shaped like the library: a stream is a [`Decompress`] or
//! a [`Compress`], each call hands it a piece of input and room for output
//! and answers what it took and wrote ([`Step`]), as `BZ2_bzDecompress()`
//! and `BZ2_bzCompress()` do. What atomos makes of it -- a stream held to a
//! bound of what it expands to, a file's streams one after another, a
//! writer -- is `atomos-archive-decoder`'s and `atomos-archive-encoder`'s,
//! the binding's two dependents.
//!
//! Every block libbzip2 allocates for a stream is taken through the
//! stream's own account, its `bzalloc` and `bzfree`: a decompressor is
//! made with a bound of what its allocations may hold at once -- 100 kB
//! of state and four bytes for each byte of the block size a stream names
//! (the manual, "Memory management") -- and an allocation past it is
//! refused, at the byte past, as [`Error::Bounded`], not as the memory the
//! machine has not, [`Error::Unallocated`].
//!
//! ```
//! use atomos_bzip2::{Compress, Decompress};
//!
//! let mut compress = Compress::new(9).expect("a compressor");
//! let mut stream = vec![0_u8; 128];
//! let step = compress.compress(b"hello, bzip2", &mut stream, true);
//! assert_eq!(step.ended, Ok(true));
//! stream.truncate(step.written);
//!
//! let mut decompress = Decompress::new(4 << 20).expect("a decompressor");
//! let mut out = [0_u8; 64];
//! let step = decompress.decompress(&stream, &mut out);
//! assert_eq!((step.ended, &out[..step.written]), (Ok(true), &b"hello, bzip2"[..]));
//! ```

#![deny(unsafe_code)]

mod raw;

use std::ffi::c_int;

use atomos_foreign::Failure;

/// Why libbzip2 could not make a stream, or a stream cannot go on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The stream asked for more memory than its bound: an allocation past
    /// it was refused.
    #[error("libbzip2 asked for more than the {limit} bytes of memory its stream may hold")]
    Bounded {
        /// The bound.
        limit: u64,
    },
    /// libbzip2 could not take the memory it asked for, within its bound.
    #[error("libbzip2 could not take the memory it asked for")]
    Unallocated(#[source] Failure),
    /// The stream is not a bzip2 stream, or is broken.
    #[error("the stream is not one libbzip2 decompresses")]
    Data(#[source] Failure),
    /// libbzip2 refused the call: a block size it does not have, or a
    /// stream in no state to take it.
    #[error("libbzip2 refused the call")]
    Refused(#[source] Failure),
    /// The library is older than the series the binding is generated from.
    #[error("libbzip2 {found} is older than {needed}, the series atomos-bzip2 is generated from")]
    Older {
        /// Its version, as `BZ2_bzlibVersion()` says it.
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
    /// libbzip2 wrote before it found a stream broken is in the output all
    /// the same, counted by [`Step::written`].
    pub ended: Result<bool, Error>,
}

/// libbzip2's decompressor of one stream: `BZ2_bzDecompress()` over the
/// pieces it is handed (the manual, 3.3.5).
#[derive(Debug)]
pub struct Decompress {
    /// The library's stream.
    raw: raw::Decompressing,
}

impl Decompress {
    /// `BZ2_bzDecompressInit()`: a decompressor, whose allocations may hold
    /// `limit` bytes at once.
    ///
    /// # Errors
    ///
    /// [`Error::Bounded`] where `limit` is below what libbzip2 takes to
    /// begin; [`Error::Unallocated`] where the machine has not the memory;
    /// [`Error::Older`] for a library older than libbzip2 1.0.
    #[doc(alias = "BZ2_bzDecompressInit")]
    pub fn new(limit: u64) -> Result<Self, Error> {
        Ok(Self {
            raw: raw::Decompressing::new(limit)?,
        })
    }

    /// `BZ2_bzDecompress()`: as much of `input` as decompresses into
    /// `output`, and whether the stream ended. A call that took and wrote
    /// nothing, and did not end, could make no progress: its input was
    /// spent, or its output had no room.
    #[doc(alias = "BZ2_bzDecompress")]
    pub fn decompress(&mut self, input: &[u8], output: &mut [u8]) -> Step {
        let made = self.raw.decompress(input, output);
        Step {
            read: made.read,
            written: made.written,
            ended: self.raw.said(&made),
        }
    }
}

/// libbzip2's compressor of one stream: `BZ2_bzCompress()` over the pieces
/// it is handed (the manual, 3.3.2), at its default work factor.
#[derive(Debug)]
pub struct Compress {
    /// The library's stream.
    raw: raw::Compressing,
}

impl Compress {
    /// `BZ2_bzCompressInit()`: a compressor of blocks of `level` times 100
    /// kB, 1 to 9.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a block size libbzip2 does not have;
    /// [`Error::Older`] for a library older than libbzip2 1.0.
    #[doc(alias = "BZ2_bzCompressInit")]
    pub fn new(level: u32) -> Result<Self, Error> {
        Ok(Self {
            raw: raw::Compressing::new(c_int::try_from(level).unwrap_or(c_int::MAX))?,
        })
    }

    /// `BZ2_bzCompress()`: as much of `input` as compresses into `output`,
    /// with `BZ_FINISH` where `finish` -- the stream's end, handed all its
    /// input and called until it ends -- and `BZ_RUN` else. A call over no
    /// input without `finish` takes and writes nothing. libbzip2 holds the
    /// count of input the first call with `finish` is handed, and refuses a
    /// later one handed other than what is left of it (`BZ_SEQUENCE_ERROR`,
    /// [`Error::Refused`]): the rest a stream ends with is under 4 GiB, and
    /// each call with `finish` hands what the call before left.
    #[doc(alias = "BZ2_bzCompress")]
    pub fn compress(&mut self, input: &[u8], output: &mut [u8], finish: bool) -> Step {
        let made = self.raw.compress(input, output, finish);
        Step {
            read: made.read,
            written: made.written,
            ended: self.raw.said(&made),
        }
    }
}

#[cfg(test)]
mod tests;
