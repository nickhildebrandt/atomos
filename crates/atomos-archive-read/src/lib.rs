// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The archive formats atomos reads itself ([decision
//! 0135](../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)): tar
//! and ZIP, RAR and 7z, and the `ar` around a Debian package and a static
//! library, for every crate that reads one -- a container image's layers
//! and a Debian package's `data.tar` (`atomos-oci`, `atomos-engine`), OSV's
//! `all.zip` (`atomos-scan`) and the Archive Manager's confined reader
//! (`atomos-archive-reader`). Writing, and what a reader and a writer
//! share, is `atomos-archive`'s: a crate of its own, so that one that
//! writes archives and must decode none -- the Archive Manager's engine
//! (decision 0114) -- depends on that one alone and cannot name these
//! readers.
//!
//! - [`tar`]: POSIX.1-2024's ustar and pax interchange formats and GNU's
//!   extensions -- long names and links, base-256 numbers, sparse files in
//!   GNU's old form and pax's 0.0, 0.1 and 1.0 -- read as a stream, one
//!   member at a time.
//! - [`zip`]: PKWARE's APPNOTE 6.3.10 -- stored and deflated entries,
//!   ZIP64, data descriptors, names in UTF-8 or IBM code page 437 --
//!   read from its central directory, every entry's local header held to
//!   it.
//! - [`ar`]: the `ar` archive, read from memory in the dialect its caller
//!   names ([`ar::Dialect`]): the common format dpkg-deb and GNU `ar`
//!   write, no long-name extension of GNU's or BSD's among it -- `deb(5)`'s
//!   container -- or a static library as GNU `ar` writes one, its tables
//!   members of their own names, for the toolchain's leak check.
//! - [`rar`]: RAR 1.5 to 4.x and RAR 5, read and never written -- stored,
//!   LZSS and PPMd data, their filters, solid streams and sets of volumes
//!   -- adopted from rar-reader, a port of libarchive's RAR readers
//!   (decision 0339).
//! - [`sevenz`]: 7z, read and not written here -- its container atomos's
//!   own, every folder decoded once in the archive's order, its coders
//!   the one implementation of each: LZMA, LZMA2, the branch converters and
//!   Delta by liblzma's raw chain, Deflate, bzip2 and Zstandard by their
//!   libraries, all through `atomos-archive-decoder`, PPMd by the model
//!   RAR shares, and BCJ2 ported from the public-domain LZMA SDK (roadmap
//!   M12.29).
//! - [`limits`]: the one set of bounds every streaming reader is held to:
//!   entries, a name's length, metadata read into memory, what an archive
//!   may expand to, how far one entry may expand per byte it stores, a
//!   decoder's memory and a set's volumes. The `ar` reader copies and
//!   expands nothing, and holds none of them.
//!
//! A reader believes no byte it has not checked: a header's checksum, a
//! number's digits, a record's length, a local header against its central
//! directory, the bytes of every entry apart from every other's, and data
//! against its size and CRC-32. Each refusal is an error variant of its
//! own that names what was wrong.
//!
//! Compression around an archive -- gzip, xz, zstd around a tar -- is
//! decoded by `atomos-archive-decoder`, the one bounded decoder of every
//! compressed stream, before its tar reaches a reader here: these are
//! containers. Inside a ZIP, deflate is that decoder's, held to the size the
//! directory names; another method's bytes are handed over raw, with the
//! check of their size and CRC-32 for the caller's decoder.
//! Encrypted ZIP entries are recognised and refused by name: reading them
//! waits for the sandboxed archive reader and the cryptography's
//! format-interoperability exception (roadmap M12.29).

#![forbid(unsafe_code)]

pub mod ar;
mod code_page;
pub mod limits;
mod ppmd;
pub mod rar;
pub mod sevenz;
pub mod tar;
pub mod zip;
