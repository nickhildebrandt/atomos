// SPDX-License-Identifier: Apache-2.0

//! The archive formats atomos reads and writes itself ([decision
//! 0135](../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)): tar
//! and ZIP, and the `ar` around a Debian package and a static library, for
//! every crate that meets one -- a container image's
//! layers and a Debian package's `data.tar` (`atomos-oci`,
//! `atomos-engine`), the packages atomos builds (`atomos-modules`), OSV's
//! `all.zip` (`atomos-scan`) and the Archive Manager of the atomos Desktop;
//! and the `ar` a Debian package and a static library are
//! (`atomos-engine`).
//!
//! - [`ar`]: the `ar` archive, read from memory in the dialect its caller
//!   names ([`ar::Dialect`]): the common format dpkg-deb and GNU `ar`
//!   write, no long-name extension of GNU's or BSD's among it -- `deb(5)`'s
//!   container -- or a static library as GNU `ar` writes one, its tables
//!   members of their own names, for the toolchain's leak check; read
//!   alone, as the packages atomos builds are written by their own writer
//!   (`atomos-modules`), which leaves with them.
//! - [`tar`]: POSIX.1-2001's ustar and pax interchange formats and GNU's
//!   extensions -- long names and links, base-256 numbers, sparse files in
//!   GNU's old form and pax's 0.0, 0.1 and 1.0 -- read as a stream, one
//!   member at a time; and written as ustar, with a pax header before a
//!   member only where ustar cannot hold what it is.
//! - [`zip`]: PKWARE's APPNOTE 6.3.10 -- stored and deflated entries,
//!   ZIP64, data descriptors, names in UTF-8 or IBM code page 437 --
//!   read from its central directory, every entry's local header held to
//!   it; and written deflated, in ZIP64 where a size or an offset needs it.
//! - [`limits`]: the one set of bounds both streaming readers are held to:
//!   entries, a name's length, metadata read into memory, what an archive
//!   may expand to, and how far one entry may expand per byte it stores.
//!   The `ar` reader copies and expands nothing, and holds none of them.
//!
//! A reader believes no byte it has not checked: a header's checksum, a
//! number's digits, a record's length, a local header against its central
//! directory, the bytes of every entry apart from every other's, and data
//! against its size and CRC-32. Each refusal is an error variant of its
//! own that names what was wrong. A writer writes nothing that depends on
//! the clock, the machine or the order of a directory's listing: the same
//! entries are the same bytes.
//!
//! Compression around an archive -- gzip, xz, zstd around a tar -- is the
//! caller's: these are containers. Inside a ZIP, deflate is Debian's zlib
//! through `flate2`, and the CRC-32 the one of `atomos-crc` (decision
//! 0234); another method's bytes are handed over raw, with the check of
//! their size and CRC-32 for the caller's decoder.
//! Encrypted ZIP entries are recognised and refused by name: reading them
//! waits for the sandboxed archive reader and the cryptography's
//! format-interoperability exception (roadmap M12.29).

#![forbid(unsafe_code)]

pub mod ar;
pub mod limits;
pub mod tar;
pub mod zip;
