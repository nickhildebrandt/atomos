// SPDX-License-Identifier: Apache-2.0

//! The archive formats atomos writes itself ([decision
//! 0135](../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)): tar
//! and ZIP, and what a reader and a writer of either share. Reading is
//! `atomos-archive-read`'s, a crate of its own, so that a crate that
//! writes archives and must decode none -- the Archive Manager's engine
//! (decision 0114) -- depends on this one alone and cannot name a reader.
//!
//! - [`tar`]: written as POSIX.1-2001's ustar, with a pax header before a
//!   member only where ustar cannot hold what it is; the kinds of member
//!   and the header's layout.
//! - [`zip`]: PKWARE's APPNOTE 6.3.10, written deflated or stored, in
//!   ZIP64 where a size or an offset needs it, and an entry of another
//!   archive copied as it is stored; an entry's method, encryption,
//!   system, kind and time, and the format's numbers.
//!
//! A writer writes nothing that depends on the clock, the machine or the
//! order of a directory's listing: the same entries are the same bytes.
//! Deflate, ZIP's method 8, is Debian's zlib through `flate2`, its encoder
//! alone; the CRC-32 every entry is written with is `atomos-crc`'s.

#![forbid(unsafe_code)]

pub mod tar;
pub mod zip;

/// The most bytes a name or a link's target may have: Linux's `PATH_MAX`,
/// which no path the kernel takes exceeds. It is the one bound of both
/// sides -- every writer here refuses a name, or a link's target it
/// writes, longer than it, by its format's own error and before a byte of
/// the member or entry is written, and it is the bound
/// `atomos-archive-read`'s readers take by default -- so that what atomos
/// writes, atomos reads.
pub const NAME_BYTES: usize = 4096;
