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
//! Deflate, ZIP's method 8, is written by `atomos-archive-encoder`, the one
//! encoder, which decodes nothing; the CRC-32 every entry is written with is
//! `atomos-crc`'s.

#![forbid(unsafe_code)]

pub mod tar;
pub mod zip;
