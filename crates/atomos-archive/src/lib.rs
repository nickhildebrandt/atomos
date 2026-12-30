// SPDX-License-Identifier: Apache-2.0

//! The archive formats atomos writes itself ([decision
//! 0135](../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)): tar
//! and ZIP, and what a reader and a writer of either share. Reading is
//! `atomos-archive-read`'s, a crate of its own, so that a crate that
//! writes archives and must decode none -- the Archive Manager's engine
//! (decision 0114) -- depends on this one alone and cannot name a reader.
//!
//! - [`name`]: a member's name, checked once where it is read -- no `..`,
//!   no absolute name, no zero byte, within its bounds -- for every reader
//!   and extractor of either format (decision 0135 §7 as amended
//!   2026-12-27).
//! - [`tar`]: written as POSIX.1-2024's ustar, with a pax header before a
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
//! `atomos-checksum`'s.
//!
//! A member's name read as a release's archive holds it, below its one top
//! directory, and one that climbs out refused:
//!
//! ```
//! use atomos_archive::name::{Bounds, Form, Name, Refusal};
//!
//! let mut top = None;
//! let read = |raw: &[u8], top: &mut Option<Name>| Name::read_below_top(raw, top);
//! assert_eq!(read(b"glibc-2.44/", &mut top)?, Name::root());
//! assert_eq!(read(b"glibc-2.44/elf/rtld.c", &mut top)?.to_string(), "elf/rtld.c");
//! assert_eq!(read(b"glibc-2.44/../etc/passwd", &mut top), Err(Refusal::Parent));
//! assert_eq!(read(b"/etc/passwd", &mut top), Err(Refusal::Absolute));
//! assert_eq!(read(b"other/x", &mut top), Err(Refusal::Outside));
//! // A name read as an extractor reads it, its leading `/` dropped.
//! let layer = Name::read(b"/usr/bin/sh", Form::Normalised, Bounds::default())?;
//! assert_eq!(layer.to_string(), "usr/bin/sh");
//! # Ok::<(), Refusal>(())
//! ```

#![forbid(unsafe_code)]

pub mod name;
pub mod tar;
pub mod zip;
