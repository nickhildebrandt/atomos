// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's engine, without a screen: the archive formats of
//! GNOME's File Roller 44.8 (`src/fr-init.c`'s table,
//! `src/fr-archive-libarchive.c`'s work), the listing a window shows
//! (`src/fr-window.c`'s folder and flat views), extraction that never
//! writes outside its destination, and archives written.
//!
//! Upstream hands most formats to libarchive in its own process and the
//! rest to some twenty command-line programs it starts. This engine parses
//! no archive in its process (decision 0114 as amended 2026-12-20): each
//! open archive is read by a confined helper of its own,
//! `atomos-archive-reader` (decision 0139), which answers in the messages
//! of [`protocol`], and the engine checks every name, size and link it
//! answers again ([`reading`]). What the engine writes it encodes itself
//! ([`codec`], [`writing`]): tar and ZIP by atomos's own writers (decision
//! 0135), every compression by Debian's zlib, libbz2, liblzma or libzstd
//! (decision 0114) -- compressing its own data is no parsing of what it
//! must not trust. The compressions it reaches through
//! `atomos-archive-encoder` alone, an encoder of that crate's own, and on no
//! compression's crate, so that no compression's decoder is a name it can
//! reach; a ZIP entry it copies as it is stored by a record of the writer's
//! with no read methods (`atomos_archive::zip::Stored`). The formats'
//! readers are `atomos-archive-read`'s, a crate this engine may not depend
//! on (an edge refused beside the domain table, C-CRATES-8), so that no
//! reader of an archive is a name it can reach either: it depends on
//! `atomos-archive`, the writers and what a reader and a writer share,
//! alone. Every entry's name is `atomos_archive::name`'s one checked name,
//! which every extractor of atomos holds (decision 0135 §7 as amended
//! 2026-12-27).
//!
//! Every operation is bounded and can be stopped: a [`control::Control`]
//! carries the cancel flag the program pulls and the progress it shows, and
//! [`control::Limits`] bound what an archive may make the engine hold. The
//! engine translates nothing and touches no widget: its outcomes are typed,
//! and the program words them (the rulebook, R4.1).
//!
//! What the program is started with -- the archives to open, or a batch
//! that adds or extracts -- is declared by its [`command_line`]'s tree.

#![forbid(unsafe_code)]

pub mod codec;
pub mod command_line;
pub mod control;
pub mod destination;
pub mod entry;
pub mod error;
pub mod extraction;
pub mod format;
pub mod listing;
pub mod naming;
pub mod protocol;
pub mod reading;
pub mod register;
pub mod sources;
pub mod time;
pub mod writing;
