// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's engine, without a screen: the archive formats of
//! GNOME's File Roller 44.8 that atomos reads and writes in its own process
//! (`src/fr-init.c`'s table, `src/fr-archive-libarchive.c`'s work), the
//! listing a window shows (`src/fr-window.c`'s folder and flat views), and
//! extraction that never writes outside its destination.
//!
//! Upstream hands most formats to libarchive and the rest to some twenty
//! command-line programs it starts. This engine starts nothing (the
//! desktop's rulebook, R22.16): tar and ZIP are read and written by
//! atomos's own memory-safe readers and writers, `atomos-archive` (decision
//! 0135, in place of the crates decision 0114 took), and every codec, of
//! the single compressed files too, is Debian's zlib, libbz2, liblzma or
//! libzstd (decision 0114).
//!
//! Every operation is bounded and can be stopped: a [`control::Control`]
//! carries the cancel flag the program pulls and the progress it shows, and
//! [`control::Limits`] bound what an archive may make the engine hold. The
//! engine translates nothing and touches no widget: its outcomes are typed,
//! and the program words them (the rulebook, R4.1).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;
pub mod control;
pub mod destination;
pub mod entry;
pub mod error;
pub mod extraction;
pub mod format;
pub mod ledger;
pub mod listing;
pub mod naming;
pub mod path;
pub mod reading;
pub mod sources;
pub mod time;
pub mod writing;
