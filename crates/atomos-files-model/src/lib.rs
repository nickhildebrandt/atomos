// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's model, without a screen: GNOME Files's decisions that need no
//! widget, ported to Rust (the desktop's rulebook, R3.1 and R4.1).
//!
//! The program (`atomos-files`) shows folders in GTK's list and grid views;
//! what it decides about them without a widget is decided here,
//! unit-tested without a display, every input bounded:
//!
//! - what a folder holds and how it is shown: its [`listing`], sorted by
//!   [`order`], kept as it is shown when it is read again ([`reread`]),
//!   the entries its [`hidden`] list names, and what a [`search`] of it and
//!   below it finds, asked of the person's search service where its index
//!   holds the folder ([`engine`]);
//! - where a person is: a [`location`] typed or given on the command line,
//!   and where a tab has been, its [`navigation`];
//! - what a person names: a new name judged by [`naming`];
//! - what Files does to files: an [`operation`] that copies, moves,
//!   renames or makes a folder, a name kept free beside what a copy would
//!   replace ([`conflict`]), the [`trash`], and the [`undo`] of each;
//! - what Files keeps: the [`starred`] files;
//! - which mounted [`drives`] the sidebar lists;
//! - what the snapshots of a dataset kept of a file: its earlier
//!   [`versions`], and where a place in one is now;
//! - how a thumbnail is made: which files get one, at what size, and the
//!   [`thumbnail`]er started to decode an image Files must not trust,
//!   asked in its protocol, `atomos_files_thumbnailer_interface`'s;
//! - what the program is started with: its [`command_line`].
//!
//! What a person reads is a message identifier of upstream's ([`messages`]),
//! filled by `atomos_gettext::filled`; the program translates it. The
//! upstream files each module ports are named in its documentation and in
//! `ATTRIBUTION.md` beside the manifest.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod conflict;
pub mod drives;
pub mod engine;
pub mod hidden;
pub mod listing;
pub mod location;
pub mod messages;
pub mod naming;
pub mod navigation;
pub mod operation;
pub mod order;
pub mod reread;
pub mod search;
pub mod starred;
pub mod thumbnail;
pub mod trash;
pub mod undo;
pub mod versions;
