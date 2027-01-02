// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor's model, without a screen: GNOME Text Editor 51.0's
//! decisions that need no widget, ported to Rust.
//!
//! The program (`atomos-text-editor`) shows documents in GtkSourceView; what
//! it decides about them without a widget is decided here, unit-tested
//! without a display, every input bounded:
//!
//! - which settings a document has: its [`modeline`], the [`editorconfig`]
//!   files above it, the [`defaults`] of its language and the person's own,
//!   layered by [`settings`];
//! - the [`encoding`]s a document is read and saved in, whether a file's
//!   bytes are text, which encoding they are read in, and what an encoding
//!   cannot hold of a text;
//! - what is kept between runs: the [`session`]'s windows and pages, its
//!   drafts and its recent documents, and when a document's text is kept
//!   -- its draft, and its save by itself ([`keeping`]);
//! - what a person names on the command line -- its tree and the launch it
//!   asks ([`command_line`]), and the files, standard input and positions
//!   its operands name ([`arguments`]) -- and in the go-to-line bar
//!   ([`position`]);
//! - which entries of an opened folder its [`gitignore`] files ignore;
//! - what the program shows of a document: its [`title`] before it has a
//!   file, its [`statistics`], its path
//!   written short ([`path`]), and whether it matches what a person types
//!   into the open popover's search, and how well ([`search`]);
//! - what two editing operations on whole lines do: duplicating the lines
//!   a selection touches, and trimming the blanks lines end in
//!   ([`editing`]);
//! - what the large-file policy weighs of a text read: its characters and
//!   its longest line's, counted as it comes in, and where a line longer
//!   than the one bound on a line shown is broken to be shown ([`weight`]).
//!
//! The crate translates nothing and holds no message: the program says
//! every word a person reads. The upstream files each module ports are
//! named in its documentation and in `ATTRIBUTION.md` beside the manifest.

#![forbid(unsafe_code)]

pub mod arguments;
pub mod command_line;
pub mod defaults;
pub mod editing;
pub mod editorconfig;
pub mod encoding;
pub mod gitignore;
pub mod keeping;
pub mod modeline;
pub mod path;
pub mod position;
pub mod search;
pub mod session;
pub mod settings;
pub mod statistics;
pub mod title;
pub mod weight;
