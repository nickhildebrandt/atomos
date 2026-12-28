// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's model: what GNOME Document Scanner decides
//! without a screen, ported, and the records of the scans it asks of the
//! scan service (decision 0224) in place of SANE. The service's client,
//! its calls and replies on the wire, is `atomos-scanner-interface`'s
//! (rulebook R3.1); a page's pixels are the decode helper's, asked through
//! its client (`atomos-picture`, decisions 0246 and 0247).
//!
//! - [`scanner`]: the scanners, their capabilities, a scan asked for, its
//!   progress and every refusal the service names, as records.
//! - [`options`]: what a scan asks, from the scanner's capabilities and the
//!   person's choices -- text or image, a single page, the feeder or the
//!   platen page after page, one side or both, the paper's size.
//! - [`advice`]: every refusal and condition of a scan as a sentence
//!   saying what to do (rulebook R22.23).
//! - [`pixels`]: a scanned page decoded by the confined decode helper
//!   under its bounds, turned, cropped and reduced for the screen.
//! - [`page`]: a page of the document: what was scanned, its rotation and
//!   its crop, named by a paper size or the person's own.
//! - [`book`]: the document's page set, its order and its reorderings.
//! - [`draft`]: the document kept between runs until it is saved, its
//!   pages as the scanner sent them and an index of what was done to each.
//! - [`export`]: the document saved -- as one PDF, or as one PNG or JPEG
//!   file a page -- the PDF written to PDF/A-2b's rules by atomos's one
//!   PDF writer, claiming no conformance before veraPDF has passed it.
//! - [`text`]: every message the model says, untranslated, as upstream
//!   wrote it or as the port adds it.
//! - [`command_line`]: what the program is started with.
//!
//! Nothing here is SANE's or a post-processing script's: the scan service
//! is the one way to a scanner (rulebook R22.23), and a saved file is
//! handed to nothing.

#![forbid(unsafe_code)]

pub mod advice;
pub mod book;
pub mod command_line;
pub mod draft;
pub mod export;
pub mod options;
pub mod origin;
pub mod page;
pub mod pixels;
pub mod scanner;
pub mod text;
