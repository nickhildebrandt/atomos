// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's client of the scan service (decision 0224):
//! `de.ts13.atomos.Scanner` on the wire, apart from the model, which holds the
//! records alone (rulebook R3.1), as the Clocks' interface stands apart
//! from theirs.
//!
//! - [`reply`]: the calls the app makes and each reply read into the
//!   model's records (`atomos_document_scanner_model::scanner`), held to
//!   the interface's types and bounds.
//! - [`service`]: the client itself: the scanners listed, a scanner's
//!   capabilities, a key confirmed, and a scan, its pages read from the
//!   descriptors the service hands over, each bounded; and what a failed
//!   call says to do.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod reply;
pub mod service;
