// SPDX-License-Identifier: Apache-2.0

//! The one PDF writer of atomos (decision 0254 §6): everything atomos
//! writes as PDF is written here.
//!
//! - [`draft`]: a document being edited -- the [`overlay`] of what a
//!   session changed over the file as it was opened, and its save, an
//!   incremental update (ISO 32000-2 section 7.5.6) that keeps every byte
//!   of the original at its offset, writes only what differs from the
//!   last saved state, gives no new object a number any revision used,
//!   checks every object against the Arlington PDF Model ([`model`]) and
//!   is proven by a fresh read ([`reopen`]) before it is put on the disk
//!   ([`mod@file`]).
//! - [`clean`]: "Save a clean copy", the document written whole, never
//!   of a signed one.
//! - [`permissions`]: what a document permits to be changed -- its
//!   certification's level, its signatures' field locks -- the one table
//!   every save asks before it writes a byte, and a signature's
//!   validation asks for its verdict.
//! - [`copy`]: objects copied from one document into another numbering,
//!   up to a boundary.
//! - [`compare`]: the change classification of two revisions, by which a
//!   save is proven and a signature's validation judges what came after
//!   it.
//! - [`object`]: the objects the writer holds and writes, owned and
//!   compared by value, and taken whole from the reader's.
//! - [`image`] and [`text`]: new documents, of image pages and of text
//!   for paper.
//!
//! What it writes reads back as what it wrote: one spelling for each
//! object, and the proof refuses a save whose fresh read says anything
//! else (REQ-PDF-229).
//!
//! A document of one grey page, 8 points square, made, then opened, its
//! page turned, and the turn saved as an update after the document's own
//! bytes:
//!
//! ```
//! use atomos_budget::{Budget, Limits as BudgetLimits};
//! use atomos_pdf_syntax::context::{Context, Limits};
//! use atomos_pdf_syntax::document::Document;
//! use atomos_pdf_syntax::object::DateTime;
//! use atomos_pdf_write::draft::Draft;
//! use atomos_pdf_write::image::{Colour, Image, ImageDocument, Information, Page, Turn};
//! use atomos_pdf_write::reopen::InProcess;
//!
//! let reopen = InProcess { budget: BudgetLimits::UNLIMITED };
//! let image = Image::samples(8, 8, Colour::Grey, &[128; 64], None).expect("samples");
//! let made = atomos_pdf_write::image::write(
//!     &ImageDocument {
//!         pages: vec![Page { image, resolution: 72, turn: Turn::Upright }],
//!         information: Information {
//!             title: None,
//!             creator: "atomos".to_owned(),
//!             created: DateTime::read(b"D:20261227120000Z").expect("a date"),
//!         },
//!     },
//!     &reopen,
//! )
//! .expect("a document");
//! let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
//! let mut draft = Draft::new(Document::read(made.bytes.clone(), context).expect("opened"));
//! atomos_pdf_write::pages::rotate(&mut draft, &[0], 1).expect("turned");
//! let saved = draft.prepare(&reopen).expect("a proven save");
//! assert!(saved.bytes().starts_with(made.bytes.as_ref()));
//! ```

#![forbid(unsafe_code)]

mod explain;
mod flate;
mod incremental;
mod whole;

pub mod clean;
pub mod compare;
pub mod copy;
pub mod draft;
pub mod file;
pub mod image;
pub mod model;
pub mod object;
pub mod overlay;
pub mod pages;
pub mod permissions;
pub mod reopen;
pub mod text;

pub use incremental::Unappendable;
