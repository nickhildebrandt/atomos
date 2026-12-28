// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's crate root at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the one display list in place of a device, the
// provenance of every item, the findings carried with the list and the
// purpose of a page are atomos's own.

//! The interpreter of atomos's PDF engine (decision 0254 section 3),
//! adopted from hayro-interpret at upstream commit abc33a272
//! (ATTRIBUTION.md).
//!
//! A page is interpreted once into `atomos-paint`'s display list: its
//! content streams, the forms and Type 3 glyphs they draw, its patterns'
//! cells and its annotations' appearances, each item with its provenance
//! -- the content stream and the bytes of the operator that made it, and a
//! tag this crate maps to the marked content around it -- and its colours
//! in their source spaces. Rendering, text, selection, accessibility and
//! redaction read that one list; there is no second pass with another
//! device. The [`Purpose`] -- a screen or paper -- is the one switch of
//! what a page shows beside the page itself.
//!
//! - [`interpret`]: a page interpreted, kept in the document's store per
//!   page and purpose.
//! - [`Interpretation`]: the list, its [`finding::Findings`], and the
//!   [`provenance`] its items' numbers name.
//! - [`function`]: the functions of ISO 32000-2 section 7.10 that colour
//!   spaces, shadings and transfer functions are made of; a Type 4
//!   function interpreted with a bounded stack and fuel, never compiled.
//!
//! Every byte is a document's, from outside the machine: every operation
//! spends the document's work, every saved state and every item of the
//! list reserves its bytes first, forms nest at most [`FORM_DEPTH`] deep,
//! and what is not drawn as written is said.
//!
//! A page that fills a square, interpreted for the screen:
//!
//! ```
//! use std::sync::Arc;
//!
//! use atomos_budget::{Budget, Limits};
//! use atomos_paint::kurbo::Rect;
//! use atomos_pdf_font::Fonts;
//! use atomos_pdf_font::substitute::SystemFonts;
//! use atomos_pdf_interpret::{Purpose, interpret};
//! use atomos_pdf_syntax::context::{Context, Limits as DocumentLimits};
//! use atomos_pdf_syntax::document::Document;
//!
//! let file = b"%PDF-1.7
//! 1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
//! 2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
//! 3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >> endobj
//! 4 0 obj << /Length 14 >> stream
//! 0 0 50 50 re f
//! endstream endobj
//! trailer << /Root 1 0 R >>
//! %%EOF";
//! let context = Context::new(Budget::new(Limits::UNLIMITED), DocumentLimits::DEFAULT);
//! let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
//! let document = Arc::new(Document::read(file.to_vec(), context)?);
//! let page = interpret(&document, &fonts, 0, Purpose::Display).ok_or("no page")?;
//! assert!(page.complete);
//! // The square, within the page's clip.
//! assert_eq!(page.list.bounds(), Some(Rect::new(0.0, 0.0, 50.0, 50.0)));
//! assert_eq!(page.findings.kept(), []);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod builder;
mod colour;
mod image;
mod interpreter;
mod optional;
mod page;
mod paint;
mod path;
mod shading;
mod state;
mod text;
mod type3;

pub mod finding;
pub mod function;
pub mod provenance;

pub use page::{Interpretation, Purpose, interpret};

/// The most forms drawn within one another (`PDFium`'s bound): a form
/// deeper is left out and said.
pub const FORM_DEPTH: usize = 40;
