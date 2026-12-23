// SPDX-License-Identifier: Apache-2.0

//! The syntax of PDF (ISO 32000-2 clause 7), the lowest layer of atomos's
//! PDF engine (decision 0254), adopted from hayro-syntax and
//! hayro-postscript at upstream commit abc33a272 (ATTRIBUTION.md).
//!
//! - [`document`]: a file opened -- its cross-reference data, its pages,
//!   its version.
//! - [`object`]: the objects of section 7.3, read lazily from the file's bytes.
//! - [`xref`]: the cross-reference data of section 7.5 -- tables, streams,
//!   hybrids, object streams, incremental updates -- the [revisions] of a
//!   file with the offset each ends at, and the one repair.
//! - [`filter`]: the stream filters of section 7.4 and `BrotliDecode`, each decode
//!   budgeted before it allocates; the image filters handed to a codec.
//! - [`page`]: the page tree, walked once into an index that borrows
//!   nothing.
//! - [`postscript`]: the PostScript lexer that `CMap` files and Type 4
//!   functions share.
//! - [`diagnostic`] and [`Error`]: what the syntax tolerated, and why it
//!   refused.
//!
//! Every byte a reader here is handed comes from outside the machine. So
//! every read is total -- it ends in a value, a diagnostic or an
//! [`Error`], never in a panic, an abort or an endless loop -- and every
//! size a file states is checked before it is believed: the document's
//! [`Context`](context::Context) carries its budget (`atomos-budget`),
//! which every decode and every walk draws on before it allocates or
//! repeats, and its limits on nesting and chains.
//!
//! An encrypted document is refused, naming its security handler, until
//! the security handlers are built (M22.189); the upstream code's own
//! ports of AES, MD5, RC4 and SHA-2 are not taken (CONTRIBUTING section 4).
//!
//! [revisions]: xref::Revision

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bit_reader;
mod data;
mod error;
mod held;
mod reader;
mod scan;
mod trivia;

pub mod context;
pub mod diagnostic;
pub mod document;
pub mod filter;
pub mod object;
pub mod page;
pub mod postscript;
pub mod xref;

pub use data::Bytes;
pub use error::{Error, SecurityHandler};
