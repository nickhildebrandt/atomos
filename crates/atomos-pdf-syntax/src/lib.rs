// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/lib.rs`; changed by atomos as the
//! crate's `ATTRIBUTION.md` says file by file.
//!
//! The syntax of PDF (ISO 32000-2 clause 7), the lowest layer of atomos's
//! PDF engine (decision 0254), adopted from hayro-syntax and
//! hayro-postscript (ATTRIBUTION.md).
//!
//! - [`document`]: a file opened -- its cross-reference data, its pages,
//!   its version.
//! - [`object`]: the objects of section 7.3, read lazily from the file's bytes.
//! - [`content`]: the operations of a content stream (section 7.8.2), each
//!   with the bytes it was read from, inline images found in linear time.
//! - [`cross_reference`]: the cross-reference data of section 7.5 -- tables, streams,
//!   hybrids, object streams, incremental updates -- the [revisions] of a
//!   file with the offset each ends at, and the one repair.
//! - [`filter`]: the stream filters of section 7.4 and `BrotliDecode`, each decode
//!   budgeted before it allocates; the image filters handed to a codec.
//! - [`encryption`]: the security handlers of section 7.6 and ISO/TS 32003,
//!   which open an encrypted document and decrypt its strings and streams
//!   as they are read.
//! - [`page`]: the page tree, walked once into an index that borrows
//!   nothing.
//! - [`postscript`]: the PostScript lexer that `CMap` files and Type 4
//!   functions share.
//! - [`wrapper`]: the unencrypted wrapper document of section 7.6.7, its
//!   encrypted payload reported for a viewer to offer.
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
//! An encrypted document is opened with a password or a recipient's seed
//! ([`encryption::Unlock`]); every key is derived and every byte
//! decrypted by `atomos-cryptography`'s PDF module on OpenSSL's primitives
//! (the policy's EX-10): the crate holds no cipher or hash of its own,
//! since cryptography is OpenSSL's alone (CONTRIBUTING section 4).
//!
//! [revisions]: cross_reference::Revision

#![forbid(unsafe_code)]

mod data;
mod error;
mod held;
mod reader;
mod scan;
mod trivia;

pub mod content;
pub mod context;
pub mod cross_reference;
pub mod diagnostic;
pub mod document;
pub mod encryption;
pub mod filter;
pub mod object;
pub mod page;
pub mod postscript;
pub mod wrapper;

pub use data::Bytes;
pub use error::{Error, Locked, SecurityHandler};

/// The types a pool of threads shares when it reads one document, each
/// `Send` and `Sync`: the document and its cross-reference data, which
/// the threads read through `&`; the context, its limits, diagnostics and
/// the file's bytes, which every read reaches; the objects, pages and
/// revisions a read hands out, which a thread may pass to another; a
/// diagnostic and the errors, which travel back to whoever collects them
/// (REQ-PDF-207; `tests/concurrency.rs` holds them to one thread alone).
///
/// What it names may go to another thread and be shared between threads:
/// a constant of `Shared<T>` compiles only where `T` is `Send` and `Sync`,
/// and holds no code.
struct Shared<T: Send + Sync>(core::marker::PhantomData<T>);

const _: Shared<document::Document> = Shared(core::marker::PhantomData);
const _: Shared<document::Version> = Shared(core::marker::PhantomData);
const _: Shared<cross_reference::CrossReference> = Shared(core::marker::PhantomData);
const _: Shared<cross_reference::Entry> = Shared(core::marker::PhantomData);
const _: Shared<cross_reference::Revision> = Shared(core::marker::PhantomData);
const _: Shared<content::Operations<'static>> = Shared(core::marker::PhantomData);
const _: Shared<content::Operator> = Shared(core::marker::PhantomData);
const _: Shared<content::Stop> = Shared(core::marker::PhantomData);
const _: Shared<context::Context> = Shared(core::marker::PhantomData);
const _: Shared<context::Limits> = Shared(core::marker::PhantomData);
const _: Shared<diagnostic::Diagnostics> = Shared(core::marker::PhantomData);
const _: Shared<diagnostic::Diagnostic> = Shared(core::marker::PhantomData);
const _: Shared<Bytes> = Shared(core::marker::PhantomData);
const _: Shared<Error> = Shared(core::marker::PhantomData);
const _: Shared<object::Error> = Shared(core::marker::PhantomData);
const _: Shared<object::ObjectIdentifier> = Shared(core::marker::PhantomData);
const _: Shared<object::Object<'static>> = Shared(core::marker::PhantomData);
const _: Shared<object::Dictionary<'static>> = Shared(core::marker::PhantomData);
const _: Shared<object::Array<'static>> = Shared(core::marker::PhantomData);
const _: Shared<object::Stream<'static>> = Shared(core::marker::PhantomData);
const _: Shared<page::Page<'static>> = Shared(core::marker::PhantomData);
const _: Shared<wrapper::Wrapper> = Shared(core::marker::PhantomData);
