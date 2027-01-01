// SPDX-License-Identifier: Apache-2.0

//! The reports of `atomos test` held to their formats' own specifications
//! (decision 0277 §6): each reader written from its specification's
//! normative text, and held in turn to the specification's own examples --
//! never a reader written to agree with atomos's writer.
//!
//! - [`ctrf`]: a CTRF 0.4.0 document held to the specification's normative
//!   schema (`spec/ctrf.md` Appendix A), written out field by field, every
//!   object closed but for its `extra`. CTRF's own examples, vendored under
//!   `tests/fixtures/ctrf/` and pinned by their hashes, are each taken.
//! - [`stream`]: a CTRF Stream 0.4.0 event stream held to its record,
//!   serialization, identity and lifecycle requirements (`spec/ctrf-stream.md`
//!   §6), each record to its schema (Appendix A): complete, incomplete, or
//!   the first breach.
//! - [`tap`]: a TAP 14 document read by its grammar, strictly, each test
//!   point's YAML block read as YAML 1.2.
//!
//! JUnit's XML has no specification of its own to write a reader from: its
//! oracle is libxml2's `xmllint`, the reader a CI's tools are built on,
//! which the tests that hold a JUnit report ask directly.
//!
//! This crate is a check, never the product's: nothing depends on it but as
//! a development dependency -- `atomos-cli`'s tests of its writers and its
//! QEMU test of a project's run.

#![forbid(unsafe_code)]

pub mod ctrf;
pub mod stream;
pub mod tap;

atomos_error::error! {
    /// What a reader found that breaks its format's specification: where it
    /// is, and what it breaks.
    #[error("{0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Breach(pub String);
}
