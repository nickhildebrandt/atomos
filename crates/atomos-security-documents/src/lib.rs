// SPDX-License-Identifier: Apache-2.0

//! What software's suppliers and tools say about it, read (decision 0281):
//! the formats of security documents, one reader each, pure -- no input or
//! output, every reader bounded and fuzzed -- and the evidence model they
//! are read into.
//!
//! - [`cyclonedx`] reads CycloneDX's JSON, 1.4 to 1.7, as a bill of
//!   materials and as statements on vulnerabilities: the one reader of
//!   CycloneDX in atomos, the scan's bills among what it reads;
//! - [`openvex`] reads OpenVEX's JSON, 0.2.0: what a supplier states of
//!   vulnerabilities in its products, in CISA's words;
//! - [`osv`] reads a record of OSV, the vulnerability feeds' format, and
//!   evaluates its ranges as the specification does;
//! - [`purl`] reads a package URL, the name every format gives a package;
//! - [`sarif`] is SARIF 2.1.0's one form, in which atomos writes its
//!   findings for code scanning and reads a project's own scanners'
//!   results (roadmap M4.106, M4.107);
//! - [`attachment`] reads a document attached to a subject of a project
//!   -- a copy's supplier's bill or statements -- by its content, judges it
//!   against the subject's bytes and scopes what it declares and states to
//!   the subject's nodes (roadmap M4.105);
//! - [`evidence`] is where a document comes from, which bytes it is about
//!   and who wrote it, kept apart; [`statement`] the one vocabulary every
//!   statement is kept in, CISA's, and how CycloneDX's words are read in
//!   it.
//!
//! Every reader of a JSON document counts its entries over its bytes before
//! anything of it is built, so that what reading it costs is bounded by
//! more than its size.
//!
//! It is a crate of its own because the formats are a responsibility of
//! their own, in the pattern of Debian's formats: read once and fuzzed
//! once, whoever reads them -- the scan today, the one software-advisory
//! step (roadmap M4.82) next, and the configuration, the build and the
//! step reading a subject's documents (roadmap M4.105). Fetching a
//! feed, matching what it says against an image and the findings are the
//! scan's (`atomos-scan`).

#![forbid(unsafe_code)]

pub mod attachment;
mod bounds;
pub mod cyclonedx;
pub mod evidence;
pub mod openvex;
pub mod osv;
pub mod purl;
pub mod sarif;
pub mod statement;
