// SPDX-License-Identifier: Apache-2.0

//! What software's suppliers and tools say about it, read (decision 0281):
//! the formats of security documents, one reader each, pure -- no input or
//! output, every reader bounded and fuzzed -- and the evidence model they
//! are read into.
//!
//! - [`cyclonedx`] reads CycloneDX's JSON, 1.4 to 1.7, as a bill of
//!   materials and as statements on vulnerabilities: the one reader of
//!   CycloneDX in atomos, the scan's bills among what it reads;
//! - [`osv`] reads a record of OSV, the vulnerability feeds' format, and
//!   evaluates its ranges as the specification does;
//! - [`purl`] reads a package URL, the name every format gives a package;
//! - [`evidence`] is where a document comes from, which bytes it is about
//!   and who wrote it, kept apart; [`statement`] the one vocabulary every
//!   statement is kept in, CISA's, and how CycloneDX's words are read in
//!   it.
//!
//! It is a crate of its own because the formats are a responsibility of
//! their own, in the pattern of Debian's formats: read once and fuzzed
//! once, whoever reads them -- the scan today, the one software-advisory
//! step and a subject's documents (roadmap M4.82, M4.105) next. Fetching a
//! feed, matching what it says against an image and the findings are the
//! scan's (`atomos-scan`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cyclonedx;
pub mod evidence;
pub mod osv;
pub mod purl;
pub mod statement;
