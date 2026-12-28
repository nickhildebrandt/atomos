// SPDX-License-Identifier: Apache-2.0

//! CycloneDX's JSON form, once: the members of a document atomos writes or
//! reads, as types, and the one writer of CycloneDX in atomos
//! ([`Document::written`]) -- the image's bill of materials
//! (`atomos-engine`), a machine's hardware bill (`atomos-hardware`) and
//! every document after them ([decision
//! 0046](../../../docs/decisions/0046-cyclonedx-only.md): CycloneDX is the
//! one format of atomos's bills; D-20261226-2153: each core technology
//! once).
//!
//! ```
//! use atomos_cyclonedx_form::{Component, Document, Kind, Metadata, Property};
//!
//! let mut machine = Component::new(Kind::Device, "21HM0042GE");
//! machine.properties.push(Property::new("atomos:hardware:vendor", "LENOVO"));
//! let metadata = Metadata {
//!     component: Some(machine),
//!     ..Metadata::default()
//! };
//! let bill = Document::new(metadata, Vec::new());
//! let text = bill.written();
//! assert!(text.starts_with("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.7\","));
//! // What it writes, the same types read back.
//! let read: Document = atomos_json::from_str(&text)?;
//! assert_eq!(read, bill);
//! # Ok::<(), atomos_json::Error>(())
//! ```
//!
//! - **Written:** a member that is `None` or an empty list is left out,
//!   but a document's `components` and a dependency's `dependsOn`, which
//!   say "none" where empty, and a document's `services`, which say "none"
//!   where they are said and empty, and nothing where they are not said
//!   (`None`); members in the order their types declare
//!   them, the order the image's bill was written in before this form (not
//!   always the schema's, which puts `pedigree` before `externalReferences`
//!   and a component's `components` before its `properties`, an order no
//!   part of JSON's meaning); two spaces of indentation and a line's end
//!   last. The same document is the same bytes, so an image's bill is
//!   reproducible with the image.
//! - **Read:** `atomos-security-documents`, the one reader of CycloneDX
//!   ([decision
//!   0281](../../../docs/decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
//!   R2 as amended 2026-12-27), reads a document into these types before
//!   anything in it is believed, and bounds, attributes and judges it
//!   there. Every member the types name is held to what the schema
//!   requires of its presence and type -- an ancestor as the component it
//!   is, its `type` required; an alias with its `source` -- so that a
//!   document lacking one is refused, its refusal naming the member. Not
//!   all the schema refuses is refused: a lifecycle is read as a phase or
//!   a name, and one writing both, or a phase of none of CycloneDX's words,
//!   still reads. A member only written -- a component's `manufacturer`, a
//!   document's `metadata.tools` -- is never read, so that a document whose
//!   member of no use to atomos is malformed still reads, as every member
//!   the types do not name.
//! - **Words:** seven of CycloneDX's closed enumerations -- a component's
//!   type and scope, a hash's algorithm, an analysis's state,
//!   justification and response, and the direction of a service's data --
//!   are written and read by the one word
//!   each value's `word()` gives it; a word outside them refuses the
//!   document. The others the types hold as the string written: a
//!   lifecycle's phase, an external reference's `type`, an affected
//!   version's `status`, a rating's `severity` and `method`.
//!
//! A crate of its own, a leaf on serde and atomos's one JSON
//! (`atomos-json`, which writes the text), because the writers and the
//! reader stand apart in the crate graph: `atomos-hardware` stays a leaf
//! that reaches no cryptography ([decision
//! 0308](../../../docs/decisions/0308-the-hardware-s-parts-read-from-the-kernel.md)),
//! while the reader holds a document to its SHA-256. And not
//! `atomos-cyclonedx`, which holds every written document to CycloneDX's
//! published schema and is only ever a development dependency ([decision
//! 0119](../../../docs/decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md)):
//! the check stays apart from what it checks.

#![forbid(unsafe_code)]

mod component;
mod document;
mod vocabulary;
mod vulnerability;

pub use component::{
    Algorithm, Component, Entity, ExternalReference, Hash, Kind, Licensed, Pedigree, Property,
    Scope,
};
pub use document::{
    Contact, DataFlow, Dependency, Document, FORMAT, Flow, Formula, Lifecycle, Metadata, Service,
    Tools, VERSION,
};
pub use vulnerability::{
    Affect, Alias, Analysis, Justification, Ranged, Rating, Response, Source, State, Vulnerability,
};
