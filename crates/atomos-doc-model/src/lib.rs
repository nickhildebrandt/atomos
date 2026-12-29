// SPDX-License-Identifier: Apache-2.0

//! The release document's model, `atomos.doc/1` ([decision
//! 0314](../../../docs/decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)):
//! the one source every form of a project's document is rendered from,
//! its canonical JSON (RFC 8785) and its JSON Schema 2020-12, generated
//! from the types.
//!
//! - [`Document`] and its [`Part`]s: what a project's
//!   configuration says and its build derived and analysed, each part
//!   present with its content or not applicable with its reason, and no
//!   part whose source atomos does not build.
//! - [`Element`]: every type written and read through serde, its
//!   attributes beside it, and described by JSON Schema by its own
//!   implementation, so that the schema is never written apart from the
//!   types; [`Text`], [`List`], [`Listing`] and [`Applicability`], the
//!   shapes that make an empty field impossible to write (Q-461).
//! - The canonical form, written and read back exactly, is atomos's one
//!   canonical JSON, [`atomos_json::canonical`], for the integers and
//!   strings the model holds -- no floating-point number anywhere, so the
//!   form is exact by construction.
//! - [`Document::design_digest`]: the SHA-512 of the design part, which the
//!   plan the approvers sign will carry (Q-358) once roadmap M9.16 builds
//!   that plan.
//! - [`Count`], [`Level`], [`SecurityLevel`], [`TargetSecurityLevel`],
//!   [`Language`] and [`Sha512`]:
//!   the values narrower than a text or an integer, each holding only what
//!   its kind admits.
//!
//! It is pure: no file, no process, no clock. Its collectors -- each a
//! function from a source to its part -- are the command line's, which
//! reads the sources (`atomos doc show`).
//!
//! ```
//! use atomos_doc_model::{
//!     Applicability, Contact, Control, Design, Document, EmergencyContacts, Language, List, Part,
//!     Parts, Reach, Text, read,
//! };
//!
//! let text = |words: &str| Text::new(words).expect("a text");
//! let contact = Contact {
//!     duty: text("IT on call"),
//!     reach: List::new(vec![Reach::Phone(text("+49 30 1234567"))]).expect("a reach"),
//! };
//! let document = Document {
//!     design: Design {
//!         control: Control {
//!             organisation: text("Example organisation"),
//!             title: text("The office network"),
//!             project: text("office"),
//!             language: Language::new("en").expect("a language tag"),
//!         },
//!         parts: Parts::new(
//!             List::new(vec![Part::EmergencyContacts(Applicability::Present(
//!                 EmergencyContacts { contacts: List::new(vec![contact]).expect("a contact") },
//!             ))])
//!             .expect("a part"),
//!         )
//!         .expect("in the table of contents' order"),
//!     },
//! };
//! let model = document.canonical().expect("canonical JSON");
//! assert!(model.starts_with("{\"design\":{\"control\":"));
//! assert_eq!(read(model.as_bytes()).expect("the model"), document);
//! ```
//!
//! No part of the model holds a floating-point number, as [`Element`] has
//! no implementation for one, so no schema describes it:
//!
//! ```compile_fail
//! use atomos_doc_model::{Definitions, Element};
//! let ratio = <f64 as Element>::schema(&mut Definitions::default());
//! ```

#![forbid(unsafe_code)]

mod document;
mod element;
mod scalar;

use atomos_json::canonical;

pub use document::{
    Acknowledgement, Answer, Bill, Breaker, Capability, Carried, Carrier, CellKind, Claim,
    ComplianceMappings, Contact, Control, Design, Disordered, Document, EmergencyContacts, Factor,
    Finding, Flow, FlowClass, Foundational, FrameworkMapping, Gap, Instances, Machine,
    MachineClaims, MachineProtection, MachineRisk, MappingRow, Part, PartlyCarried, Parts,
    Presence, PrivacyMeasure, ProtectionCell, ProtectionLayer, ProtectionMatrix, Reach, Reading,
    RiskAnalysis, SCHEMA, Scale, Severity, Shortfall, Site, SoftwareInventory, Standing,
    SystemContext, TestEvidence, Tier, Zone,
};
pub use element::{Applicability, Definitions, Element, Empty, List, Listing, Text};
pub use scalar::{
    Count, LANGUAGE_PATTERN, Language, Level, Negative, NotADigest, NotALanguage, SHA512_PATTERN,
    SecurityLevel, Sha512, TargetSecurityLevel, is_language_tag,
};

/// The identifier of the JSON Schema dialect the schema is written in.
pub const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Why bytes are no model.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// They are no canonical JSON of integers and strings.
    #[error("the model is no canonical JSON")]
    Json(#[source] canonical::Error),
    /// They are canonical JSON, but no model of [`SCHEMA`]: of no
    /// document ([`canonical::Error::Data`]), or of one written otherwise
    /// than the model writes it ([`canonical::Error::OtherForm`]).
    #[error("the model is no document of {SCHEMA}")]
    Malformed(#[source] canonical::Error),
}

/// The model whose canonical JSON `input` is: `model.json`, read.
///
/// # Errors
///
/// [`Error::Json`] where `input` is not canonical JSON (RFC 8785) of
/// integers and strings, [`Error::Malformed`] where it is no document of
/// [`SCHEMA`] as the model writes one.
pub fn read(input: &[u8]) -> Result<Document, Error> {
    canonical::from_slice(input).map_err(|refused| match refused {
        canonical::Error::Data(_) | canonical::Error::OtherForm { .. } => Error::Malformed(refused),
        other => Error::Json(other),
    })
}

/// The schema of the model, `schema.json`: JSON Schema 2020-12, its
/// identifier [`SCHEMA`], generated from the types, in its canonical
/// JSON.
///
/// # Errors
///
/// [`canonical::Error`] where the canonical form holds no text of it,
/// which a schema of integers and strings alone never meets.
pub fn schema() -> Result<String, canonical::Error> {
    let mut definitions = Definitions::default();
    // The root is the document's reference, `$ref` beside the members below.
    let reference = Document::schema(&mut definitions);
    let mut root = atomos_json::Map::new();
    root.insert("$schema".to_owned(), DIALECT.into());
    root.insert("$id".to_owned(), SCHEMA.into());
    root.insert("title".to_owned(), "atomos.doc/1".into());
    let named = definitions
        .named
        .into_iter()
        .map(|(name, schema)| (name.to_owned(), schema))
        .collect();
    root.insert("$defs".to_owned(), atomos_json::Value::Object(named));
    root.insert("$ref".to_owned(), reference["$ref"].clone());
    canonical::to_string(&root)
}
