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
//! - [`Element`]: every type encoded, decoded and described by one
//!   implementation, so that the schema is never written apart from the
//!   types; [`Text`], [`List`], [`Listing`] and [`Applicability`], the
//!   shapes that make an empty field impossible to write (Q-461).
//! - [`json`]: the canonical form, written and read back exactly, for the
//!   integers and strings the model holds -- no floating-point number
//!   anywhere, so the form is exact by construction.
//! - [`Document::design_digest`]: the SHA-512 of the design part, which the
//!   plan the approvers sign will carry (Q-358) once roadmap M9.16 builds
//!   that plan.
//! - [`Count`], [`Level`], [`Language`] and [`Sha512`]: the values narrower
//!   than a text or an integer, each holding only what its kind admits.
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
//! let model = document.canonical();
//! assert!(model.starts_with("{\"design\":{\"control\":"));
//! assert_eq!(read(model.as_bytes()).expect("the model"), document);
//! ```
//!
//! No part of the model holds a floating-point number, as [`Element`] has
//! no implementation for one:
//!
//! ```compile_fail
//! use atomos_doc_model::Element;
//! let ratio = 0.5_f64.encode();
//! ```

#![forbid(unsafe_code)]

mod document;
mod element;
pub mod json;
mod scalar;

use crate::json::Value;

pub use document::{
    Acknowledgement, Answer, Bill, Breaker, Claim, Contact, Control, Design, Disordered, Document,
    EmergencyContacts, Factor, Finding, Instances, Machine, MachineClaims, MachineRisk, Part,
    Parts, Reach, RiskAnalysis, SCHEMA, Scale, Severity, Site, SoftwareInventory, SystemContext,
    TestEvidence, Tier,
};
pub use element::{Applicability, Definitions, Element, Empty, List, Listing, Malformed, Text};
pub use scalar::{
    Count, LANGUAGE_PATTERN, Language, Level, Negative, NotADigest, NotALanguage, SHA512_PATTERN,
    Sha512, is_language_tag,
};

/// The identifier of the JSON Schema dialect the schema is written in.
pub const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Why bytes are no model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// They are no canonical JSON.
    #[error("the model is no canonical JSON")]
    Json(#[source] json::Error),
    /// They are canonical JSON, but no model of [`SCHEMA`].
    #[error("the model is no document of {SCHEMA}")]
    Malformed(#[source] Malformed),
}

/// The model whose canonical JSON `input` is: `model.json`, read.
///
/// # Errors
///
/// [`Error::Json`] where `input` is not canonical JSON (RFC 8785) of
/// integers and strings, [`Error::Malformed`] where it is no document of
/// [`SCHEMA`].
pub fn read(input: &[u8]) -> Result<Document, Error> {
    let value = json::read(input).map_err(Error::Json)?;
    Document::decode(&value, "").map_err(Error::Malformed)
}

/// The schema of the model, `schema.json`: JSON Schema 2020-12, its
/// identifier [`SCHEMA`], generated from the types, in its canonical
/// JSON.
#[must_use]
pub fn schema() -> String {
    let mut definitions = Definitions::default();
    let root = Document::schema(&mut definitions);
    let mut members = vec![
        ("$schema".to_owned(), Value::Text(DIALECT.to_owned())),
        ("$id".to_owned(), Value::Text(SCHEMA.to_owned())),
        ("title".to_owned(), Value::Text("atomos.doc/1".to_owned())),
        (
            "$defs".to_owned(),
            Value::Object(
                definitions
                    .named
                    .into_iter()
                    .map(|(name, schema)| (name.to_owned(), schema))
                    .collect(),
            ),
        ),
    ];
    // The root is the document's reference, `$ref` beside the members above.
    members.extend(root.into_members());
    json::write(&Value::Object(members))
}
