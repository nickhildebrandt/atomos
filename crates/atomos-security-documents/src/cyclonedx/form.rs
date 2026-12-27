// SPDX-License-Identifier: Apache-2.0

//! CycloneDX's JSON as it is written, for the members atomos reads: the
//! form serde reads a document into, before anything in it is believed.
//! Every other member is passed over, as CycloneDX's own extensions are.

use serde::Deserialize;

use super::analysis::{Justification, Response, State};

/// A document.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Document {
    pub(super) bom_format: String,
    pub(super) spec_version: Option<String>,
    pub(super) serial_number: Option<String>,
    pub(super) version: Option<u64>,
    #[serde(default)]
    pub(super) metadata: Metadata,
    #[serde(default)]
    pub(super) components: Vec<Component>,
    #[serde(default)]
    pub(super) services: Vec<Service>,
    #[serde(default)]
    pub(super) dependencies: Vec<Dependency>,
    #[serde(default)]
    pub(super) vulnerabilities: Vec<Vulnerability>,
    #[serde(default)]
    pub(super) formulation: Vec<Formula>,
}

/// What a document says of itself and of its subject.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Metadata {
    pub(super) timestamp: Option<String>,
    #[serde(default)]
    pub(super) authors: Vec<Contact>,
    pub(super) supplier: Option<Entity>,
    #[serde(default)]
    pub(super) lifecycles: Vec<Lifecycle>,
    pub(super) component: Option<Component>,
}

/// A person, by name.
#[derive(Debug, Deserialize)]
pub(super) struct Contact {
    pub(super) name: Option<String>,
}

/// An organisation, by name.
#[derive(Debug, Deserialize)]
pub(super) struct Entity {
    pub(super) name: Option<String>,
}

/// A phase of a product's life: one of CycloneDX's, or one named.
#[derive(Debug, Deserialize)]
pub(super) struct Lifecycle {
    pub(super) phase: Option<String>,
    pub(super) name: Option<String>,
}

/// A component.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Component {
    #[serde(rename = "bom-ref")]
    pub(super) reference: Option<String>,
    #[serde(rename = "type")]
    pub(super) kind: super::Kind,
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) purl: Option<String>,
    pub(super) supplier: Option<Entity>,
    pub(super) scope: Option<Scope>,
    #[serde(default)]
    pub(super) hashes: Vec<Hash>,
    #[serde(default)]
    pub(super) properties: Vec<Property>,
    pub(super) pedigree: Option<Pedigree>,
    #[serde(default)]
    pub(super) external_references: Vec<ExternalReference>,
    #[serde(default)]
    pub(super) components: Vec<Component>,
}

/// Whether a component is a part of what runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Scope {
    Required,
    Optional,
    Excluded,
}

/// A hash.
#[derive(Debug, Deserialize)]
pub(super) struct Hash {
    pub(super) alg: super::Algorithm,
    pub(super) content: String,
}

/// A name and its value: CycloneDX's own way of extending it.
#[derive(Debug, Deserialize)]
pub(super) struct Property {
    pub(super) name: String,
    pub(super) value: Option<String>,
}

/// Where a component came from.
#[derive(Debug, Deserialize)]
pub(super) struct Pedigree {
    #[serde(default)]
    pub(super) ancestors: Vec<Ancestor>,
}

/// A component another was derived from: read for what names it, and the
/// relation atomos writes.
#[derive(Debug, Deserialize)]
pub(super) struct Ancestor {
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) purl: Option<String>,
    #[serde(default)]
    pub(super) properties: Vec<Property>,
}

/// A reference to something outside the document.
#[derive(Debug, Deserialize)]
pub(super) struct ExternalReference {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) url: String,
    #[serde(default)]
    pub(super) hashes: Vec<Hash>,
}

/// A service.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Service {
    #[serde(rename = "bom-ref")]
    pub(super) reference: Option<String>,
    pub(super) name: String,
    pub(super) version: Option<String>,
    #[serde(default)]
    pub(super) endpoints: Vec<String>,
    pub(super) authenticated: Option<bool>,
    #[serde(rename = "x-trust-boundary")]
    pub(super) trust_boundary: Option<bool>,
    pub(super) trust_zone: Option<String>,
    #[serde(default)]
    pub(super) properties: Vec<Property>,
    #[serde(default)]
    pub(super) services: Vec<Service>,
}

/// What formed the subject: the components it was formed with.
#[derive(Debug, Deserialize)]
pub(super) struct Formula {
    #[serde(rename = "bom-ref")]
    pub(super) reference: Option<String>,
    #[serde(default)]
    pub(super) components: Vec<Component>,
    #[serde(default)]
    pub(super) properties: Vec<Property>,
}

/// What a component or service depends on.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Dependency {
    #[serde(rename = "ref")]
    pub(super) reference: String,
    #[serde(default)]
    pub(super) depends_on: Vec<String>,
}

/// A vulnerability, and what the document says of it.
#[derive(Debug, Deserialize)]
pub(super) struct Vulnerability {
    #[serde(rename = "bom-ref")]
    pub(super) reference: Option<String>,
    pub(super) id: Option<String>,
    pub(super) source: Option<Source>,
    #[serde(default)]
    pub(super) references: Vec<Alias>,
    #[serde(default)]
    pub(super) ratings: Vec<Rating>,
    pub(super) analysis: Option<Analysis>,
    #[serde(default)]
    pub(super) affects: Vec<Affect>,
    #[serde(default)]
    pub(super) properties: Vec<Property>,
}

/// Who published a vulnerability or a rating.
#[derive(Debug, Deserialize)]
pub(super) struct Source {
    pub(super) name: Option<String>,
}

/// Another identifier of a vulnerability.
#[derive(Debug, Deserialize)]
pub(super) struct Alias {
    pub(super) id: String,
}

/// A rating of a vulnerability's severity.
#[derive(Debug, Deserialize)]
pub(super) struct Rating {
    pub(super) source: Option<Source>,
    pub(super) score: Option<atomos_json::Number>,
    pub(super) severity: Option<String>,
    pub(super) method: Option<String>,
    pub(super) vector: Option<String>,
}

/// An analysis: CycloneDX's statement.
#[derive(Debug, Deserialize)]
pub(super) struct Analysis {
    pub(super) state: Option<State>,
    pub(super) justification: Option<Justification>,
    #[serde(default)]
    pub(super) response: Vec<Response>,
    pub(super) detail: Option<String>,
}

/// What a vulnerability affects.
#[derive(Debug, Deserialize)]
pub(super) struct Affect {
    #[serde(rename = "ref")]
    pub(super) reference: String,
    #[serde(default)]
    pub(super) versions: Vec<Ranged>,
}

/// A version or a range a vulnerability affects or does not.
#[derive(Debug, Deserialize)]
pub(super) struct Ranged {
    pub(super) version: Option<String>,
    pub(super) range: Option<String>,
    pub(super) status: Option<String>,
}
