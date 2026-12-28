// SPDX-License-Identifier: Apache-2.0

//! A document: what it says of itself and of its subject, its components,
//! services and dependencies, what formed its subject and the
//! vulnerabilities it states on; and its one writer.

use serde::{Deserialize, Serialize};

use crate::{Component, Entity, Property, Vulnerability};

/// What a document's `bomFormat` is: always this.
pub const FORMAT: &str = "CycloneDX";

/// The version of the specification atomos writes: CycloneDX's own, the
/// schema `atomos-cyclonedx` holds every written document to.
pub const VERSION: &str = "1.7";

/// A document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", expecting = "a CycloneDX document")]
pub struct Document {
    /// Its format: [`FORMAT`], in any document that is CycloneDX.
    pub bom_format: String,
    /// The version of the specification it is written to, where it names
    /// one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    /// Its serial number, `urn:uuid:<uuid>`, where it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// Its own version, where it names one: CycloneDX counts every change
    /// of a document of one serial number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    /// What it says of itself and of its subject.
    #[serde(default)]
    pub metadata: Metadata,
    /// Its components: written where there are none too, as a bill that
    /// lists nothing says so.
    #[serde(default)]
    pub components: Vec<Component>,
    /// Its services, where it says: written where they are none too, as a
    /// bill of what answers on nothing says so, and left out where the
    /// document says nothing of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<Service>>,
    /// What depends on what.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<Dependency>,
    /// The vulnerabilities it reports or states on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<Vulnerability>,
    /// What formed its subject, beside what it holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formulation: Vec<Formula>,
}

impl Document {
    /// A document of [`VERSION`], its own version 1, saying `metadata` and
    /// listing `components`, and nothing more.
    #[must_use]
    pub fn new(metadata: Metadata, components: Vec<Component>) -> Self {
        Self {
            bom_format: FORMAT.to_owned(),
            spec_version: Some(VERSION.to_owned()),
            serial_number: None,
            version: Some(1),
            metadata,
            components,
            services: None,
            dependencies: Vec::new(),
            vulnerabilities: Vec::new(),
            formulation: Vec::new(),
        }
    }

    /// The document as CycloneDX's JSON writes it: indented by two spaces,
    /// its members in the order their types here declare them, a line's
    /// end last.
    /// The same document is the same bytes.
    #[must_use]
    pub fn written(&self) -> String {
        // Strings, numbers and lists of them under keys that are strings:
        // nothing here can fail to serialise.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }
}

/// What a document says of itself and of its subject.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(expecting = "a document's metadata")]
pub struct Metadata {
    /// When it was made, as RFC 3339 writes a moment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Who it declares wrote it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<Contact>,
    /// Who it declares supplies its subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplier: Option<Entity>,
    /// The phases of its subject's life it describes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycles: Vec<Lifecycle>,
    /// What it was made with. Written, never read: CycloneDX 1.4 wrote it
    /// as a list, 1.5 on as this, and the reader passes over what it does
    /// not use.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Tools>,
    /// Its subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<Component>,
}

/// A person, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a person")]
pub struct Contact {
    /// Their name, where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// A phase of a product's life: one of CycloneDX's, or one named. Read as
/// the one or the other, its phase as any word written; one that writes
/// both is read as its phase, though the specification has one or the
/// other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    untagged,
    expecting = "a lifecycle is neither one of CycloneDX's phases nor one named"
)]
pub enum Lifecycle {
    /// One of CycloneDX's phases.
    Phase {
        /// Its word, as written: `build`.
        phase: String,
    },
    /// A phase of the document's own naming.
    Named {
        /// Its name.
        name: String,
    },
}

/// What a document was made with: written, never read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tools {
    /// The programs.
    pub components: Vec<Component>,
}

/// A service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", expecting = "a service")]
pub struct Service {
    /// Its reference within the document, where it has one.
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Who provides it, where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<Entity>,
    /// Its name.
    pub name: String,
    /// Its version, where named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Where it is reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// Whether it authenticates who calls it, where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    /// Whether calling it crosses a boundary of trust, where said.
    #[serde(rename = "x-trust-boundary", skip_serializing_if = "Option::is_none")]
    pub trust_boundary: Option<bool>,
    /// The zone of trust it is in, by the name the document gives it,
    /// where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<String>,
    /// What data flows through it, and with whom.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<DataFlow>,
    /// Its properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
    /// The services within it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<Service>,
}

impl Service {
    /// The service `name`, and nothing more said of it.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            reference: None,
            provider: None,
            name: name.into(),
            version: None,
            endpoints: Vec::new(),
            authenticated: None,
            trust_boundary: None,
            trust_zone: None,
            data: Vec::new(),
            properties: Vec::new(),
            services: Vec::new(),
        }
    }
}

/// What data flows through a service: which way, of what kind, and from
/// and to whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a flow of a service's data")]
pub struct DataFlow {
    /// Which way it flows, seen from the service.
    pub flow: Flow,
    /// What it is, by the name its classification gives it: `backups`.
    pub classification: String,
    /// Where it comes from: a URL or a BOM-Link.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<String>,
    /// Where it goes: a URL or a BOM-Link.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination: Vec<String>,
}

/// Which way data flows, seen from the service it flows through:
/// CycloneDX's closed enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flow {
    /// Into it.
    Inbound,
    /// Out of it.
    Outbound,
    /// Both ways.
    BiDirectional,
    /// Not known.
    Unknown,
}

impl Flow {
    /// Every direction.
    pub const ALL: [Self; 4] = [
        Self::Inbound,
        Self::Outbound,
        Self::BiDirectional,
        Self::Unknown,
    ];

    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::BiDirectional => "bi-directional",
            Self::Unknown => "unknown",
        }
    }
}

/// What formed a document's subject: the components it was formed with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a formula")]
pub struct Formula {
    /// Its reference within the document, where it has one.
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// What the subject was formed with.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<Component>,
    /// Its properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
}

/// What a component or service depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", expecting = "a dependency")]
pub struct Dependency {
    /// It, by its reference.
    #[serde(rename = "ref")]
    pub reference: String,
    /// What it depends on, by their references: written where it is none
    /// too, as CycloneDX says a dependency of nothing.
    #[serde(default)]
    pub depends_on: Vec<String>,
}
