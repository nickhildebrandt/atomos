// SPDX-License-Identifier: Apache-2.0

//! A component and what it is described by: its type, scope, hashes,
//! licences, properties, external references and pedigree, and an
//! organisation by name.

use serde::{Deserialize, Serialize};

/// A component: what a bill lists, a part of what it is of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a component")]
pub struct Component {
    /// Its type.
    #[serde(rename = "type")]
    pub kind: Kind,
    /// Its reference within the document, where it has one.
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Who supplies it, where named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplier: Option<Entity>,
    /// Who made it, where named. Written, never read: the reader passes
    /// over what it does not use.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<Entity>,
    /// Its name.
    pub name: String,
    /// Its version, where it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Whether it is a part of what runs, where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// Its hashes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<Hash>,
    /// Its package URL, where it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// The licences it is under, where said (a project's own font's,
    /// D-20261227-1526-29). Written, never read: the reader passes over
    /// what it does not use.
    #[serde(skip_deserializing, skip_serializing_if = "Vec::is_empty")]
    pub licenses: Vec<Licensed>,
    /// What outside the document it refers to.
    #[serde(
        rename = "externalReferences",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub external_references: Vec<ExternalReference>,
    /// Where it came from, where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pedigree: Option<Pedigree>,
    /// Its properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
    /// The components within it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<Component>,
}

impl Component {
    /// A component of `kind` named `name`, and nothing more said of it.
    #[must_use]
    pub fn new(kind: Kind, name: impl Into<String>) -> Self {
        Self {
            kind,
            reference: None,
            supplier: None,
            manufacturer: None,
            name: name.into(),
            version: None,
            scope: None,
            hashes: Vec::new(),
            purl: None,
            licenses: Vec::new(),
            external_references: Vec::new(),
            pedigree: None,
            properties: Vec::new(),
            components: Vec::new(),
        }
    }
}

/// What a component is: CycloneDX's closed enumeration of its types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A program.
    Application,
    /// A framework.
    Framework,
    /// A library.
    Library,
    /// A container image.
    Container,
    /// A platform software runs on.
    Platform,
    /// An operating system.
    OperatingSystem,
    /// A device.
    Device,
    /// A device's driver.
    DeviceDriver,
    /// Firmware.
    Firmware,
    /// A file.
    File,
    /// A model of machine learning.
    MachineLearningModel,
    /// Data.
    Data,
    /// A cryptographic asset.
    CryptographicAsset,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 13] = [
        Self::Application,
        Self::Framework,
        Self::Library,
        Self::Container,
        Self::Platform,
        Self::OperatingSystem,
        Self::Device,
        Self::DeviceDriver,
        Self::Firmware,
        Self::File,
        Self::MachineLearningModel,
        Self::Data,
        Self::CryptographicAsset,
    ];

    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Framework => "framework",
            Self::Library => "library",
            Self::Container => "container",
            Self::Platform => "platform",
            Self::OperatingSystem => "operating-system",
            Self::Device => "device",
            Self::DeviceDriver => "device-driver",
            Self::Firmware => "firmware",
            Self::File => "file",
            Self::MachineLearningModel => "machine-learning-model",
            Self::Data => "data",
            Self::CryptographicAsset => "cryptographic-asset",
        }
    }
}

/// Whether a component is a part of what runs: CycloneDX's closed
/// enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// It is.
    Required,
    /// It may be.
    Optional,
    /// It is not: what only builds or tests it.
    Excluded,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 3] = [Self::Required, Self::Optional, Self::Excluded];

    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::Excluded => "excluded",
        }
    }
}

/// A hash of a component or of what a reference names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a hash")]
pub struct Hash {
    /// Its algorithm.
    #[serde(rename = "alg")]
    pub algorithm: Algorithm,
    /// Its value, in hexadecimal.
    pub content: String,
}

/// The algorithm of a hash: CycloneDX's closed enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// BLAKE2b-256.
    Blake2b256,
    /// BLAKE2b-384.
    Blake2b384,
    /// BLAKE2b-512.
    Blake2b512,
    /// BLAKE3.
    Blake3,
    /// Streebog-256.
    Streebog256,
    /// Streebog-512.
    Streebog512,
}

impl Algorithm {
    /// Every algorithm.
    pub const ALL: [Self; 14] = [
        Self::Md5,
        Self::Sha1,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Blake2b256,
        Self::Blake2b384,
        Self::Blake2b512,
        Self::Blake3,
        Self::Streebog256,
        Self::Streebog512,
    ];

    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
            Self::Blake2b256 => "BLAKE2b-256",
            Self::Blake2b384 => "BLAKE2b-384",
            Self::Blake2b512 => "BLAKE2b-512",
            Self::Blake3 => "BLAKE3",
            Self::Streebog256 => "Streebog-256",
            Self::Streebog512 => "Streebog-512",
        }
    }
}

/// A component's licence, as CycloneDX's choice of one: an SPDX licence
/// expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Licensed {
    /// The expression.
    pub expression: String,
}

/// A name and its value: CycloneDX's own way of extending it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a property")]
pub struct Property {
    /// Its name.
    pub name: String,
    /// Its value, where it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl Property {
    /// The property `name` of `value`.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: Some(value.into()),
        }
    }
}

/// Where a component came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "a pedigree")]
pub struct Pedigree {
    /// The components it was derived from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<Component>,
}

/// A reference to something outside the document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "an external reference")]
pub struct ExternalReference {
    /// What it refers to: `distribution`, `source-distribution`, `bom`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Where.
    pub url: String,
    /// The hashes of what is there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<Hash>,
}

/// An organisation, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(expecting = "an organization")]
pub struct Entity {
    /// Its name, where said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl Entity {
    /// The organisation `name`.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
        }
    }
}
