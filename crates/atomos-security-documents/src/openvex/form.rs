// SPDX-License-Identifier: Apache-2.0

//! OpenVEX's JSON as it is written, for the members atomos reads: the form
//! serde reads a document into, before anything in it is believed. Every
//! other member is passed over, as CycloneDX's extensions are -- where
//! OpenVEX's schema allows none -- but for a component's hashes, whose
//! algorithms are a closed list that names the bytes a statement is about.

use serde::Deserialize;

/// A document's context alone, read before the rest: what says which
/// version of OpenVEX the document is, before a member another version
/// writes otherwise is read.
#[derive(Debug, Deserialize)]
pub(super) struct Context {
    #[serde(rename = "@context")]
    pub(super) context: Option<String>,
}

/// A document, its context read already.
#[derive(Debug, Deserialize)]
pub(super) struct Document {
    #[serde(rename = "@id")]
    pub(super) id: Option<String>,
    pub(super) author: Option<String>,
    pub(super) role: Option<String>,
    pub(super) timestamp: Option<String>,
    pub(super) last_updated: Option<String>,
    pub(super) version: Option<u64>,
    pub(super) tooling: Option<String>,
    pub(super) statements: Option<Vec<Statement>>,
}

/// A statement.
#[derive(Debug, Deserialize)]
pub(super) struct Statement {
    #[serde(rename = "@id")]
    pub(super) id: Option<String>,
    pub(super) version: Option<u64>,
    pub(super) vulnerability: Option<Named>,
    pub(super) timestamp: Option<String>,
    pub(super) last_updated: Option<String>,
    #[serde(default)]
    pub(super) products: Vec<Component>,
    pub(super) status: Option<String>,
    pub(super) supplier: Option<String>,
    pub(super) status_notes: Option<String>,
    pub(super) justification: Option<String>,
    #[serde(rename = "impact_statement")]
    pub(super) impact: Option<String>,
    #[serde(rename = "action_statement")]
    pub(super) action: Option<String>,
    pub(super) action_statement_timestamp: Option<String>,
}

/// A statement's vulnerability: the structure OpenVEX 0.2.0 writes, or the
/// bare name the versions before it wrote. Told apart by the JSON value's
/// own type as it is read, never by trying each form in turn -- serde's
/// `untagged` would hold the whole value, every member an extension adds
/// among it, in a buffer of its own first, which the count of entries does
/// not bound.
#[derive(Debug)]
pub(super) enum Named {
    /// A name alone, as OpenVEX 0.0.1 wrote it.
    Earlier(String),
    /// The structure of 0.2.0.
    Vulnerability(Vulnerability),
}

impl<'de> Deserialize<'de> for Named {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// Reads either form by the type the value is written as.
        struct Either;
        impl<'de> serde::de::Visitor<'de> for Either {
            type Value = Named;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a vulnerability, or the name of one")
            }
            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Named, E> {
                Ok(Named::Earlier(name.to_owned()))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Named, A::Error> {
                Vulnerability::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(Named::Vulnerability)
            }
        }
        deserializer.deserialize_any(Either)
    }
}

/// A vulnerability.
#[derive(Debug, Deserialize)]
pub(super) struct Vulnerability {
    #[serde(rename = "@id")]
    pub(super) id: Option<String>,
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    #[serde(default)]
    pub(super) aliases: Vec<String>,
}

/// A product: what names it, as [`Identity`] does, and its subcomponents.
/// Written out rather than flattened, which would hold every member of the
/// object in a buffer of serde's before it is read.
#[derive(Debug, Deserialize)]
pub(super) struct Component {
    #[serde(rename = "@id")]
    pub(super) id: Option<String>,
    pub(super) identifiers: Option<Identifiers>,
    pub(super) hashes: Option<Hashes>,
    #[serde(default)]
    pub(super) subcomponents: Vec<Identity>,
}

/// What names a product or a subcomponent: what OpenVEX calls a component.
/// A subcomponent's own subcomponents are none of the specification's, and
/// passed over.
#[derive(Debug, Deserialize)]
pub(super) struct Identity {
    #[serde(rename = "@id")]
    pub(super) id: Option<String>,
    pub(super) identifiers: Option<Identifiers>,
    pub(super) hashes: Option<Hashes>,
}

/// A component's identifiers, by their types.
#[derive(Debug, Deserialize)]
pub(super) struct Identifiers {
    pub(super) purl: Option<String>,
    pub(super) cpe22: Option<String>,
    pub(super) cpe23: Option<String>,
}

/// A component's hashes, by the names of OpenVEX's appendix A: a name
/// beyond them is refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Hashes {
    pub(super) md5: Option<String>,
    pub(super) sha1: Option<String>,
    #[serde(rename = "sha-256")]
    pub(super) sha_256: Option<String>,
    #[serde(rename = "sha-384")]
    pub(super) sha_384: Option<String>,
    #[serde(rename = "sha-512")]
    pub(super) sha_512: Option<String>,
    #[serde(rename = "sha3-224")]
    pub(super) sha3_224: Option<String>,
    #[serde(rename = "sha3-256")]
    pub(super) sha3_256: Option<String>,
    #[serde(rename = "sha3-384")]
    pub(super) sha3_384: Option<String>,
    #[serde(rename = "sha3-512")]
    pub(super) sha3_512: Option<String>,
    #[serde(rename = "blake2s-256")]
    pub(super) blake2s_256: Option<String>,
    #[serde(rename = "blake2b-256")]
    pub(super) blake2b_256: Option<String>,
    #[serde(rename = "blake2b-512")]
    pub(super) blake2b_512: Option<String>,
}
