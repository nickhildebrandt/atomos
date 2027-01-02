// SPDX-License-Identifier: Apache-2.0

//! An OpenVEX document (JSON, the specification's version 0.2.0), read as
//! what a supplier states of vulnerabilities in its products: the one
//! reader of OpenVEX in atomos (decision 0281, R2; roadmap M4.105).
//!
//! What is read:
//! - the document: the `@context` that names its version, its `@id`, its
//!   declared `author` and `role`, its `timestamp` and `last_updated`, its
//!   `version` and `tooling`;
//! - each statement: the vulnerability it is about -- its name, `@id`,
//!   description and the aliases it lists, recorded and never what two
//!   vulnerabilities are joined by, which the feeds alone say (decision
//!   0075) -- its products, each with its subcomponents, its status and
//!   justification in CISA's words ([`crate::statement`], which OpenVEX
//!   writes verbatim), its impact and action statements, its moment and
//!   when it was last updated, its supplier and its notes;
//! - each product and subcomponent by what names it: its `@id`, read as a
//!   package URL where it is one; its identifiers -- a package URL, CPE 2.2
//!   and 2.3 -- and its hashes, by the names of the specification's
//!   appendix A.
//!
//! What is read is held to what the specification requires of it: the
//! document's `@context`, `@id`, `author`, `timestamp`, `version` and at
//! least one statement; each statement's vulnerability by name, its
//! status, a `not_affected` justified or explained by an impact statement,
//! an `affected` with its action statement, a justification for
//! `not_affected` alone, and at least one product -- 0.2.0 has none a
//! document hands down to its statements, and a document read alone
//! encapsulates in nothing that could; each product and subcomponent named
//! by an `@id` or identifiers. A statement's moment is its own
//! `timestamp`, or else the document's (the specification's "Inheritance
//! Flow"). Every other member is passed over, as CycloneDX's extensions
//! are -- OpenVEX's schema allows none, and a later OpenVEX, or a tool's
//! own member, still reads -- but for a hash of a name the appendix does
//! not know, which is refused: a hash names the bytes a statement is
//! about, and one atomos cannot judge is not taken as said.
//!
//! **Always a third party's.** atomos writes no OpenVEX (decision 0281, Q3
//! (a); F-E4): whoever wrote a document atomos reads, it is a supplier's or
//! a tool's ([`Writer::ThirdParty`]), its author declared and unverified
//! ([`Authorship::Unverified`]) whatever it calls itself.
//!
//! [`read`] reads it bounded -- its size ([`BYTES`]) and its entries
//! ([`ENTRIES`]), counted over its bytes before anything of it is built.

mod form;

use std::fmt;
use std::time::SystemTime;

use crate::evidence::{Authorship, Digest, Format, Origin, Unwritten, Writer};
use crate::purl::{self, Purl};
use crate::statement::{self, Justification, Status, Unjustified};

/// The most a document may be, in bytes: a supplier's statements on every
/// vulnerability of a large product's releases are a few megabytes.
pub const BYTES: usize = 64 << 20;

/// How many entries a document may hold: every element of every array --
/// statements, their products, subcomponents and aliases -- counted over
/// its bytes before anything of it is built. A statement holds three to
/// ten.
pub const ENTRIES: usize = 1 << 20;

/// The `@context`s read: 0.2.0's own, and the unversioned one the
/// specification's examples name, "fixed before 1.0 is released".
pub const CONTEXTS: [&str; 2] = ["https://openvex.dev/ns/v0.2.0", "https://openvex.dev/ns"];

/// The version of the specification read.
pub const VERSION: &str = "0.2.0";

/// CISA's four statuses, as OpenVEX writes them.
const STATUSES: [Status; 4] = [
    Status::NotAffected,
    Status::Affected,
    Status::Fixed,
    Status::UnderInvestigation,
];

/// The bounds a document is read within.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    bytes: usize,
    entries: usize,
}

/// [`BYTES`] and [`ENTRIES`].
const BOUNDS: Bounds = Bounds {
    bytes: BYTES,
    entries: ENTRIES,
};

/// A document, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Where it comes from: always a third party's, its author unverified.
    pub origin: Origin,
    /// Its `@id`, the IRI it names itself by.
    pub id: String,
    /// Its version: 1 and up.
    pub version: u64,
    /// The role its author declares, where it does.
    pub role: Option<String>,
    /// How it says it was made, where it says.
    pub tooling: Option<String>,
    /// Its statements, in its order.
    pub statements: Vec<Statement>,
}

/// A statement: the status of a vulnerability in products.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Its `@id`, where it has one.
    pub id: Option<String>,
    /// Its version, where it names one, as written: 0 and up, 0 the
    /// version of a statement that names none (OpenVEX 0.2.0).
    pub version: Option<u64>,
    /// The vulnerability it is about.
    pub vulnerability: Vulnerability,
    /// When what it states was known to be true: its own `timestamp`, or
    /// else the document's.
    pub moment: SystemTime,
    /// When it was last updated, where it says.
    pub last_updated: Option<SystemTime>,
    /// The products it is about: one at least.
    pub products: Vec<Product>,
    /// What it states, in CISA's words.
    pub statement: statement::Statement,
    /// Why the products are not affected, in words, where it says.
    pub impact: Option<String>,
    /// What to do about an affected product, where it says: always, for
    /// `affected`.
    pub action: Option<String>,
    /// When the action statement was issued, where it says.
    pub action_moment: Option<SystemTime>,
    /// The supplier it names, as declared.
    pub supplier: Option<String>,
    /// How its status was determined, as it says.
    pub notes: Option<String>,
}

/// A vulnerability, as a statement names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vulnerability {
    /// Its `@id`, where it has one.
    pub id: Option<String>,
    /// Its name: `CVE-2023-1255`.
    pub name: String,
    /// What it is, in words, where said.
    pub description: Option<String>,
    /// The names the statement says are the same vulnerability's:
    /// recorded, and never what two vulnerabilities are joined by, which
    /// the feeds alone say (decision 0075).
    pub aliases: Vec<String>,
}

/// A product a statement is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product {
    /// What names it.
    pub identity: Identity,
    /// Its subcomponents the statement is about: where the vulnerability
    /// originates.
    pub subcomponents: Vec<Identity>,
}

/// What names a product or a subcomponent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Its `@id`, as written, where it has one.
    pub id: Option<String>,
    /// Its package URL: its identifiers' `purl`, or its `@id` where that is
    /// one.
    pub purl: Option<Purl>,
    /// Its CPE 2.2, as written.
    pub cpe22: Option<String>,
    /// Its CPE 2.3, as written.
    pub cpe23: Option<String>,
    /// Its hashes, in the order of [`Algorithm::ALL`].
    pub hashes: Vec<Hash>,
}

impl Identity {
    /// Its SHA-256, where it names one: what binds a statement to bytes.
    #[must_use]
    pub fn sha256(&self) -> Option<Digest> {
        self.hashes
            .iter()
            .find(|hash| hash.algorithm == Algorithm::Sha256)
            .and_then(|hash| hash.content.parse().ok())
    }
}

/// A hash of a product or a subcomponent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hash {
    /// Its algorithm.
    pub algorithm: Algorithm,
    /// Its value, as written.
    pub content: String,
}

/// The algorithm of a hash: the names of OpenVEX's appendix A, after
/// IANA's textual names of hash functions.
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
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// BLAKE2s-256.
    Blake2s256,
    /// BLAKE2b-256.
    Blake2b256,
    /// BLAKE2b-512.
    Blake2b512,
}

impl Algorithm {
    /// Every algorithm, in the appendix's order.
    pub const ALL: [Self; 12] = [
        Self::Md5,
        Self::Sha1,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Blake2s256,
        Self::Blake2b256,
        Self::Blake2b512,
    ];

    /// The name OpenVEX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
            Self::Sha3_224 => "sha3-224",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_384 => "sha3-384",
            Self::Sha3_512 => "sha3-512",
            Self::Blake2s256 => "blake2s-256",
            Self::Blake2b256 => "blake2b-256",
            Self::Blake2b512 => "blake2b-512",
        }
    }
}

/// Where in a statement a product or a subcomponent is, each counted from
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The product.
    pub product: usize,
    /// The subcomponent of it, where it is one.
    pub subcomponent: Option<usize>,
}

/// `product 2`, `subcomponent 1 of product 2`.
impl fmt::Display for Place {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.subcomponent {
            None => write!(formatter, "product {}", self.product),
            Some(subcomponent) => write!(
                formatter,
                "subcomponent {subcomponent} of product {}",
                self.product
            ),
        }
    }
}

/// Why a document is no OpenVEX atomos reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is larger than any document read.
    #[error("it is {bytes} bytes, more than the {limit} an OpenVEX document is read to")]
    Large {
        /// How large it is.
        bytes: usize,
        /// The most read.
        limit: usize,
    },
    /// It holds more entries than read.
    #[error("it holds more than {limit} entries")]
    Many {
        /// The most read.
        limit: usize,
    },
    /// It is no JSON, or not of OpenVEX's shape.
    #[error("it is no OpenVEX document: {why}")]
    Unread {
        /// What the reader said.
        why: String,
    },
    /// It lacks a member the specification requires.
    #[error("it names no `{0}`, which OpenVEX 0.2.0 requires")]
    Missing(&'static str),
    /// Its `@context` is none of those read.
    #[error(
        "its @context is `{0}`, and OpenVEX is read in version 0.2.0, by \
         `https://openvex.dev/ns/v0.2.0` or `https://openvex.dev/ns`"
    )]
    Context(String),
    /// Its version is below the first.
    #[error("its version is {0}, and OpenVEX counts a document's versions from 1")]
    Version(u64),
    /// A moment it names is none RFC 3339 writes, or one whose RFC 9557
    /// suffix refuses it.
    #[error("its moment `{0}` names no moment")]
    Moment(String, #[source] atomos_timestamp::Refusal),
    /// It holds no statement.
    #[error("it holds no statement, and OpenVEX 0.2.0 requires one at least")]
    Statementless,
    /// A statement of it is refused.
    #[error("its statement {number}")]
    Statement {
        /// The statement, counted from one.
        number: usize,
        /// Why it is refused.
        #[source]
        refusal: Refusal,
    },
}

/// Why a statement is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// It lacks a member the specification requires.
    #[error("it names no `{0}`, which OpenVEX 0.2.0 requires")]
    Missing(&'static str),
    /// Its vulnerability is a bare name, as the versions before 0.2.0 wrote
    /// it.
    #[error(
        "its vulnerability is the name `{0}` alone, as OpenVEX before 0.2.0 wrote it: 0.2.0, \
         which names it in a structure, is read"
    )]
    Earlier(String),
    /// Its status is none of CISA's.
    #[error(
        "its status `{0}` is none of CISA's four: not_affected, affected, fixed, \
         under_investigation"
    )]
    Status(String),
    /// Its justification is none of CISA's.
    #[error("its justification")]
    Justification(#[source] Unjustified),
    /// It states `not_affected` with no reason.
    #[error(
        "it states `not_affected` with neither a justification nor an impact statement, one of \
         which OpenVEX requires"
    )]
    Unjustified,
    /// It states `affected` with no action.
    #[error("it states `affected` with no action statement, which OpenVEX requires")]
    Unactioned,
    /// It justifies another status than `not_affected`.
    #[error("it justifies the status `{0}`, and a justification is `not_affected`'s alone")]
    Misplaced(&'static str),
    /// It names no product.
    #[error(
        "it names no product, which a statement is about: OpenVEX 0.2.0 has none a document \
         hands down"
    )]
    Productless,
    /// A product or a subcomponent is named by nothing.
    #[error("its {0} is named by neither an `@id` nor identifiers")]
    Unidentified(Place),
    /// A product's or a subcomponent's identifiers name none of OpenVEX's.
    #[error("the identifiers of its {0} name no purl, cpe22 or cpe23")]
    Identifierless(Place),
    /// A product's or a subcomponent's package URL does not read.
    #[error("the package URL `{text}` of its {place}")]
    Purl {
        /// The product or subcomponent.
        place: Place,
        /// The package URL, as written.
        text: String,
        /// Why it does not read.
        #[source]
        error: purl::Error,
    },
    /// A product or a subcomponent named by two package URLs.
    #[error("its {0} is named by two package URLs, by its `@id` and its identifiers, that differ")]
    Purls(Place),
    /// A product's or a subcomponent's SHA-256 does not read.
    #[error("the sha-256 of its {place}")]
    Digest {
        /// The product or subcomponent.
        place: Place,
        /// Why it does not read.
        #[source]
        error: Unwritten,
    },
    /// A moment it names is none RFC 3339 writes, or one whose RFC 9557
    /// suffix refuses it.
    #[error("its moment `{0}` names no moment")]
    Moment(String, #[source] atomos_timestamp::Refusal),
}

/// The OpenVEX document `input` holds, bounded, read as a third party's.
///
/// # Errors
///
/// [`Error`], for a document that is no OpenVEX 0.2.0, one that lacks what
/// the specification requires or states what it forbids, or one past a
/// bound.
pub fn read(input: &[u8]) -> Result<Document, Error> {
    within(input, BOUNDS)
}

/// The OpenVEX document `input` holds, within `bounds`.
fn within(input: &[u8], bounds: Bounds) -> Result<Document, Error> {
    if input.len() > bounds.bytes {
        return Err(Error::Large {
            bytes: input.len(),
            limit: bounds.bytes,
        });
    }
    crate::bounds::entries(input, bounds.entries).map_err(|_| Error::Many {
        limit: bounds.entries,
    })?;
    let unread = |error: atomos_json::Error| Error::Unread {
        why: atomos_error::said(&error),
    };
    match atomos_json::from_slice::<form::Context>(input)
        .map_err(unread)?
        .context
    {
        None => return Err(Error::Missing("@context")),
        Some(context) if !CONTEXTS.contains(&context.as_str()) => {
            return Err(Error::Context(context));
        }
        Some(_) => {}
    }
    let document = atomos_json::from_slice::<form::Document>(input).map_err(unread)?;
    let id = document.id.ok_or(Error::Missing("@id"))?;
    let author = document.author.ok_or(Error::Missing("author"))?;
    let timestamp = document
        .timestamp
        .ok_or(Error::Missing("timestamp"))
        .and_then(|text| moment(&text).map_err(|refusal| Error::Moment(text, refusal)))?;
    let last_updated = document
        .last_updated
        .map(|text| moment(&text).map_err(|refusal| Error::Moment(text, refusal)))
        .transpose()?;
    let version = match document.version {
        None => return Err(Error::Missing("version")),
        Some(0) => return Err(Error::Version(0)),
        Some(version) => version,
    };
    let written = document.statements.ok_or(Error::Missing("statements"))?;
    if written.is_empty() {
        return Err(Error::Statementless);
    }
    let statements = written
        .into_iter()
        .enumerate()
        .map(|(index, statement)| {
            stated(statement, timestamp).map_err(|refusal| Error::Statement {
                number: index + 1,
                refusal,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Document {
        origin: Origin {
            format: Format::OpenVex {
                version: VERSION.to_owned(),
            },
            sha256: Digest::of(input),
            writer: Writer::ThirdParty,
            authorship: Authorship::Unverified,
            authors: vec![author],
            supplier: None,
            moment: Some(last_updated.map_or(timestamp, |updated| updated.max(timestamp))),
        },
        id,
        version,
        role: document.role,
        tooling: document.tooling,
        statements,
    })
}

/// The moment `text` names, as RFC 3339 writes one at any offset and to any
/// fraction of a second, RFC 9557's suffix after it acted on, read by the
/// one reader of a date-time another writes (roadmap M3.422).
fn moment(text: &str) -> Result<SystemTime, atomos_timestamp::Refusal> {
    atomos_timestamp::read(text).map(atomos_timestamp::DateTime::system_time)
}

/// The statement `written`, its moment the document's `timestamp` where it
/// names none of its own.
fn stated(written: form::Statement, timestamp: SystemTime) -> Result<Statement, Refusal> {
    let vulnerability = match written.vulnerability {
        None => return Err(Refusal::Missing("vulnerability")),
        Some(form::Named::Earlier(name)) => return Err(Refusal::Earlier(name)),
        Some(form::Named::Vulnerability(vulnerability)) => vulnerability,
    };
    let name = vulnerability
        .name
        .filter(|name| !name.is_empty())
        .ok_or(Refusal::Missing("vulnerability.name"))?;
    let status = match written.status {
        None => return Err(Refusal::Missing("status")),
        Some(word) => STATUSES
            .into_iter()
            .find(|status| status.word() == word)
            .ok_or(Refusal::Status(word))?,
    };
    let justification = written
        .justification
        .map(|word| word.parse::<Justification>())
        .transpose()
        .map_err(Refusal::Justification)?;
    if justification.is_some() && status != Status::NotAffected {
        return Err(Refusal::Misplaced(status.word()));
    }
    if status == Status::NotAffected && justification.is_none() && written.impact.is_none() {
        return Err(Refusal::Unjustified);
    }
    if status == Status::Affected && written.action.is_none() {
        return Err(Refusal::Unactioned);
    }
    if written.products.is_empty() {
        return Err(Refusal::Productless);
    }
    let products = written
        .products
        .into_iter()
        .enumerate()
        .map(|(index, product)| {
            let product_place = Place {
                product: index + 1,
                subcomponent: None,
            };
            let identity = identified(
                (product.id, product.identifiers, product.hashes),
                product_place,
            )?;
            let subcomponents = product
                .subcomponents
                .into_iter()
                .enumerate()
                .map(|(index, subcomponent)| {
                    identified(
                        (
                            subcomponent.id,
                            subcomponent.identifiers,
                            subcomponent.hashes,
                        ),
                        Place {
                            subcomponent: Some(index + 1),
                            ..product_place
                        },
                    )
                })
                .collect::<Result<_, _>>()?;
            Ok(Product {
                identity,
                subcomponents,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Statement {
        id: written.id,
        version: written.version,
        vulnerability: Vulnerability {
            id: vulnerability.id,
            name,
            description: vulnerability.description,
            aliases: vulnerability.aliases,
        },
        moment: stated_moment(written.timestamp)?.unwrap_or(timestamp),
        last_updated: stated_moment(written.last_updated)?,
        products,
        statement: statement::Statement {
            status,
            justification,
        },
        impact: written.impact,
        action: written.action,
        action_moment: stated_moment(written.action_statement_timestamp)?,
        supplier: written.supplier,
        notes: written.status_notes,
    })
}

/// The moment a statement's `text` names, where it names one.
fn stated_moment(text: Option<String>) -> Result<Option<SystemTime>, Refusal> {
    text.map(|text| moment(&text).map_err(|refusal| Refusal::Moment(text, refusal)))
        .transpose()
}

/// What names a product or a subcomponent at `place`: its `@id`, its
/// identifiers and its hashes, as written.
fn identified(
    (id, identifiers, hashes): (
        Option<String>,
        Option<form::Identifiers>,
        Option<form::Hashes>,
    ),
    place: Place,
) -> Result<Identity, Refusal> {
    if id.is_none() && identifiers.is_none() {
        return Err(Refusal::Unidentified(place));
    }
    let purl_of = |text: &str| {
        purl::read(text).map_err(|error| Refusal::Purl {
            place,
            text: text.to_owned(),
            error,
        })
    };
    let by_id = id
        .as_deref()
        .filter(|id| id.starts_with("pkg:"))
        .map(purl_of)
        .transpose()?;
    let (by_identifiers, cpe22, cpe23) = match identifiers {
        None => (None, None, None),
        Some(form::Identifiers {
            purl: None,
            cpe22: None,
            cpe23: None,
        }) => return Err(Refusal::Identifierless(place)),
        Some(identifiers) => (
            identifiers.purl.as_deref().map(purl_of).transpose()?,
            identifiers.cpe22,
            identifiers.cpe23,
        ),
    };
    let purl = match (by_id, by_identifiers) {
        (Some(by_id), Some(by_identifiers)) if by_id != by_identifiers => {
            return Err(Refusal::Purls(place));
        }
        (by_id, by_identifiers) => by_identifiers.or(by_id),
    };
    let hashes = hashes.map_or_default(hashed);
    if let Some(sha256) = hashes
        .iter()
        .find(|hash| hash.algorithm == Algorithm::Sha256)
    {
        sha256
            .content
            .parse::<Digest>()
            .map_err(|error| Refusal::Digest { place, error })?;
    }
    Ok(Identity {
        id,
        purl,
        cpe22,
        cpe23,
        hashes,
    })
}

/// The hashes `written` names, in the order of [`Algorithm::ALL`].
fn hashed(written: form::Hashes) -> Vec<Hash> {
    let form::Hashes {
        md5,
        sha1,
        sha_256,
        sha_384,
        sha_512,
        sha3_224,
        sha3_256,
        sha3_384,
        sha3_512,
        blake2s_256,
        blake2b_256,
        blake2b_512,
    } = written;
    Algorithm::ALL
        .into_iter()
        .zip([
            md5,
            sha1,
            sha_256,
            sha_384,
            sha_512,
            sha3_224,
            sha3_256,
            sha3_384,
            sha3_512,
            blake2s_256,
            blake2b_256,
            blake2b_512,
        ])
        .filter_map(|(algorithm, content)| content.map(|content| Hash { algorithm, content }))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use atomos_json::{Value, json};
    use proptest::prelude::{any, proptest};

    use super::{
        Algorithm, Bounds, CONTEXTS, Document, Error, Place, Refusal, STATUSES, moment, read,
        within,
    };
    use crate::evidence::{Authorship, Digest, Writer};
    use crate::statement::{Justification, Status};

    /// A SHA-256, as a document writes it.
    const SHA256: &str = "402fa523b96591d4450ace90e32d9f779fcfd938903e1c5bf9d3701860b8f856";

    /// A document of one statement, `statement`'s members over a `fixed`
    /// one's of one product.
    fn document(statement: &Value) -> Value {
        let mut stated = json!({"vulnerability": {"name": "CVE-2023-12345"},
                                "products": [{"@id": "pkg:golang/example.com/shop@v1.2.3"}],
                                "status": "fixed"});
        for (key, value) in statement.as_object().expect("members") {
            stated[key] = value.clone();
        }
        json!({"@context": "https://openvex.dev/ns/v0.2.0",
               "@id": "https://example.invalid/vex/1",
               "author": "Example Supplier",
               "timestamp": "2026-12-20T10:00:00Z",
               "version": 1,
               "statements": [stated]})
    }

    /// The document `value` writes, read.
    fn read_value(value: &Value) -> Result<Document, Error> {
        read(value.to_string().as_bytes())
    }

    /// The refusal of the one statement of the document `value` writes.
    fn refusal(value: &Value) -> Option<Refusal> {
        match read_value(value) {
            Err(Error::Statement { number: 1, refusal }) => Some(refusal),
            _ => None,
        }
    }

    /// Why the one reader of a date-time refuses `text`.
    fn unread(text: &str) -> atomos_timestamp::Refusal {
        atomos_timestamp::read(text).expect_err("no moment")
    }

    /// The moment RFC 3339's `text` names.
    fn at(text: &str) -> SystemTime {
        moment(text).expect("a moment")
    }

    #[test]
    fn every_status_justification_and_statement_is_judged_as_the_specification_says() {
        // Requirement: a statement's status holds what OpenVEX and CISA
        // require of it: `not_affected` a justification or an impact
        // statement, `affected` an action statement, a justification
        // `not_affected`'s alone (decision 0281, R1, R2). Technique: a
        // decision table, every status by every justification and none by
        // an impact statement or none by an action statement or none.
        // Oracle: the specification's rules, as its schema writes them.
        let justifications = std::iter::once(None).chain(Justification::ALL.map(Some));
        for status in STATUSES {
            for justification in justifications.clone() {
                for impact in [None, Some("the code is not built")] {
                    for action in [None, Some("update to 1.2.4")] {
                        let mut members = json!({"status": status.word()});
                        if let Some(justification) = justification {
                            members["justification"] = json!(justification.word());
                        }
                        if let Some(impact) = impact {
                            members["impact_statement"] = json!(impact);
                        }
                        if let Some(action) = action {
                            members["action_statement"] = json!(action);
                        }
                        let expected = if justification.is_some() && status != Status::NotAffected {
                            Some(Refusal::Misplaced(status.word()))
                        } else if status == Status::NotAffected
                            && justification.is_none()
                            && impact.is_none()
                        {
                            Some(Refusal::Unjustified)
                        } else if status == Status::Affected && action.is_none() {
                            Some(Refusal::Unactioned)
                        } else {
                            None
                        };
                        let value = document(&members);
                        let case = format!("{members}");
                        if let Some(expected) = expected {
                            assert_eq!(refusal(&value), Some(expected), "{case}");
                        } else {
                            let read = read_value(&value).expect(&case);
                            let statement = &read.statements[0];
                            assert_eq!(statement.statement.status, status, "{case}");
                            assert_eq!(statement.statement.justification, justification);
                            assert_eq!(statement.impact.as_deref(), impact);
                            assert_eq!(statement.action.as_deref(), action);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_word_that_is_none_of_cisa_s_refuses_the_statement() {
        // Requirement: statuses and justifications are CISA's words alone
        // (decision 0281, R1). Technique: partitions -- a status of
        // CycloneDX's, a justification of CycloneDX's. Oracle: CISA's four
        // statuses and five justifications.
        assert_eq!(
            refusal(&document(&json!({"status": "exploitable"}))),
            Some(Refusal::Status("exploitable".to_owned()))
        );
        assert!(matches!(
            refusal(&document(&json!({"status": "not_affected",
                                      "justification": "code_not_reachable"}))),
            Some(Refusal::Justification(_))
        ));
        assert_eq!(
            Refusal::Status("x".to_owned()).to_string(),
            "its status `x` is none of CISA's four: not_affected, affected, fixed, \
             under_investigation"
        );
    }

    #[test]
    fn every_member_the_specification_requires_is_required() {
        // Requirement: a document is held to the members OpenVEX 0.2.0
        // requires and atomos uses (decision 0281, R2). Technique: each
        // required member taken out in turn. Oracle: the schema's
        // `required`, the document's and the statement's.
        for member in [
            "@context",
            "@id",
            "author",
            "timestamp",
            "version",
            "statements",
        ] {
            let mut value = document(&json!({}));
            value.as_object_mut().expect("members").remove(member);
            assert_eq!(
                read_value(&value).err(),
                Some(Error::Missing(member)),
                "{member}"
            );
        }
        for member in ["vulnerability", "status"] {
            let mut value = document(&json!({}));
            value["statements"][0]
                .as_object_mut()
                .expect("members")
                .remove(member);
            assert_eq!(refusal(&value), Some(Refusal::Missing(member)), "{member}");
        }
        for name in [json!({}), json!({"name": ""})] {
            assert_eq!(
                refusal(&document(&json!({"vulnerability": name}))),
                Some(Refusal::Missing("vulnerability.name"))
            );
        }
        let mut empty = document(&json!({}));
        empty["statements"] = json!([]);
        assert_eq!(read_value(&empty).err(), Some(Error::Statementless));
        let mut first = document(&json!({}));
        first["version"] = json!(0);
        assert_eq!(read_value(&first).err(), Some(Error::Version(0)));
        first["version"] = json!(-1);
        assert!(matches!(read_value(&first), Err(Error::Unread { .. })));
        assert_eq!(
            Error::Missing("author").to_string(),
            "it names no `author`, which OpenVEX 0.2.0 requires"
        );
    }

    #[test]
    fn the_context_names_the_version_read() {
        // Requirement: a document is read as OpenVEX 0.2.0 only where its
        // `@context` says it is, and the form before it is refused naming
        // 0.2.0 (decision 0281, R2). Technique: partitions of the context,
        // and 0.0.1's bare vulnerability under 0.2.0's context. Oracle: the
        // specification's contexts.
        for context in CONTEXTS {
            let mut value = document(&json!({}));
            value["@context"] = json!(context);
            assert!(read_value(&value).is_ok(), "{context}");
        }
        for context in [
            "https://openvex.dev/ns/v0.0.1",
            "https://example.invalid/ns",
        ] {
            let mut value = document(&json!({}));
            value["@context"] = json!(context);
            assert_eq!(
                read_value(&value).err(),
                Some(Error::Context(context.to_owned()))
            );
        }
        assert_eq!(
            refusal(&document(&json!({"vulnerability": "CVE-2023-12345"}))),
            Some(Refusal::Earlier("CVE-2023-12345".to_owned()))
        );
        // A vulnerability of neither form: refused as unread, by what is
        // read there.
        let neither = read_value(&document(&json!({"vulnerability": 5})));
        assert!(
            matches!(&neither, Err(Error::Unread { why })
                if why.contains("a vulnerability, or the name of one")),
            "{neither:?}"
        );
        assert_eq!(
            Refusal::Earlier("CVE-1".to_owned()).to_string(),
            "its vulnerability is the name `CVE-1` alone, as OpenVEX before 0.2.0 wrote it: \
             0.2.0, which names it in a structure, is read"
        );
    }

    #[test]
    fn a_statement_s_moment_cascades_from_the_document_and_the_document_s_is_its_latest() {
        // Requirement: a statement's moment is its own timestamp, or else
        // the document's; the document is current by the later of its
        // timestamp and its last update (OpenVEX 0.2.0, "Inheritance Flow";
        // decision 0147). Technique: partitions of each timestamp named or
        // not, the last update before and after the timestamp. Oracle: the
        // specification's inheritance, and the later moment.
        let read = read_value(&document(&json!({}))).expect("a document");
        assert_eq!(read.statements[0].moment, at("2026-12-20T10:00:00Z"));
        assert_eq!(read.origin.moment, Some(at("2026-12-20T10:00:00Z")));
        let own = read_value(&document(&json!({"timestamp": "2026-12-01T08:00:00+01:00",
                                               "last_updated": "2026-12-02T08:00:00Z"})))
        .expect("a document");
        assert_eq!(own.statements[0].moment, at("2026-12-01T07:00:00Z"));
        assert_eq!(
            own.statements[0].last_updated,
            Some(at("2026-12-02T08:00:00Z"))
        );
        for (updated, latest) in [
            ("2026-12-24T10:00:00Z", "2026-12-24T10:00:00Z"),
            ("2026-12-01T10:00:00Z", "2026-12-20T10:00:00Z"),
        ] {
            let mut value = document(&json!({}));
            value["last_updated"] = json!(updated);
            assert_eq!(
                read_value(&value).expect("a document").origin.moment,
                Some(at(latest))
            );
        }
        let actioned = read_value(&document(&json!({"status": "affected",
            "action_statement": "update", "action_statement_timestamp": "2026-12-21T00:00:00Z"})))
        .expect("a document");
        assert_eq!(
            actioned.statements[0].action_moment,
            Some(at("2026-12-21T00:00:00Z"))
        );
        let mut late = document(&json!({}));
        late["timestamp"] = json!("yesterday");
        assert_eq!(
            read_value(&late).err(),
            Some(Error::Moment("yesterday".to_owned(), unread("yesterday")))
        );
        let mut updated_late = document(&json!({}));
        updated_late["last_updated"] = json!("2026-12-24");
        assert_eq!(
            read_value(&updated_late).err(),
            Some(Error::Moment("2026-12-24".to_owned(), unread("2026-12-24")))
        );
        assert_eq!(
            refusal(&document(&json!({"timestamp": "soon"}))),
            Some(Refusal::Moment("soon".to_owned(), unread("soon")))
        );
    }

    #[test]
    fn a_document_dated_the_end_of_9999_is_read_as_that_moment() {
        // Requirement: a document whose timestamp is the end of 9999, which
        // producers write for "never", is read as that moment, and its
        // statements with it, where jiff's own parser refused it and the
        // VEX went unread (REQ-FORMAT-310; decision 0107's amendment of
        // 2027-01-01). Technique: boundary, the last second RFC 3339
        // writes. Oracle: specification, RFC 3339 section 5.6:
        // 253,402,300,799 seconds after 1970.
        let mut value = document(&json!({}));
        value["timestamp"] = json!("9999-12-31T23:59:59Z");
        let read = read_value(&value).expect("a document of 9999");
        let since = read.statements[0]
            .moment
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970");
        assert_eq!(
            (since.as_secs(), since.subsec_nanos()),
            (253_402_300_799, 0)
        );
        assert_eq!(read.origin.moment, Some(read.statements[0].moment));
    }

    #[test]
    fn a_product_is_named_by_its_id_its_identifiers_and_its_hashes() {
        // Requirement: each product and subcomponent is named by an `@id`
        // or identifiers, a package URL read where it is one, its SHA-256
        // read as a digest (decision 0281, R2; M4.105). Technique:
        // partitions of what names it. Oracle: the specification's Product
        // Data Structure, and its example product struct.
        let product = json!({
            "@id": "pkg:apk/wolfi/product@1.23.0-r1?arch=armv7",
            "identifiers": {"purl": "pkg:apk/wolfi/product@1.23.0-r1?arch=armv7",
                            "cpe23": "cpe:2.3:a:apache:log4j:2.4:-:*:*:*:*:*:*",
                            "cpe22": "cpe:/a:apache:log4j:2.4:-"},
            "hashes": {"sha-256": SHA256, "sha-512": "d2eb"},
            "subcomponents": [{"@id": "https://example.invalid/component/1"},
                              {"identifiers": {"purl": "pkg:golang/golang.org/x/net@v0.1.0"},
                               "subcomponents": [{"@id": "passed over"}]}]});
        let read = read_value(&document(&json!({"products": [product]}))).expect("a document");
        let product = &read.statements[0].products[0];
        let identity = &product.identity;
        assert_eq!(
            identity.purl.as_ref().map(|purl| purl.name.as_str()),
            Some("product")
        );
        assert_eq!(identity.cpe22.as_deref(), Some("cpe:/a:apache:log4j:2.4:-"));
        assert_eq!(
            identity.cpe23.as_deref(),
            Some("cpe:2.3:a:apache:log4j:2.4:-:*:*:*:*:*:*")
        );
        assert_eq!(identity.sha256(), SHA256.parse::<Digest>().ok());
        assert_eq!(
            identity
                .hashes
                .iter()
                .map(|hash| hash.algorithm)
                .collect::<Vec<_>>(),
            [Algorithm::Sha256, Algorithm::Sha512]
        );
        let [first, second] = product.subcomponents.as_slice() else {
            panic!("two subcomponents");
        };
        assert_eq!(
            first.id.as_deref(),
            Some("https://example.invalid/component/1")
        );
        assert_eq!(first.purl, None, "an IRI that is no package URL");
        assert_eq!(first.sha256(), None);
        assert_eq!(
            second.purl.as_ref().map(|purl| purl.name.as_str()),
            Some("net")
        );
        let uppercase =
            json!({"@id": "pkg:generic/a", "hashes": {"sha-256": SHA256.to_uppercase()}});
        let read = read_value(&document(&json!({"products": [uppercase]}))).expect("a document");
        assert_eq!(
            read.statements[0].products[0].identity.sha256(),
            SHA256.parse::<Digest>().ok()
        );
    }

    #[test]
    fn a_product_named_by_nothing_or_falsely_refuses_its_statement() {
        // Requirement: a statement is about products it names, each named
        // so that it can be found (decision 0281, R2, R4). Technique:
        // partitions -- no product, one named by nothing, identifiers that
        // name nothing, a package URL that does not read, two package URLs
        // that differ, a SHA-256 that is no digest, a hash of a name the
        // specification does not know. Oracle: the specification's rules
        // and its appendix A.
        let products = |products: Value| document(&json!({"products": products}));
        let product = Place {
            product: 1,
            subcomponent: None,
        };
        let subcomponent = Place {
            product: 1,
            subcomponent: Some(2),
        };
        assert_eq!(refusal(&products(json!([]))), Some(Refusal::Productless));
        assert_eq!(
            refusal(&products(json!([{"hashes": {"sha-256": SHA256}}]))),
            Some(Refusal::Unidentified(product))
        );
        assert_eq!(
            refusal(&products(
                json!([{"@id": "a", "subcomponents": [{"@id": "b"}, {}]}])
            )),
            Some(Refusal::Unidentified(subcomponent))
        );
        assert_eq!(
            refusal(&products(json!([{"identifiers": {}}]))),
            Some(Refusal::Identifierless(product))
        );
        assert!(matches!(
            refusal(&products(json!([{"@id": "pkg:"}]))),
            Some(Refusal::Purl { place, text, .. }) if place == product && text == "pkg:"
        ));
        assert!(matches!(
            refusal(&products(json!([{"@id": "a", "subcomponents": [
                {"@id": "b"}, {"identifiers": {"purl": "pkg:%zz/x"}}]}]))),
            Some(Refusal::Purl { place, .. }) if place == subcomponent
        ));
        assert_eq!(
            refusal(&products(json!([{"@id": "pkg:generic/a@1",
                                      "identifiers": {"purl": "pkg:generic/a@2"}}]))),
            Some(Refusal::Purls(product))
        );
        assert!(
            read_value(&products(json!([{"@id": "pkg:generic/a@1",
                                         "identifiers": {"purl": "pkg:generic/a@1"}}])))
            .is_ok(),
            "one package URL, written twice"
        );
        assert!(matches!(
            refusal(&products(json!([{"@id": "a", "hashes": {"sha-256": "abc"}}]))),
            Some(Refusal::Digest { place, .. }) if place == product
        ));
        let unknown = read_value(&products(
            json!([{"@id": "a", "hashes": {"sha-224": "abc"}}]),
        ));
        assert!(
            matches!(&unknown, Err(Error::Unread { why })
                if why.contains("unknown field") && !why.contains("sha-224")),
            "{unknown:?}"
        );
        // The refusal names every hash label the appendix takes (the
        // coordinator's answer to the block's question 2, 2026-12-27).
        let Err(Error::Unread { why }) = &unknown else {
            panic!("{unknown:?}");
        };
        for algorithm in Algorithm::ALL {
            assert!(
                why.contains(&format!("`{}`", algorithm.word())),
                "{}: {why}",
                algorithm.word()
            );
        }
        assert_eq!(
            Refusal::Unidentified(subcomponent).to_string(),
            "its subcomponent 2 of product 1 is named by neither an `@id` nor identifiers"
        );
        assert_eq!(
            Refusal::Unidentified(product).to_string(),
            "its product 1 is named by neither an `@id` nor identifiers"
        );
    }

    #[test]
    fn every_hash_of_the_appendix_reads_by_its_name() {
        // Requirement: a hash's algorithm is one of OpenVEX's appendix A
        // (decision 0281, R2). Technique: every value. Oracle: the
        // appendix's table of hash labels.
        for algorithm in Algorithm::ALL {
            let content = if algorithm == Algorithm::Sha256 {
                SHA256
            } else {
                "00"
            };
            let product = json!({"@id": "a", "hashes": {algorithm.word(): content}});
            let read = read_value(&document(&json!({"products": [product]}))).expect("a hash");
            let hashes = &read.statements[0].products[0].identity.hashes;
            assert_eq!(hashes.len(), 1);
            assert_eq!(
                (hashes[0].algorithm, hashes[0].content.as_str()),
                (algorithm, content)
            );
        }
    }

    #[test]
    fn a_document_cannot_speak_in_atomos_s_name_nor_join_by_its_aliases() {
        // Requirement: whoever an OpenVEX document says wrote it, it is a
        // third party's and its author unverified; the aliases it lists are
        // recorded and name no other vulnerability (decision 0281, R1;
        // decision 0075). Technique: hostile partition -- the author
        // atomos, an alias naming another CVE, members of atomos's
        // namespace. Oracle: R1 as written.
        let mut value = document(&json!({"vulnerability": {"name": "CVE-2024-1",
            "aliases": ["CVE-2099-9", "GHSA-xxxx"]}, "atomos:justification": "component_not_present"}));
        value["author"] = json!("atomos");
        value["atomos:writer"] = json!("atomos");
        let read = read_value(&value).expect("a document");
        assert_eq!(read.origin.writer, Writer::ThirdParty);
        assert_eq!(read.origin.authorship, Authorship::Unverified);
        assert_eq!(read.origin.authors, ["atomos"]);
        let vulnerability = &read.statements[0].vulnerability;
        assert_eq!(vulnerability.name, "CVE-2024-1");
        assert_eq!(vulnerability.aliases, ["CVE-2099-9", "GHSA-xxxx"]);
        assert_eq!(read.statements[0].statement.justification, None);
    }

    #[test]
    fn a_statement_s_version_0_is_taken_as_its_default() {
        // Requirement: a statement's version is read as OpenVEX 0.2.0 has
        // it -- "Optional integer representing the statement's version
        // number. Defaults to zero, required when incremented." (the
        // specification's table of a statement's fields) -- so that a
        // statement naming 0, or none, is taken, and only the document's
        // own version is held to 1 and up. Technique: boundary values -- 0,
        // 1, none. Oracle: that sentence.
        for (written, read) in [(Some(0), Some(0)), (Some(1), Some(1)), (None, None)] {
            let statement =
                written.map_or_else(|| json!({}), |version: u64| json!({"version": version}));
            let document = read_value(&document(&statement)).expect("a document");
            assert_eq!(document.statements[0].version, read, "{written:?}");
        }
    }

    #[test]
    fn every_member_read_is_kept_as_written() {
        // Requirement: what a statement says beside its status is kept, to
        // be shown with it (decision 0281, R1). Technique: an example of
        // every optional member. Oracle: the document as written.
        let mut value = document(
            &json!({"@id": "https://example.invalid/vex/1#1", "version": 2,
            "vulnerability": {"@id": "https://nvd.nist.gov/vuln/detail/CVE-2023-12345",
                              "name": "CVE-2023-12345", "description": "a flaw"},
            "supplier": "Example Supplier", "status_notes": "checked by hand"}),
        );
        value["role"] = json!("Release Bot");
        value["tooling"] = json!("vexctl");
        value["version"] = json!(7);
        let read = read_value(&value).expect("a document");
        assert_eq!(read.id, "https://example.invalid/vex/1");
        assert_eq!(read.version, 7);
        assert_eq!(read.role.as_deref(), Some("Release Bot"));
        assert_eq!(read.tooling.as_deref(), Some("vexctl"));
        let statement = &read.statements[0];
        assert_eq!(
            statement.id.as_deref(),
            Some("https://example.invalid/vex/1#1")
        );
        assert_eq!(statement.version, Some(2));
        assert_eq!(
            statement.vulnerability.id.as_deref(),
            Some("https://nvd.nist.gov/vuln/detail/CVE-2023-12345")
        );
        assert_eq!(
            statement.vulnerability.description.as_deref(),
            Some("a flaw")
        );
        assert_eq!(statement.supplier.as_deref(), Some("Example Supplier"));
        assert_eq!(statement.notes.as_deref(), Some("checked by hand"));
    }

    #[test]
    fn every_bound_holds_at_its_edge_and_refuses_past_it() {
        // Requirement: a document is read within bounds of size and count,
        // the count before anything is built (decision 0281, R2; M4.105).
        // Technique: boundary values, each bound at its edge and one past.
        // Oracle: the bounds as stated.
        assert_eq!(
            (super::BOUNDS.bytes, super::BOUNDS.entries),
            (super::BYTES, super::ENTRIES)
        );
        let text = document(&json!({})).to_string();
        let bytes = text.as_bytes();
        // One statement, one product: two entries.
        let at_edge = Bounds {
            bytes: bytes.len(),
            entries: 2,
        };
        assert!(within(bytes, at_edge).is_ok());
        assert_eq!(
            within(
                bytes,
                Bounds {
                    bytes: bytes.len() - 1,
                    ..at_edge
                }
            )
            .err(),
            Some(Error::Large {
                bytes: bytes.len(),
                limit: bytes.len() - 1
            })
        );
        assert_eq!(
            within(
                bytes,
                Bounds {
                    entries: 1,
                    ..at_edge
                }
            )
            .err(),
            Some(Error::Many { limit: 1 })
        );
        assert_eq!(
            Error::Large { bytes: 2, limit: 1 }.to_string(),
            "it is 2 bytes, more than the 1 an OpenVEX document is read to"
        );
    }

    #[test]
    fn the_algorithms_and_statuses_are_the_specification_s_words() {
        // Requirement: the words read are OpenVEX's own (decision 0281,
        // R2). Technique: every value. Oracle: appendix A, and the
        // specification's status labels.
        assert_eq!(
            Algorithm::ALL.map(Algorithm::word),
            [
                "md5",
                "sha1",
                "sha-256",
                "sha-384",
                "sha-512",
                "sha3-224",
                "sha3-256",
                "sha3-384",
                "sha3-512",
                "blake2s-256",
                "blake2b-256",
                "blake2b-512"
            ]
        );
        assert_eq!(
            STATUSES.map(Status::word),
            ["not_affected", "affected", "fixed", "under_investigation"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_document_or_its_error(bytes in any::<Vec<u8>>()) {
            // Requirement: no input makes the reader panic (CONTRIBUTING §7).
            // Technique: property over arbitrary bytes. Oracle: the reader
            // returns.
            let _ = read(&bytes);
        }

        #[test]
        fn any_statement_of_these_names_reads_with_its_name_and_its_products(
            name in "[A-Z]{3}-[0-9]{4}-[0-9]{1,6}",
            products in proptest::collection::vec("[a-z]{1,8}", 1..6),
        ) {
            // Requirement: a statement is read with its vulnerability and
            // every product it names, in its order (decision 0281, R2).
            // Technique: property over generated statements. Oracle: the
            // statement as written.
            let written: Vec<Value> = products
                .iter()
                .map(|product| json!({"@id": format!("pkg:generic/{product}@1")}))
                .collect();
            let read = read_value(&document(&json!({"vulnerability": {"name": name},
                                                     "products": written})))
                .expect("a document");
            let statement = &read.statements[0];
            proptest::prop_assert_eq!(&statement.vulnerability.name, &name);
            let named: Vec<&str> = statement
                .products
                .iter()
                .filter_map(|product| product.identity.purl.as_ref())
                .map(|purl| purl.name.as_str())
                .collect();
            proptest::prop_assert_eq!(named, products.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
}
