// SPDX-License-Identifier: Apache-2.0

//! A subject's security documents (decision 0281, R3 and R4; roadmap
//! M4.105): what a supplier says of software a project brings into an
//! image, attached to what brought it in, held to its bytes and to what it
//! may speak for.
//!
//! - **Read by its content** ([`read`]): a document attached to a subject
//!   is whatever its bytes are -- a CycloneDX document, read as a bill of
//!   materials and as statements on vulnerabilities, an OpenVEX document
//!   of statements, or a SARIF log of what a scanner of the project's own
//!   found in it (roadmap M4.107) -- and anything else is refused naming
//!   the formats read ([`FORMATS`]). Every one is a third party's
//!   ([`Writer::ThirdParty`]): atomos's own namespace stripped, its
//!   references held to it, its author "author unverified".
//! - **Bound or not** ([`Document::integrity`]): a document that names the
//!   SHA-256 of what it describes -- CycloneDX's `metadata.component`, an
//!   OpenVEX statement's product -- is about those bytes; one that names
//!   another digest and not the subject's is about other bytes, the release
//!   before, typically, and refused; one that names none may be about any
//!   release of it.
//! - **Scoped** ([`Subject`]): what a supplier declares joins its subject
//!   alone -- its bill's components are the subject's nodes, each by its
//!   place in that bill, never by a package URL some other part of the image
//!   happens to share; a component of a type atomos inventories itself
//!   (`pkg:deb`) is passed over with a note, since atomos's own evidence of
//!   it is the one the image's bill holds; and a statement speaks for the
//!   nodes of its subject it names and for nothing else.
//!
//! What a statement does to a finding is said beside it: none lowers one
//! here (a lowering statement counts only as decision 0281's R5 says,
//! roadmap M4.108).

use std::collections::BTreeSet;
use std::fmt;

use atomos_cyclonedx_form::Algorithm;
use atomos_uuid::Uuid;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::cyclonedx::{self, Component, Target};
use crate::evidence::{Digest, Integrity, Origin, Reference, Writer};
use crate::openvex;
use crate::purl::Purl;
use crate::sarif;
use crate::statement::Statement;

/// The formats a document attached to a subject is read in, as a refusal
/// names them.
pub const FORMATS: &str = "CycloneDX JSON 1.4 to 1.7, OpenVEX 0.2.0, or SARIF 2.1.0";

/// The most bytes a document attached to a subject is read to: the larger
/// of the readers' bounds, each of which holds its own format to its own.
pub const BYTES: usize = larger(larger(cyclonedx::BYTES, openvex::BYTES), sarif::BYTES);

/// The larger of `one` and `other`.
const fn larger(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
}

/// The context an OpenVEX document names, as far as it tells the format
/// from others of JSON-LD: every version's begins so.
const OPENVEX: &str = "https://openvex.dev/ns";

/// A document attached to a subject, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Document {
    /// A CycloneDX document: a bill of materials, statements on
    /// vulnerabilities, or both. Each form is boxed: the two differ in
    /// size by hundreds of bytes, and a document is read once and kept.
    CycloneDx(Box<cyclonedx::Document>),
    /// An OpenVEX document: statements on vulnerabilities.
    OpenVex(Box<openvex::Document>),
    /// A SARIF log: what a scanner found in the subject, its runs' open
    /// results (roadmap M4.107).
    Sarif(Box<sarif::Document>),
}

/// What a document is to the subject it is attached to, as the bill of the
/// image refers to it: CycloneDX's type of an external reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Referenced {
    /// A bill of materials: what the subject holds (`bom`).
    BillOfMaterials,
    /// Statements on whether vulnerabilities affect it, and nothing of
    /// what it holds (`exploitability-statement`).
    ExploitabilityStatement,
    /// What a scanner found in it, or in what it is made from
    /// (`static-analysis-report`).
    StaticAnalysisReport,
}

impl Referenced {
    /// The word CycloneDX writes the type of the reference with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::BillOfMaterials => "bom",
            Self::ExploitabilityStatement => "exploitability-statement",
            Self::StaticAnalysisReport => "static-analysis-report",
        }
    }
}

/// Why a document is not one a subject's documents are read as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is none of the formats read.
    #[error("it is no document of a format atomos reads beside a subject ({FORMATS}): {why}")]
    Unknown {
        /// What it was found to be.
        why: String,
    },
    /// It is CycloneDX, and does not read.
    #[error("it is no CycloneDX document atomos reads")]
    CycloneDx(#[source] cyclonedx::Error),
    /// It is OpenVEX, and does not read.
    #[error("it is no OpenVEX document atomos reads")]
    OpenVex(#[source] openvex::Error),
    /// It is SARIF, and does not read.
    #[error("it is no SARIF log atomos reads")]
    Sarif(#[source] sarif::Error),
    /// It says of nothing what it is about: a CycloneDX bill without
    /// `metadata.component`, or a CycloneDX document of no component and
    /// no vulnerability.
    #[error(
        "it names no subject: a CycloneDX document says what it describes by \
         `metadata.component`, or what its statements are about by each vulnerability's \
         `affects`"
    )]
    Subjectless,
    /// The SHA-256 it names of what it describes is no digest.
    #[error("the SHA-256 it names of what it describes, `{0}`, is no digest")]
    Digest(String),
}

/// What a document's first members say it is.
#[derive(Deserialize)]
struct Probe {
    /// CycloneDX's `bomFormat`, whatever it says: the reader judges it.
    #[serde(rename = "bomFormat")]
    bom_format: Option<IgnoredAny>,
    /// JSON-LD's `@context`, where it is a text.
    #[serde(rename = "@context")]
    context: Option<Context>,
    /// SARIF's `runs`, whatever they hold: the reader judges them.
    runs: Option<IgnoredAny>,
}

/// A JSON-LD context, as far as a probe tells formats apart: its text, or
/// none where it is a list or an object.
struct Context(Option<String>);

impl<'de> Deserialize<'de> for Context {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What a context is read from.
        struct Written;

        impl<'de> serde::de::Visitor<'de> for Written {
            type Value = Context;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-LD context")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Context, E> {
                Ok(Context(Some(text.to_owned())))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Context, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Context(None))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Context, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Context(None))
            }
        }

        deserializer.deserialize_any(Written)
    }
}

/// The document `input` holds, recognised by its content and read as a
/// third party's: a CycloneDX document by its `bomFormat`, an OpenVEX one
/// by its JSON-LD `@context`, a SARIF log by its `runs`.
///
/// # Errors
///
/// [`Error`], for a document of no format read, one of a format read that
/// does not read, one naming no subject, and one naming a SHA-256 of what
/// it describes that is no digest.
pub fn read(input: &[u8]) -> Result<Document, Error> {
    let probe = atomos_json::from_slice::<Probe>(input).map_err(|error| Error::Unknown {
        why: format!("it is no JSON object: {}", atomos_error::said(&error)),
    })?;
    let document = if probe.bom_format.is_some() {
        let read = cyclonedx::read(input)
            .and_then(|read| read.attributed(Writer::ThirdParty))
            .map_err(Error::CycloneDx)?;
        if read.subject.is_none()
            && (!read.components.is_empty() || read.vulnerabilities.is_empty())
        {
            return Err(Error::Subjectless);
        }
        Document::CycloneDx(Box::new(read))
    } else {
        match probe.context {
            Some(Context(Some(context))) if context.starts_with(OPENVEX) => {
                Document::OpenVex(Box::new(openvex::read(input).map_err(Error::OpenVex)?))
            }
            Some(Context(context)) => {
                return Err(Error::Unknown {
                    why: context.map_or_else(
                        || "a JSON-LD document whose context is no text".to_owned(),
                        |context| format!("a JSON-LD document of the context `{context}`"),
                    ),
                });
            }
            None if probe.runs.is_some() => {
                Document::Sarif(Box::new(sarif::read(input).map_err(Error::Sarif)?))
            }
            None => {
                return Err(Error::Unknown {
                    why: "a JSON object with neither CycloneDX's `bomFormat`, JSON-LD's \
                          `@context` nor SARIF's `runs`"
                        .to_owned(),
                });
            }
        }
    };
    document.named()?;
    Ok(document)
}

impl Document {
    /// Where it comes from.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        match self {
            Self::CycloneDx(document) => &document.origin,
            Self::OpenVex(document) => &document.origin,
            Self::Sarif(document) => &document.origin,
        }
    }

    /// What it is to its subject: a CycloneDX document of components, or of
    /// no vulnerability, is a bill; one of vulnerabilities alone, and an
    /// OpenVEX document, are statements; a SARIF log is a scanner's report.
    #[must_use]
    pub fn referenced(&self) -> Referenced {
        match self {
            Self::CycloneDx(document)
                if document.components.is_empty() && !document.vulnerabilities.is_empty() =>
            {
                Referenced::ExploitabilityStatement
            }
            Self::CycloneDx(_) => Referenced::BillOfMaterials,
            Self::OpenVex(_) => Referenced::ExploitabilityStatement,
            Self::Sarif(_) => Referenced::StaticAnalysisReport,
        }
    }

    /// The SHA-256 digests it names of what it describes: CycloneDX's
    /// subject's, each OpenVEX product's; none of a SARIF log, which names
    /// what it analysed -- the sources, typically -- and never what the
    /// copy is.
    ///
    /// # Errors
    ///
    /// [`Error::Digest`], for a CycloneDX subject's SHA-256 that is no
    /// digest.
    pub fn named(&self) -> Result<BTreeSet<Digest>, Error> {
        match self {
            Self::CycloneDx(document) => document
                .subject
                .iter()
                .flat_map(|subject| &subject.hashes)
                .filter(|hash| hash.algorithm == Algorithm::Sha256)
                .map(|hash| {
                    hash.content
                        .parse::<Digest>()
                        .map_err(|_| Error::Digest(hash.content.clone()))
                })
                .collect(),
            Self::OpenVex(document) => Ok(document
                .statements
                .iter()
                .flat_map(|statement| &statement.products)
                .filter_map(|product| product.identity.sha256())
                .collect()),
            Self::Sarif(_) => Ok(BTreeSet::new()),
        }
    }

    /// Which bytes it is about, held to the digests of its subject's,
    /// `subject` -- one file's, or each file's of a tree: bound where it
    /// names one of them, unbound where it names none, refused where it
    /// names others alone. A SARIF log is bound where it analysed one of
    /// them, and unbound otherwise: what else it analysed is what the copy
    /// is made from, never another release of it.
    #[must_use]
    pub fn integrity(&self, subject: &BTreeSet<Digest>) -> Integrity {
        if let Self::Sarif(log) = self {
            return if log.named().intersection(subject).next().is_some() {
                Integrity::Bound
            } else {
                Integrity::Unbound
            };
        }
        let named = self.named().unwrap_or_default();
        judged(&named, subject)
    }
}

/// Which bytes a document naming `named` is about, against `subject`.
fn judged(named: &BTreeSet<Digest>, subject: &BTreeSet<Digest>) -> Integrity {
    if named.is_empty() {
        return Integrity::Unbound;
    }
    if named.intersection(subject).next().is_some() {
        return Integrity::Bound;
    }
    // A subject of no bytes -- a tree with no file, a link -- is none any
    // digest names: a document naming one is about other bytes (R3).
    named
        .first()
        .map_or(Integrity::Unbound, |named| Integrity::Refused {
            named: *named,
            subject: subject.first().copied(),
        })
}

/// A subject and its documents: what a supplier declares of it and what
/// its statements speak for.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// The SHA-256 of its bytes: one file's, or each file's of a tree.
    pub digests: &'a BTreeSet<Digest>,
    /// Its documents.
    pub documents: &'a [Document],
}

/// A component a supplier declares its subject holds, in one of its
/// documents: a node of the subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared<'a> {
    /// The document that declares it.
    pub document: &'a Document,
    /// It.
    pub component: &'a Component,
    /// Whether it is the subject itself, as its bill names it
    /// (`metadata.component`).
    pub root: bool,
}

/// A component a supplier's bill names that the subject's nodes leave out,
/// and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassedOver<'a> {
    /// The document that names it.
    pub document: &'a Document,
    /// It.
    pub component: &'a Component,
}

/// A statement a supplier makes, held to the nodes of its subject it
/// speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated<'a> {
    /// The document that makes it.
    pub document: &'a Document,
    /// The vulnerability, by the identifier the document writes: what a
    /// finding is held to by the feeds' identity of it (decision 0075),
    /// never by the document's own aliases.
    pub vulnerability: &'a str,
    /// What it states, in CISA's words.
    pub statement: Statement,
    /// Why it is not affected, in the document's own words, where it says.
    pub impact: Option<&'a str>,
    /// What it says to do about it, where it is affected.
    pub action: Option<&'a str>,
    /// What of the subject it speaks for.
    pub scope: Scope<'a>,
}

/// What of its subject a statement speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope<'a> {
    /// The subject, and everything it holds.
    Subject,
    /// These of its declared components, and nothing else of it.
    Components(Vec<&'a Component>),
}

impl Scope<'_> {
    /// Whether it speaks for `component`, a node of the subject; or, for
    /// none, for the subject itself.
    #[must_use]
    pub fn covers(&self, component: Option<&Component>) -> bool {
        match (self, component) {
            (Self::Subject, _) => true,
            (Self::Components(components), Some(component)) => components
                .iter()
                .any(|covered| std::ptr::eq(*covered, component) || *covered == component),
            (Self::Components(_), None) => false,
        }
    }
}

/// A statement that speaks for no node of its subject: kept out, and said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unscoped<'a> {
    /// The document that makes it.
    pub document: &'a Document,
    /// The vulnerability, as written.
    pub vulnerability: &'a str,
    /// What it names that is no node of its subject.
    pub named: String,
    /// Whether it names a part of the subject: a subcomponent of the copy
    /// that none of its bills declares, or one file of a tree of several by
    /// its digest. Such a statement is about the subject, and says of it
    /// nothing a finding is held to.
    pub within_subject: bool,
}

impl<'a> Subject<'a> {
    /// What its suppliers declare it holds -- its bills' subjects and
    /// components, none scoped `excluded` -- and what of that is passed
    /// over: each component of a type atomos inventories itself
    /// (`pkg:deb`), whose own evidence is the image's bill (decision 0281,
    /// R4).
    #[must_use]
    pub fn declared(&self) -> (Vec<Declared<'a>>, Vec<PassedOver<'a>>) {
        let mut declared = Vec::new();
        let mut passed = Vec::new();
        for document in self.documents {
            let Document::CycloneDx(bill) = document else {
                continue;
            };
            let roots = bill.subject.iter().map(|component| (component, true));
            let held = bill.components.iter().map(|component| (component, false));
            for (component, root) in roots.chain(held) {
                if component
                    .purl
                    .as_ref()
                    .is_some_and(|purl| purl.kind == INVENTORIED)
                {
                    passed.push(PassedOver {
                        document,
                        component,
                    });
                } else {
                    declared.push(Declared {
                        document,
                        component,
                        root,
                    });
                }
            }
        }
        (declared, passed)
    }

    /// Every statement its documents make, held to the nodes it speaks for,
    /// and those that speak for none of them.
    #[must_use]
    pub fn stated(&self) -> (Vec<Stated<'a>>, Vec<Unscoped<'a>>) {
        let (declared, _) = self.declared();
        let mut stated = Vec::new();
        let mut unscoped = Vec::new();
        for document in self.documents {
            match document {
                Document::OpenVex(vex) => {
                    for statement in &vex.statements {
                        let mut found = Vec::new();
                        let mut whole = false;
                        for product in &statement.products {
                            let product_node = self.node(&product.identity, &declared);
                            match product_node {
                                Some(Node::Subject) if product.subcomponents.is_empty() => {
                                    whole = true;
                                }
                                Some(Node::Subject) => {}
                                Some(Node::Component(component)) => found.push(component),
                                Some(Node::File) | None => unscoped.push(Unscoped {
                                    document,
                                    vulnerability: &statement.vulnerability.name,
                                    named: identified(&product.identity),
                                    within_subject: product_node.is_some(),
                                }),
                            }
                            let within = matches!(product_node, Some(Node::Subject | Node::File));
                            for part in &product.subcomponents {
                                match self.node(part, &declared) {
                                    Some(Node::Component(component)) => found.push(component),
                                    Some(Node::Subject) => whole = true,
                                    part_node @ (Some(Node::File) | None) => {
                                        unscoped.push(Unscoped {
                                            document,
                                            vulnerability: &statement.vulnerability.name,
                                            named: identified(part),
                                            within_subject: within || part_node.is_some(),
                                        });
                                    }
                                }
                            }
                        }
                        if whole || !found.is_empty() {
                            stated.push(Stated {
                                document,
                                vulnerability: &statement.vulnerability.name,
                                statement: statement.statement,
                                impact: statement.impact.as_deref(),
                                action: statement.action.as_deref(),
                                scope: if whole {
                                    Scope::Subject
                                } else {
                                    Scope::Components(found)
                                },
                            });
                        }
                    }
                }
                Document::CycloneDx(bill) => {
                    for vulnerability in &bill.vulnerabilities {
                        let (Some(statement), Some(id)) =
                            (vulnerability.statement, vulnerability.id.as_deref())
                        else {
                            continue;
                        };
                        let mut found = Vec::new();
                        let mut whole = false;
                        for affect in &vulnerability.affects {
                            match self.target(bill, &affect.target) {
                                Some(Node::Subject) => whole = true,
                                Some(Node::Component(component)) => found.push(component),
                                // A target is an element of a bill: never a
                                // file of a tree by its digest.
                                Some(Node::File) | None => unscoped.push(Unscoped {
                                    document,
                                    vulnerability: id,
                                    named: targeted(&affect.target),
                                    within_subject: false,
                                }),
                            }
                        }
                        if whole || !found.is_empty() {
                            stated.push(Stated {
                                document,
                                vulnerability: id,
                                statement,
                                impact: vulnerability
                                    .analysis
                                    .as_ref()
                                    .and_then(|analysis| analysis.detail.as_deref()),
                                action: None,
                                scope: if whole {
                                    Scope::Subject
                                } else {
                                    Scope::Components(found)
                                },
                            });
                        }
                    }
                }
                // A scanner's log states nothing of a vulnerability: its runs
                // are counted where the advisory step joins them.
                Document::Sarif(_) => {}
            }
        }
        (stated, unscoped)
    }

    /// The node of the subject an OpenVEX product or subcomponent names:
    /// the subject, by its digest or as its bills name it -- or, of a tree
    /// of several files, the one file whose digest it names; or a component
    /// one of its bills declares, by its package URL or its SHA-256. One
    /// that names a SHA-256 names those bytes and no others -- the
    /// subject's, or a component's of that digest -- whatever package URL
    /// it names besides: another build of the same release is not this
    /// one.
    fn node(&self, identity: &openvex::Identity, declared: &[Declared<'a>]) -> Option<Node<'a>> {
        let named = match identity.sha256() {
            // One file of a tree of several is that file, not the tree: what
            // is said of it is not said of the others (R4).
            Some(digest) if self.digests.contains(&digest) => {
                return Some(if self.digests.len() > 1 {
                    Node::File
                } else {
                    Node::Subject
                });
            }
            Some(digest) => declared.iter().find(|declared| {
                declared
                    .component
                    .sha256()
                    .and_then(|written| written.parse::<Digest>().ok())
                    == Some(digest)
            })?,
            None => declared.iter().find(|declared| {
                identity
                    .purl
                    .as_ref()
                    .zip(declared.component.purl.as_ref())
                    .is_some_and(|(named, held)| same_package(named, held))
            })?,
        };
        Some(if named.root {
            Node::Subject
        } else {
            Node::Component(named.component)
        })
    }

    /// The node of the subject a CycloneDX statement of `bill` targets: an
    /// element of `bill`'s own, or of a bill of the subject's a BOM-Link
    /// names by its serial and version.
    fn target(&self, bill: &'a cyclonedx::Document, target: &Target) -> Option<Node<'a>> {
        let (within, reference) = match target {
            Target::Local(reference) => (bill, reference.clone()),
            Target::Link(link) => {
                let linked = self.documents.iter().find_map(|document| match document {
                    Document::CycloneDx(other)
                        if serial(other).is_some_and(|serial| {
                            Uuid::read_lower_case(&link.serial) == Ok(serial)
                        }) && other.version == link.version =>
                    {
                        Some(&**other)
                    }
                    _ => None,
                })?;
                (
                    linked,
                    Reference::of(&link.reference, Writer::ThirdParty, linked.origin.sha256),
                )
            }
        };
        if within
            .subject
            .as_ref()
            .and_then(|subject| subject.reference.as_ref())
            == Some(&reference)
        {
            return Some(Node::Subject);
        }
        within
            .components
            .iter()
            .find(|component| component.reference.as_ref() == Some(&reference))
            .map(Node::Component)
    }
}

/// The type of package URL atomos inventories itself, whose components a
/// supplier's bill names are passed over: Debian's.
pub const INVENTORIED: &str = "deb";

/// A node of a subject.
#[derive(Debug, Clone, Copy)]
enum Node<'a> {
    /// The subject itself.
    Subject,
    /// One file of a subject that is a tree of several: within it, and no
    /// node a finding is held to -- no bill maps a component to a file.
    File,
    /// A component one of its bills declares.
    Component(&'a Component),
}

/// Whether two package URLs name one package at one version: the same
/// type, namespace, name and version, and where both name the registry
/// it comes from (`repository_url`), the same one.
fn same_package(one: &Purl, other: &Purl) -> bool {
    let registry = |purl: &Purl| purl.qualifiers.get("repository_url").cloned();
    one.kind == other.kind
        && one.namespace == other.namespace
        && one.name == other.name
        && one.version == other.version
        && match (registry(one), registry(other)) {
            (Some(one), Some(other)) => one == other,
            _ => true,
        }
}

/// A CycloneDX document's serial number as a BOM-Link names it: the UUID
/// of its `urn:uuid:` URN, read by the one UUID in either case (roadmap
/// M3.339); none where it is no such URN.
fn serial(document: &cyclonedx::Document) -> Option<Uuid> {
    document
        .serial
        .as_deref()
        .and_then(|serial| Uuid::read_urn(serial).ok())
}

/// How an OpenVEX product or subcomponent is said: its `@id`, or else the
/// package URL's name or the CPE its identifiers give, whichever it has
/// first -- the reader refuses one named by neither an `@id` nor
/// identifiers that name one of these.
fn identified(identity: &openvex::Identity) -> String {
    identity
        .id
        .clone()
        .or_else(|| identity.purl.as_ref().map(|purl| purl.name.clone()))
        .or_else(|| identity.cpe23.clone())
        .or_else(|| identity.cpe22.clone())
        .unwrap_or_default()
}

/// How what a CycloneDX statement targets is said.
fn targeted(target: &Target) -> String {
    match target {
        Target::Local(reference) => reference.to_string(),
        Target::Link(link) => format!(
            "urn:cdx:{}/{}#{}",
            link.serial, link.version, link.reference
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_json::{Value, json};

    use super::{Document, Error, FORMATS, Referenced, Scope, Subject, judged, read};
    use crate::evidence::{Digest, Integrity, Writer};

    /// The SHA-256 of the copy every subject of these tests is.
    fn copy() -> Digest {
        Digest::of(b"the supplier's program")
    }

    /// `value`'s bytes, as a supplier hands its document over.
    fn bytes(value: &Value) -> Vec<u8> {
        atomos_json::to_vec(value).expect("JSON")
    }

    /// A supplier's CycloneDX bill of a program of `sha256`, of the crate
    /// `a` at 1.0, the Debian package `libc6` and the npm package `b`, with
    /// `vulnerabilities`.
    fn bill(sha256: Option<Digest>, vulnerabilities: &Value) -> Value {
        let hashes = sha256.map_or_else(
            || json!([]),
            |digest| json!([{"alg": "SHA-256", "content": digest.to_string()}]),
        );
        json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 2,
            "metadata": {"component": {"type": "application", "bom-ref": "program",
                "name": "program", "version": "3.1",
                "purl": "pkg:cargo/program@3.1", "hashes": hashes}},
            "components": [
                {"type": "library", "bom-ref": "a", "name": "a", "version": "1.0",
                 "purl": "pkg:cargo/a@1.0?repository_url=https://crates.io"},
                {"type": "library", "bom-ref": "libc6", "name": "libc6",
                 "version": "2.41-12", "purl": "pkg:deb/debian/libc6@2.41-12"},
                {"type": "library", "bom-ref": "b", "name": "b", "version": "4.0",
                 "purl": "pkg:npm/b@4.0"}
            ],
            "vulnerabilities": vulnerabilities
        })
    }

    /// An OpenVEX document of one statement on `CVE-2025-1` for `products`.
    fn vex(products: &Value) -> Value {
        json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://supplier.example/vex/program-3.1",
            "author": "Supplier Security",
            "timestamp": "2026-12-01T09:00:00Z",
            "version": 1,
            "statements": [{
                "vulnerability": {"name": "CVE-2025-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]},
                "products": products,
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path"
            }]
        })
    }

    /// The documents `values`, read.
    fn documents(values: &[Value]) -> Vec<Document> {
        values
            .iter()
            .map(|value| read(&bytes(value)).expect("a document read"))
            .collect()
    }

    #[test]
    fn a_document_is_read_by_its_content_as_a_third_party_s() {
        // Requirement: a document attached to a subject is recognised by its
        // content and read as a third party's, never as atomos's (decision
        // 0281, R2 and R3). Technique: partitions of the formats read -- a
        // CycloneDX bill, CycloneDX statements alone, OpenVEX. Oracle: the
        // formats' own discriminators, `bomFormat` and `@context`.
        let read_bill = read(&bytes(&bill(None, &json!([])))).expect("a bill");
        assert!(matches!(read_bill, Document::CycloneDx(_)));
        assert_eq!(read_bill.referenced(), Referenced::BillOfMaterials);
        assert_eq!(read_bill.referenced().word(), "bom");
        let statements = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "vulnerabilities": [{"id": "CVE-2025-1",
                "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
                "affects": [{"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/2#a"}]}]
        });
        let read_statements = read(&bytes(&statements)).expect("statements");
        assert_eq!(
            read_statements.referenced(),
            Referenced::ExploitabilityStatement
        );
        assert_eq!(
            read_statements.referenced().word(),
            "exploitability-statement"
        );
        let read_vex = read(&bytes(&vex(&json!([{"@id": "pkg:cargo/a@1.0"}])))).expect("OpenVEX");
        assert!(matches!(read_vex, Document::OpenVex(_)));
        assert_eq!(read_vex.referenced(), Referenced::ExploitabilityStatement);
        for document in [&read_bill, &read_statements, &read_vex] {
            assert_eq!(document.origin().writer, Writer::ThirdParty);
        }
        assert_eq!(read_vex.origin().authors, ["Supplier Security"]);
    }

    #[test]
    fn a_document_of_no_format_read_is_refused_naming_those_read() {
        // Requirement: an unknown format is refused, the accepted ones named
        // (brief securityattach; decision 0281, R3). Technique: partitions
        // of what is not read -- no JSON, no object, an object of neither
        // discriminator, SPDX 3's JSON-LD, a context that is no text (a
        // list, an object, a number JSON-LD does not know as one).
        // Oracle: the rule as written; JSON-LD 1.1's context, a string, a
        // list or a map.
        for input in [
            b"<bom/>".to_vec(),
            b"[]".to_vec(),
            bytes(&json!({"spdxVersion": "SPDX-2.3"})),
            bytes(&json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"})),
            bytes(&json!({"@context": ["https://openvex.dev/ns/v0.2.0"]})),
            bytes(&json!({"@context": {"@vocab": "https://openvex.dev/ns/v0.2.0"}})),
            bytes(&json!({"@context": 5})),
        ] {
            let refused = read(&input).expect_err("refused");
            assert!(matches!(refused, Error::Unknown { .. }), "{refused:?}");
            assert!(
                refused.to_string().contains(FORMATS),
                "{}",
                atomos_error::said(&refused)
            );
        }
        assert_eq!(
            FORMATS,
            "CycloneDX JSON 1.4 to 1.7, OpenVEX 0.2.0, or SARIF 2.1.0"
        );
        let mapped = read(&bytes(&json!({"@context": {"@vocab": "x"}}))).expect_err("refused");
        assert!(
            mapped
                .to_string()
                .contains("a JSON-LD document whose context is no text"),
            "{}",
            atomos_error::said(&mapped)
        );
        let numbered = read(&bytes(&json!({"@context": 5}))).expect_err("refused");
        assert!(
            numbered.to_string().contains("expected a JSON-LD context"),
            "{}",
            atomos_error::said(&numbered)
        );
    }

    /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_scanner_s_sarif_log_is_read_as_a_report_bound_where_it_analysed_the_copy() {
        // What decides it: decision 0281, R2 -- a project scanner's SARIF beside a subject, read
        // as a third party's -- and R3, held to what it is about: a log names what it analysed,
        // bound where that is the copy's bytes, and otherwise none of what the copy is, never
        // another release of it; CycloneDX's `static-analysis-report` is what it is to its
        // subject. It states nothing of a vulnerability. A log that does not read is refused by
        // the SARIF reader.
        let log = |sha256: &Digest| {
            json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "Analyser"}},
                    "artifacts": [{"location": {"uri": "src/main.rs"},
                        "hashes": {"sha-256": sha256.to_string()}}],
                    "results": [{"ruleId": "R1", "message": {"text": "a"}}]
                }]
            })
        };
        let of_the_copy = read(&bytes(&log(&copy()))).expect("a log");
        assert!(matches!(of_the_copy, Document::Sarif(_)));
        assert_eq!(of_the_copy.referenced(), Referenced::StaticAnalysisReport);
        assert_eq!(of_the_copy.referenced().word(), "static-analysis-report");
        assert_eq!(of_the_copy.origin().writer, Writer::ThirdParty);
        assert_eq!(of_the_copy.named(), Ok(BTreeSet::new()));
        let copied = BTreeSet::from([copy()]);
        assert_eq!(of_the_copy.integrity(&copied), Integrity::Bound);
        let of_its_sources = read(&bytes(&log(&Digest::of(b"fn main() {}")))).expect("a log");
        assert_eq!(of_its_sources.integrity(&copied), Integrity::Unbound);
        let documents = [of_the_copy];
        let (stated, unscoped) = Subject {
            digests: &copied,
            documents: &documents,
        }
        .stated();
        assert!(stated.is_empty() && unscoped.is_empty());
        let runless = read(&bytes(&json!({"version": "2.1.0", "runs": []})));
        assert!(matches!(runless, Err(Error::Sarif(_))), "{runless:?}");
    }

    #[test]
    fn a_document_of_a_format_read_that_does_not_read_is_refused_by_its_reader() {
        // Requirement: a document is strict on what it uses (decision 0281,
        // R2). Technique: one partition each reader refuses -- a CycloneDX
        // version not read, an OpenVEX statement of no product. Oracle: the
        // readers' own refusals, said as the cause.
        let unversioned = read(&bytes(
            &json!({"bomFormat": "CycloneDX", "specVersion": "1.2"}),
        ));
        assert!(matches!(unversioned, Err(Error::CycloneDx(_))));
        let productless = read(&bytes(&vex(&json!([]))));
        assert!(matches!(productless, Err(Error::OpenVex(_))));
    }

    #[test]
    fn a_cyclonedx_document_naming_no_subject_is_refused() {
        // Requirement: a document naming no subject is refused (decision
        // 0281, R3). Technique: partitions -- a bill without
        // `metadata.component`, a document of nothing; and statements alone
        // without it, which name their subject by what they affect,
        // accepted. Oracle: R3 as written.
        let mut unnamed = bill(None, &json!([]));
        unnamed["metadata"] = json!({});
        assert_eq!(read(&bytes(&unnamed)), Err(Error::Subjectless));
        let empty = json!({"bomFormat": "CycloneDX", "specVersion": "1.6"});
        assert_eq!(read(&bytes(&empty)), Err(Error::Subjectless));
        assert!(Error::Subjectless.to_string().contains("names no subject"));
    }

    #[test]
    fn a_subject_s_sha256_that_is_no_digest_is_refused() {
        // Requirement: the parsing of a document's digests (roadmap M4.105).
        // Technique: a hostile partition -- a SHA-256 of the wrong length.
        // Oracle: SHA-256 is 64 hexadecimal digits.
        let mut short = bill(None, &json!([]));
        short["metadata"]["component"]["hashes"] = json!([{"alg": "SHA-256", "content": "abc"}]);
        assert_eq!(read(&bytes(&short)), Err(Error::Digest("abc".to_owned())));
    }

    #[test]
    fn integrity_is_judged_against_the_subject_s_digests() {
        // Requirement: bound where a document names the subject's digest,
        // unbound where it names none, refused where it names others alone,
        // both named (decision 0281, R1 and R3). Technique: decision table
        // over what is named and what the subject is -- one file, a tree,
        // a subject of no bytes. Oracle: R1's three cells.
        let (one, other, third) = (
            copy(),
            Digest::of(b"the release before"),
            Digest::of(b"another file"),
        );
        let set = |digests: &[Digest]| digests.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(judged(&set(&[]), &set(&[one])), Integrity::Unbound);
        assert_eq!(judged(&set(&[one]), &set(&[one])), Integrity::Bound);
        assert_eq!(judged(&set(&[other, one]), &set(&[one])), Integrity::Bound);
        assert_eq!(
            judged(&set(&[other]), &set(&[one])),
            Integrity::Refused {
                named: other,
                subject: Some(one)
            }
        );
        // A tree: any of its files.
        assert_eq!(
            judged(&set(&[third]), &set(&[one, third])),
            Integrity::Bound
        );
        // A subject of no bytes -- a tree of no file, a link: a digest
        // named is another's, refused; none named, unbound.
        assert_eq!(
            judged(&set(&[other]), &set(&[])),
            Integrity::Refused {
                named: other,
                subject: None
            }
        );
        assert_eq!(judged(&set(&[]), &set(&[])), Integrity::Unbound);
        // Read from the document.
        let bound = read(&bytes(&bill(Some(one), &json!([])))).expect("read");
        assert_eq!(bound.integrity(&set(&[one])), Integrity::Bound);
        assert_eq!(
            bound.integrity(&set(&[other])),
            Integrity::Refused {
                named: one,
                subject: Some(other)
            }
        );
        let unbound = read(&bytes(&bill(None, &json!([])))).expect("read");
        assert_eq!(unbound.integrity(&set(&[one])), Integrity::Unbound);
        let vex_bound = read(&bytes(&vex(&json!([{"@id": "program",
            "hashes": {"sha-256": one.to_string()}}]))))
        .expect("read");
        assert_eq!(vex_bound.integrity(&set(&[one])), Integrity::Bound);
    }

    #[test]
    fn a_supplier_s_debian_packages_are_passed_over_and_the_rest_declared() {
        // Requirement: a supplier's entries of what atomos inventories itself
        // (`pkg:deb`) are passed over with a note; the rest are the
        // subject's nodes (decision 0281, R4 and R7). Technique: partitions
        // of a bill's components -- its subject, a crate, a Debian package,
        // a package of npm. Oracle: R4 as written.
        let digests = BTreeSet::from([copy()]);
        let documents = documents(&[bill(Some(copy()), &json!([]))]);
        let subject = Subject {
            digests: &digests,
            documents: &documents,
        };
        let (declared, passed) = subject.declared();
        let names: Vec<(&str, bool)> = declared
            .iter()
            .map(|one| (one.component.name.as_str(), one.root))
            .collect();
        assert_eq!(names, [("program", true), ("a", false), ("b", false)]);
        let passed: Vec<&str> = passed
            .iter()
            .map(|one| one.component.name.as_str())
            .collect();
        assert_eq!(passed, ["libc6"]);
    }

    /// The scope of the one statement `vex` makes of a subject that holds
    /// [`bill`], or what it names out of scope.
    fn scoped(statement: &Value) -> Result<Option<Vec<String>>, String> {
        let digests = BTreeSet::from([copy()]);
        let documents = documents(&[bill(Some(copy()), &json!([])), statement.clone()]);
        let subject = Subject {
            digests: &digests,
            documents: &documents,
        };
        let (stated, unscoped) = subject.stated();
        match (stated.as_slice(), unscoped.as_slice()) {
            ([one], []) => Ok(match &one.scope {
                Scope::Subject => None,
                Scope::Components(components) => Some(
                    components
                        .iter()
                        .map(|component| component.name.clone())
                        .collect(),
                ),
            }),
            ([], [one]) => Err(one.named.clone()),
            other => Err(format!("{other:?}")),
        }
    }

    #[test]
    fn an_openvex_statement_speaks_for_the_nodes_it_names_and_nothing_else() {
        // Requirement: statements join by subject-node identity, never by a
        // package URL another part of the image shares; a namespace
        // qualifier is honoured (decision 0281, R4). Technique: decision
        // table over what a product names -- the copy by its SHA-256, with
        // and without subcomponents; a declared component by its package
        // URL; the bill's own subject; another version, another registry and
        // a package nothing declares. Oracle: R4 as written.
        let by_digest = json!([{"@id": "program", "hashes": {"sha-256": copy().to_string()}}]);
        assert_eq!(scoped(&vex(&by_digest)), Ok(None));
        let with_part = json!([{"@id": "program", "hashes": {"sha-256": copy().to_string()},
            "subcomponents": [{"@id": "pkg:cargo/a@1.0"}]}]);
        assert_eq!(scoped(&vex(&with_part)), Ok(Some(vec!["a".to_owned()])));
        let by_purl = json!([{"identifiers": {"purl": "pkg:cargo/a@1.0"}}]);
        assert_eq!(scoped(&vex(&by_purl)), Ok(Some(vec!["a".to_owned()])));
        let the_root = json!([{"@id": "pkg:cargo/program@3.1"}]);
        assert_eq!(scoped(&vex(&the_root)), Ok(None));
        let another_version = json!([{"@id": "pkg:cargo/a@2.0"}]);
        assert_eq!(
            scoped(&vex(&another_version)),
            Err("pkg:cargo/a@2.0".to_owned())
        );
        let another_registry =
            json!([{"@id": "pkg:cargo/a@1.0?repository_url=https://registry.example"}]);
        assert!(scoped(&vex(&another_registry)).is_err());
        // A product naming other bytes is not the copy, nor a component of
        // the copy's package URL: another build of the same release.
        let other_bytes = json!([{"@id": "pkg:cargo/program@3.1",
            "hashes": {"sha-256": Digest::of(b"another build").to_string()}}]);
        assert_eq!(
            scoped(&vex(&other_bytes)),
            Err("pkg:cargo/program@3.1".to_owned())
        );
        // A part of the copy none of its bills declares: about the copy,
        // and of nothing a finding is held to -- kept out, and said to be
        // within it.
        let unknown_part = json!([{"@id": "program", "hashes": {"sha-256": copy().to_string()},
            "subcomponents": [{"@id": "pkg:cargo/z@9.0"}]}]);
        let digests = BTreeSet::from([copy()]);
        let alone = documents(&[vex(&unknown_part)]);
        let (stated, unscoped) = Subject {
            digests: &digests,
            documents: &alone,
        }
        .stated();
        assert_eq!(
            (
                stated.len(),
                unscoped
                    .iter()
                    .map(|one| (one.named.as_str(), one.within_subject))
                    .collect::<Vec<_>>()
            ),
            (0, vec![("pkg:cargo/z@9.0", true)])
        );
        let undeclared = json!([{"@id": "pkg:deb/debian/openssl@3.5.1-1"}]);
        assert_eq!(
            scoped(&vex(&undeclared)),
            Err("pkg:deb/debian/openssl@3.5.1-1".to_owned())
        );
    }

    #[test]
    fn a_statement_of_one_file_of_a_tree_speaks_for_that_file_and_not_the_tree() {
        // Requirement: a statement speaks for what it names and nothing
        // else; of a tree of several files, a product naming one file's
        // SHA-256 is that file, within the copy, and never the whole copy
        // -- no bill maps a component to a file, so it scopes no finding
        // (decision 0281, R4). Technique: decision table over the subject --
        // one file, a tree of two -- and what the product names -- a file's
        // digest, a file's digest with a part. Oracle: R4 as written.
        let (a, b) = (Digest::of(b"binary a"), Digest::of(b"binary b"));
        let of_a = json!([{"@id": "a", "hashes": {"sha-256": a.to_string()}}]);
        let of_a_with_part = json!([{"@id": "a", "hashes": {"sha-256": a.to_string()},
            "subcomponents": [{"@id": "pkg:cargo/z@9.0"}]}]);
        let said = |digests: &BTreeSet<Digest>, products: &Value| {
            let documents = documents(&[vex(products)]);
            let (stated, unscoped) = Subject {
                digests,
                documents: &documents,
            }
            .stated();
            (
                stated
                    .iter()
                    .map(|one| one.scope == Scope::Subject)
                    .collect::<Vec<_>>(),
                unscoped
                    .iter()
                    .map(|one| (one.named.clone(), one.within_subject))
                    .collect::<Vec<_>>(),
            )
        };
        let tree = BTreeSet::from([a, b]);
        assert_eq!(said(&tree, &of_a), (vec![], vec![("a".to_owned(), true)]));
        assert_eq!(
            said(&tree, &of_a_with_part),
            (
                vec![],
                vec![("a".to_owned(), true), ("pkg:cargo/z@9.0".to_owned(), true)]
            )
        );
        // One file: the digest is the copy's, the whole.
        assert_eq!(said(&BTreeSet::from([a]), &of_a), (vec![true], vec![]));
    }

    #[test]
    fn what_a_statement_names_out_of_its_subject_is_said_by_what_names_it() {
        // Requirement: a node a statement names that is none of the
        // subject's is said by what names it, so that the operator can find
        // it in the document; the copy itself, named as a part, speaks for
        // the whole (decision 0281, R4). Technique: partitions of how a
        // product is named without an `@id` -- a package URL, a CPE 2.3, a
        // CPE 2.2 -- and of a CycloneDX statement's target -- an element its
        // bill does not hold, a vulnerability no analysis states. Oracle: R4;
        // the OpenVEX product's identifiers; CycloneDX 1.6's `bom-ref`.
        for (identifiers, said) in [
            (json!({"purl": "pkg:cargo/q@1.0"}), "q"),
            (
                json!({"cpe23": "cpe:2.3:a:supplier:q:1.0:*:*:*:*:*:*:*"}),
                "cpe:2.3:a:supplier:q:1.0:*:*:*:*:*:*:*",
            ),
            (
                json!({"cpe22": "cpe:/a:supplier:q:1.0"}),
                "cpe:/a:supplier:q:1.0",
            ),
        ] {
            let product = json!([{"identifiers": identifiers}]);
            assert_eq!(scoped(&vex(&product)), Err(said.to_owned()));
        }
        // The copy, named as a part of a component of its own: the whole.
        let the_copy_as_a_part = json!([{"@id": "pkg:cargo/a@1.0",
            "subcomponents": [{"@id": "program", "hashes": {"sha-256": copy().to_string()}}]}]);
        assert_eq!(scoped(&vex(&the_copy_as_a_part)), Ok(None));
        let digests = BTreeSet::from([copy()]);
        let unheld = json!([{"id": "CVE-2025-5", "analysis": {"state": "exploitable"},
            "affects": [{"ref": "nowhere"}]}, {"id": "CVE-2025-6", "affects": [{"ref": "a"}]}]);
        let documents_unheld = documents(&[bill(Some(copy()), &unheld)]);
        let (stated, unscoped) = Subject {
            digests: &digests,
            documents: &documents_unheld,
        }
        .stated();
        assert!(stated.is_empty(), "no analysis states nothing: {stated:?}");
        let [one] = unscoped.as_slice() else {
            panic!("one statement out of scope: {unscoped:?}");
        };
        assert_eq!(one.vulnerability, "CVE-2025-5");
        assert!(
            one.named.starts_with("sha256:") && one.named.ends_with("#nowhere"),
            "the element, namespaced by the supplier's bill: {}",
            one.named
        );
    }

    #[test]
    fn a_cyclonedx_statement_speaks_for_what_it_affects_in_its_subject_s_bills() {
        // Requirement: as above, for CycloneDX's statements: what they affect
        // is a node of the bill they are in, or of another bill of the
        // subject's a BOM-Link names by its serial and version (decision
        // 0281, R4). Technique: partitions of a statement's target -- a
        // component of its own bill, its bill's subject, a BOM-Link to the
        // subject's other bill, one to a bill not attached. Oracle: R4 and
        // CycloneDX 1.6's BOM-Link.
        let digests = BTreeSet::from([copy()]);
        let own = json!([{"id": "CVE-2025-2", "analysis": {"state": "exploitable"},
            "affects": [{"ref": "a"}]}, {"id": "CVE-2025-3",
            "analysis": {"state": "in_triage"}, "affects": [{"ref": "program"}]}]);
        let documents_own = documents(&[bill(Some(copy()), &own)]);
        let subject = Subject {
            digests: &digests,
            documents: &documents_own,
        };
        let (stated, unscoped) = subject.stated();
        assert!(unscoped.is_empty(), "{unscoped:?}");
        let scopes: Vec<(&str, bool)> = stated
            .iter()
            .map(|one| (one.vulnerability, one.scope == Scope::Subject))
            .collect();
        assert_eq!(scopes, [("CVE-2025-2", false), ("CVE-2025-3", true)]);
        let linked = |serial: &str| {
            json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
                "vulnerabilities": [{"id": "CVE-2025-4",
                    "analysis": {"state": "not_affected", "justification": "code_not_present"},
                    "affects": [{"ref": format!("urn:cdx:{serial}/2#b")}]}]})
        };
        let documents_linked = documents(&[
            bill(Some(copy()), &json!([])),
            linked("3e671687-395b-41f5-a30f-a58921a69b79"),
            linked("00000000-0000-4000-8000-000000000000"),
        ]);
        let subject = Subject {
            digests: &digests,
            documents: &documents_linked,
        };
        let (stated, unscoped) = subject.stated();
        assert_eq!(stated.len(), 1);
        assert!(matches!(&stated[0].scope,
            Scope::Components(components) if components[0].name == "b"));
        assert!(stated[0].scope.covers(Some(match &stated[0].scope {
            Scope::Components(components) => components[0],
            Scope::Subject => unreachable!("a component"),
        })));
        assert_eq!(unscoped.len(), 1);
        assert_eq!(
            unscoped[0].named,
            "urn:cdx:00000000-0000-4000-8000-000000000000/2#b"
        );
    }

    /// Verifies: REQ-BOOT-232. Technique: partition over the letters' case
    /// of a bill's serial number. Oracle: RFC 9562 (a UUID's digits in
    /// either case) and RFC 8141 (a URN's scheme and namespace in either
    /// case). A BOM-Link names a bill whose serial number is the same UUID
    /// written in upper case, read by the one UUID; and none whose serial
    /// number is no UUID's URN.
    #[test]
    fn a_bom_link_names_a_bill_by_its_serial_s_uuid_in_either_case() {
        let digests = BTreeSet::from([copy()]);
        let written = String::from_utf8(bytes(&bill(Some(copy()), &json!([])))).expect("UTF-8");
        let linked = bytes(&json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "vulnerabilities": [{"id": "CVE-2025-4",
                "analysis": {"state": "not_affected", "justification": "code_not_present"},
                "affects": [{"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/2#b"}]}]}));
        for (serial, found) in [
            ("URN:UUID:3E671687-395B-41F5-A30F-A58921A69B79", true),
            ("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b7", false),
            ("urn:uuid:3e671687395b41f5a30fa58921a69b79", false),
        ] {
            let documents = vec![
                read(
                    written
                        .replace("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", serial)
                        .as_bytes(),
                )
                .expect("a bill"),
                read(&linked).expect("a bill"),
            ];
            let subject = Subject {
                digests: &digests,
                documents: &documents,
            };
            let (stated, unscoped) = subject.stated();
            assert_eq!(
                (stated.len(), unscoped.len()),
                if found { (1, 0) } else { (0, 1) },
                "{serial}"
            );
        }
    }

    #[test]
    fn a_scope_covers_what_it_speaks_for() {
        // Requirement: a statement speaks for its subject and all it holds,
        // or for the components it names alone (decision 0281, R4).
        // Technique: the two scopes against a component named, one not, and
        // the subject itself. Oracle: R4.
        let documents = documents(&[bill(Some(copy()), &json!([]))]);
        let Document::CycloneDx(read) = &documents[0] else {
            unreachable!("a CycloneDX bill");
        };
        let (a, b) = (&read.components[0], &read.components[2]);
        assert!(Scope::Subject.covers(Some(a)));
        assert!(Scope::Subject.covers(None));
        let only_a = Scope::Components(vec![a]);
        assert!(only_a.covers(Some(a)));
        assert!(!only_a.covers(Some(b)));
        assert!(!only_a.covers(None));
    }
}
