// SPDX-License-Identifier: Apache-2.0

//! A CycloneDX document (JSON, the specification's versions 1.4 to 1.7),
//! read as a bill of materials and as a statement on vulnerabilities (VEX)
//! or a report of them (VDR): the one reader of CycloneDX in atomos
//! (decision 0281, R2).
//!
//! What is read:
//! - `metadata`: the subject component and its hashes, the moment the
//!   document was made, its declared authors and supplier, the phases of
//!   life it describes;
//! - `components`, depth-first, each one within another read after it and
//!   said to be within the outermost; one scoped `excluded` -- CycloneDX's
//!   word for one that is no part of what runs -- is passed over with
//!   everything within it; each component's package URL, hashes, scope,
//!   properties, external references and `pedigree.ancestors`, each
//!   ancestor a component, as the specification has it;
//! - `services`, depth-first as components; `dependencies`;
//! - `formulation`: what formed the subject beside what it holds -- the
//!   package tooling an image's build installed and took out again -- each
//!   formula's components read as components are;
//! - `vulnerabilities`: each one's identifier, the identifiers it says are
//!   the same (recorded, never joined by: decision 0075), its ratings, its
//!   analysis -- read as a statement in CISA's words
//!   ([`crate::statement`]) -- and what it affects, by a reference within
//!   the document or a BOM-Link ([`Link`]) to another's.
//!
//! The JSON is read into CycloneDX's form, `atomos-cyclonedx-form`'s --
//! the types the one writer of CycloneDX writes too (roadmap M4.242) -- and
//! nothing in it is believed until it is bounded and attributed here; the
//! document read holds the form's own types where the two need the same
//! (a hash, a property, an external reference, a version affected). Every
//! member the form names is held to what CycloneDX's schema requires of
//! its presence and type, used here or not (R2 as amended 2026-12-27): a
//! document lacking one is refused, its refusal naming the member. Every
//! other member is passed over: a later CycloneDX, or a document of
//! another tool, still reads. A word of a closed enumeration the form
//! holds by its words that atomos does not know refuses the document.
//!
//! **Who wrote it is not the document's to say** ([`Writer`]). [`read`]
//! reads it bounded -- its size ([`BYTES`]) and its entries ([`ENTRIES`])
//! before anything of it is built, its nesting ([`DEPTH`]) once it is --
//! into an [`Unattributed`] document, and the caller says whose it is:
//! - a document **atomos** wrote keeps what atomos writes in its own
//!   namespace of properties ([`NAMESPACE`]): the part of the image a
//!   component is in, how a package came from each of its ancestors, that
//!   a program's crates are not known, the module a Go module a program
//!   links replaces and the directory that replaces one, a statement's
//!   justification in CISA's words;
//! - a document of a **third party** has that namespace stripped, so that
//!   it cannot grade itself; every reference in it is held to it by its
//!   digest ([`Reference::Namespaced`]), so that none resolves to a node of
//!   atomos's -- `image` among them; its ancestors are derived, by no
//!   relation it may claim; and its authors are only declared.

mod link;

use std::borrow::Cow;

use atomos_cyclonedx_form::{
    self as form, Algorithm, Analysis, ExternalReference, Hash, Kind, Property, Ranged, State,
};

use crate::evidence::{Authorship, Digest, Format, Origin, Reference, Writer};
use crate::purl::{self, Purl};
use crate::statement::{self, Statement, Unjustified};

pub use link::{Link, Malformed};

/// The namespace of the properties atomos writes: a property's name that
/// begins with it is atomos's, and read only from a document atomos wrote.
pub const NAMESPACE: &str = "atomos:";

/// The property naming the part of the image a component is in, where that
/// is not the system: `initramfs`.
pub const PART: &str = "atomos:part";

/// The property a program atomos laid has where the crates it is built
/// from are not known -- it was handed with no list of them -- with the
/// value [`UNKNOWN`]: it names none, and its code is not said to be its
/// version's and commit's alone.
pub const CRATES: &str = "atomos:crates";

/// The value of [`CRATES`].
pub const UNKNOWN: &str = "unknown";

/// The property a Go module a program links has where the program requires
/// another module in its place and links this one as its replacement -- a
/// fork, by a path of its own -- with the path of the module required as
/// its value: `github.com/containerd/containerd/v2` for
/// `github.com/k3s-io/containerd/v2`. The component is named by the path
/// required and its package URL by the code linked, at the version linked.
pub const REPLACES: &str = "atomos:replaces";

/// The property a Go module a program requires has where a directory of
/// the program's own source replaces it, with the directory as its value
/// (`./staging/src/k8s.io/api`): code of no version any feed knows, whose
/// package URL names the module required and no version.
pub const DIRECTORY: &str = "atomos:directory";

/// The property of a file the build downloaded and laid that carries what
/// no reader of the build opens, saying what: k3s's programs its data
/// archive unpacks at its first start, "carried, not inventoried
/// (M24.74)". A scan says it of the image as assessed by nothing.
pub const CARRIED: &str = "atomos:carried";

/// The property naming how a package came from one of its ancestors: the
/// word of a [`Relation`].
pub const RELATION: &str = "atomos:relation";

/// The property naming a port a service of an image answers on, after its
/// transport as a configuration writes it, `tcp/22`, once for each port
/// (roadmap M4.113): what it is reached on where no endpoint can say it,
/// the machine's address being handed out on the network.
pub const PORT: &str = "atomos:port";

/// The property of a vulnerability naming its statement's justification in
/// CISA's words, where CycloneDX's own justification says less: a
/// component that is not present, which CycloneDX's `code_not_present`
/// does not tell from absent code ([`crate::statement::JUSTIFICATIONS`]).
pub const JUSTIFICATION: &str = "atomos:justification";

/// The most a document may be, in bytes: the largest bill an image of
/// atomos's makes is a few megabytes, and a supplier's of a large
/// application a hundred.
pub const BYTES: usize = 256 << 20;

/// How deep components or services may be nested within each other, an
/// ancestor counted a level deeper than its component: an image's bill
/// nests two deep, and a supplier's rarely more than ten.
pub const DEPTH: usize = 32;

/// How many entries a document may hold: every element of every array it
/// holds, read or passed over -- components and everything listed of
/// them, services, dependencies, vulnerabilities and every list of theirs,
/// formulas, authors, lifecycles, and what a later CycloneDX or another
/// tool adds. An image's bill holds six to ten for each of its packages.
///
/// They are counted over the document's bytes, in one pass that holds
/// nothing, before any of it is built, so that the memory its reading costs
/// is bounded by its entries and not by its bytes alone: a list of tiny
/// elements, within [`BYTES`], would otherwise cost several gibibytes.
pub const ENTRIES: usize = 1 << 22;

/// The versions of the specification read.
pub const VERSIONS: [&str; 4] = ["1.4", "1.5", "1.6", "1.7"];

/// The bounds a document is read within.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    bytes: usize,
    depth: usize,
    entries: usize,
}

/// [`BYTES`], [`DEPTH`] and [`ENTRIES`].
const BOUNDS: Bounds = Bounds {
    bytes: BYTES,
    depth: DEPTH,
    entries: ENTRIES,
};

/// A document read, before it is said whose it is.
#[derive(Debug)]
pub struct Unattributed {
    document: form::Document,
    sha256: Digest,
    /// How many components the document holds within `components`, every
    /// one within another counted.
    components: usize,
}

/// A document, read and attributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Where it comes from.
    pub origin: Origin,
    /// Its serial number, as written: `urn:uuid:<uuid>`.
    pub serial: Option<String>,
    /// Its version: one where it names none.
    pub version: u64,
    /// The phases of the subject's life it describes, as named.
    pub lifecycles: Vec<String>,
    /// What it describes, where it names it.
    pub subject: Option<Component>,
    /// Every component, each one within another after it: none scoped
    /// `excluded`.
    pub components: Vec<Component>,
    /// Every service, each one within another after it.
    pub services: Vec<Service>,
    /// What depends on what.
    pub dependencies: Vec<Dependency>,
    /// The vulnerabilities it reports or states on.
    pub vulnerabilities: Vec<Vulnerability>,
    /// What formed the subject, beside what it holds.
    pub formulation: Vec<Formula>,
}

/// What formed a document's subject: for an image, the package tooling its
/// build installed and took out again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Formula {
    /// Its reference in the document, where it has one: `package-tooling`.
    pub reference: Option<Reference>,
    /// What it was formed with, each one within another after it: none
    /// scoped `excluded`.
    pub components: Vec<Component>,
    /// Its properties: none of atomos's namespace in a third party's
    /// document.
    pub properties: Vec<Property>,
}

/// A component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Its reference in the document, where it has one.
    pub reference: Option<Reference>,
    /// Its type.
    pub kind: Kind,
    /// Its name.
    pub name: String,
    /// Its version, where the document names one.
    pub version: Option<String>,
    /// Its package URL, where it has one: a file the build wrote has none.
    pub purl: Option<Purl>,
    /// Its supplier, by name, as declared.
    pub supplier: Option<String>,
    /// Whether it is required or optional where it says so.
    pub scope: Option<Scope>,
    /// Its hashes.
    pub hashes: Vec<Hash>,
    /// Its properties: none of atomos's namespace in a third party's
    /// document.
    pub properties: Vec<Property>,
    /// The packages it was made from.
    pub ancestors: Vec<Ancestor>,
    /// What outside the document it refers to.
    pub external_references: Vec<ExternalReference>,
    /// The part of the image it is in, where that is not the root
    /// filesystem: `initramfs` ([`PART`]).
    pub part: Option<String>,
    /// Whether the document says the crates it is built from are not
    /// known: a program atomos laid that was handed with no list of them
    /// ([`CRATES`]).
    pub crates_unknown: bool,
    /// The component of the document's own it is within, by its name,
    /// where it is within one, however deep: the program atomos laid a
    /// crate is built into.
    pub within: Option<String>,
}

impl Component {
    /// Its SHA-256, as the document writes it, where it names one.
    #[must_use]
    pub fn sha256(&self) -> Option<&str> {
        self.hashes
            .iter()
            .find(|hash| hash.algorithm == Algorithm::Sha256)
            .map(|hash| hash.content.as_str())
    }

    /// Where the source it was built from is, where the document names it
    /// (CycloneDX's external reference `source-distribution`): what a
    /// package atomos built is built from (Q-084).
    #[must_use]
    pub fn source_distribution(&self) -> Option<&str> {
        self.external_references
            .iter()
            .find(|reference| reference.kind == "source-distribution")
            .map(|reference| reference.url.as_str())
    }
}

/// Whether a component is a part of what runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// It is.
    Required,
    /// It may be.
    Optional,
}

/// A package a component was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    /// Its name.
    pub name: String,
    /// Its version, where named.
    pub version: Option<String>,
    /// It, by its package URL: always, in a document atomos wrote.
    pub purl: Option<Purl>,
    /// How the component came from it.
    pub relation: Relation,
}

/// How a component came from an ancestor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Relation {
    /// It was built from it: its source package.
    Source,
    /// It carries its code, built in (Debian's `Built-Using`).
    BuiltUsing,
    /// It carries its code, linked statically (Debian's
    /// `Static-Built-Using`): a Go or Rust program's standard library and
    /// crates.
    StaticBuiltUsing,
    /// It was derived from it, in a way a third party's document cannot
    /// be taken at its word for: CycloneDX's `pedigree.ancestors` alone.
    Derived,
}

impl Relation {
    /// The word atomos writes it with ([`RELATION`]).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::BuiltUsing => "built-using",
            Self::StaticBuiltUsing => "static-built-using",
            Self::Derived => "derived",
        }
    }
}

/// A service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// Its reference in the document, where it has one.
    pub reference: Option<Reference>,
    /// Its name.
    pub name: String,
    /// Its version, where named.
    pub version: Option<String>,
    /// Where it is reached.
    pub endpoints: Vec<String>,
    /// Whether it authenticates who calls it, where the document says.
    pub authenticated: Option<bool>,
    /// Whether calling it crosses a boundary of trust, where the document
    /// says.
    pub trust_boundary: Option<bool>,
    /// The zone of trust it is in, by the name the document gives it,
    /// where it says.
    pub trust_zone: Option<String>,
    /// Its properties: none of atomos's namespace in a third party's
    /// document.
    pub properties: Vec<Property>,
}

/// What a component or a service depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// It.
    pub reference: Reference,
    /// What it depends on.
    pub depends_on: Vec<Reference>,
}

/// A vulnerability, as a document reports it or states on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vulnerability {
    /// Its reference in the document, where it has one.
    pub reference: Option<Reference>,
    /// Its identifier as the document writes it: `CVE-2024-6387`.
    pub id: Option<String>,
    /// Who published it, by name, where said.
    pub source: Option<String>,
    /// The identifiers the document says are the same vulnerability's:
    /// recorded, and never what two vulnerabilities are joined by, which
    /// the feeds alone say (decision 0075).
    pub aliases: Vec<String>,
    /// Its ratings.
    pub ratings: Vec<Rating>,
    /// Its analysis, every word of it as written, where it has one.
    pub analysis: Option<Analysis>,
    /// What the analysis states of it in CISA's words, where it names a
    /// state.
    pub statement: Option<Statement>,
    /// What it affects.
    pub affects: Vec<Affect>,
    /// Its properties: none of atomos's namespace in a third party's
    /// document.
    pub properties: Vec<Property>,
}

/// A rating of a vulnerability's severity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rating {
    /// Who rated it, by name.
    pub source: Option<String>,
    /// Its score, as written.
    pub score: Option<String>,
    /// Its severity: `critical`, `high`.
    pub severity: Option<String>,
    /// How it was rated: `CVSSv31`.
    pub method: Option<String>,
    /// Its vector.
    pub vector: Option<String>,
}

/// What a vulnerability affects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affect {
    /// It.
    pub target: Target,
    /// Which of its versions, and whether they are affected.
    pub versions: Vec<Ranged>,
}

/// What a vulnerability is said to affect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// An element of the same document.
    Local(Reference),
    /// An element of another document.
    Link(Link),
}

/// Why a document is no CycloneDX atomos reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is larger than any document read.
    #[error("it is {bytes} bytes, more than the {limit} a CycloneDX document is read to")]
    Large {
        /// How large it is.
        bytes: usize,
        /// The most read.
        limit: usize,
    },
    /// It is no JSON, or not of CycloneDX's shape.
    #[error("it is no CycloneDX document: {why}")]
    Unread {
        /// What the reader said.
        why: String,
    },
    /// Its `bomFormat` is not CycloneDX.
    #[error("its bomFormat is `{0}`, not CycloneDX")]
    Format(String),
    /// It names no version of the specification.
    #[error("it names no specVersion, which CycloneDX requires")]
    Unversioned,
    /// It names a version of the specification not read.
    #[error("its specVersion is `{0}`, none of the 1.4 to 1.7 read")]
    Version(String),
    /// Its moment is none RFC 3339 writes, or one whose RFC 9557 suffix
    /// refuses it.
    #[error("its timestamp `{0}` names no moment")]
    Moment(String, #[source] atomos_timestamp::Refusal),
    /// It nests components, their ancestors or services deeper than read.
    #[error("it nests components, their ancestors or services deeper than {limit}")]
    Deep {
        /// The deepest read.
        limit: usize,
    },
    /// It holds more entries than read.
    #[error("it holds more than {limit} entries")]
    Many {
        /// The most read.
        limit: usize,
    },
    /// A component's or an ancestor's package URL does not read.
    #[error("the package URL of `{component}`")]
    Purl {
        /// The component, by its name.
        component: String,
        /// Why it does not read.
        #[source]
        error: purl::Error,
    },
    /// An ancestor of a document atomos wrote that says no relation atomos
    /// writes.
    #[error(
        "an ancestor of `{component}` says no relation of source, built-using or \
         static-built-using"
    )]
    Relation {
        /// The component, by its name.
        component: String,
    },
    /// A vulnerability affects what is no BOM-Link.
    #[error("what the vulnerability `{vulnerability}` affects")]
    Link {
        /// The vulnerability, by its identifier.
        vulnerability: String,
        /// Why the link does not read.
        #[source]
        error: Malformed,
    },
    /// A vulnerability of a document atomos wrote whose justification in
    /// CISA's words does not read.
    #[error("the justification of `{vulnerability}` in CISA's words")]
    Justification {
        /// The vulnerability, by its identifier.
        vulnerability: String,
        /// Why it does not read.
        #[source]
        error: Unjustified,
    },
    /// A vulnerability of a document atomos wrote that justifies in CISA's
    /// words a state other than `not_affected`.
    #[error("`{vulnerability}` is justified in CISA's words, but its state is not `not_affected`")]
    Unaffected {
        /// The vulnerability, by its identifier.
        vulnerability: String,
    },
}

/// The CycloneDX document `input` holds, bounded and not yet attributed.
///
/// # Errors
///
/// [`Error`], for a document that is no CycloneDX of a version read, or
/// past a bound.
pub fn read(input: &[u8]) -> Result<Unattributed, Error> {
    within(input, BOUNDS)
}

/// The CycloneDX document `input` holds, within `bounds`.
fn within(input: &[u8], bounds: Bounds) -> Result<Unattributed, Error> {
    if input.len() > bounds.bytes {
        return Err(Error::Large {
            bytes: input.len(),
            limit: bounds.bytes,
        });
    }
    crate::bounds::entries(input, bounds.entries).map_err(|_| Error::Many {
        limit: bounds.entries,
    })?;
    let document =
        atomos_json::from_slice::<form::Document>(input).map_err(|error| Error::Unread {
            why: atomos_error::said(&error),
        })?;
    if document.bom_format != form::FORMAT {
        return Err(Error::Format(document.bom_format));
    }
    match document.spec_version.as_deref() {
        None => return Err(Error::Unversioned),
        Some(version) if !VERSIONS.contains(&version) => {
            return Err(Error::Version(version.to_owned()));
        }
        Some(_) => {}
    }
    if let Some(subject) = &document.metadata.component {
        nested(std::slice::from_ref(subject), 1, bounds)?;
    }
    nested(&document.components, 1, bounds)?;
    for formula in &document.formulation {
        nested(&formula.components, 1, bounds)?;
    }
    serviced(document.services.as_deref().unwrap_or_default(), 1, bounds)?;
    let components = counted(&document.components);
    Ok(Unattributed {
        sha256: Digest::of(input),
        document,
        components,
    })
}

/// `components`, at `depth`, and every one within them, refused past
/// `bounds`' depth.
fn nested(components: &[form::Component], depth: usize, bounds: Bounds) -> Result<(), Error> {
    for component in components {
        if depth > bounds.depth {
            return Err(Error::Deep {
                limit: bounds.depth,
            });
        }
        nested(&component.components, depth + 1, bounds)?;
        // An ancestor is a component, a level deeper.
        if let Some(pedigree) = &component.pedigree {
            nested(&pedigree.ancestors, depth + 1, bounds)?;
        }
    }
    Ok(())
}

/// How many components `components` are, every one within another
/// counted: what a list of all of them is made to hold at once.
fn counted(components: &[form::Component]) -> usize {
    components
        .iter()
        .map(|component| 1 + counted(&component.components))
        .sum()
}

/// `services`, at `depth`, and every one within them, refused past
/// `bounds`' depth.
fn serviced(services: &[form::Service], depth: usize, bounds: Bounds) -> Result<(), Error> {
    for service in services {
        if depth > bounds.depth {
            return Err(Error::Deep {
                limit: bounds.depth,
            });
        }
        serviced(&service.services, depth + 1, bounds)?;
    }
    Ok(())
}

impl Unattributed {
    /// The SHA-256 of the document's bytes.
    #[must_use]
    pub fn sha256(&self) -> Digest {
        self.sha256
    }

    /// The document, as one `writer` wrote: whoever hands it over knows
    /// whose it is, and the document's word for it counts for nothing.
    ///
    /// # Errors
    ///
    /// [`Error`], for a package URL that does not read, an affected element
    /// named by no BOM-Link, a moment of no RFC 3339; and in a document
    /// atomos wrote, an ancestor of no relation and a justification of no
    /// CISA word.
    pub fn attributed(self, writer: Writer) -> Result<Document, Error> {
        let attribution = Attribution {
            writer,
            document: self.sha256,
        };
        let document = self.document;
        let metadata = document.metadata;
        let moment = metadata
            .timestamp
            .map(|text| {
                atomos_timestamp::read(&text)
                    .map(atomos_timestamp::DateTime::system_time)
                    .map_err(|refusal| Error::Moment(text, refusal))
            })
            .transpose()?;
        let mut components = Vec::with_capacity(self.components);
        attribution.components(document.components, None, &mut components)?;
        let mut services = Vec::new();
        attribution.services(document.services.unwrap_or_default(), &mut services);
        let formulation = document
            .formulation
            .into_iter()
            .map(|formula| {
                let mut components = Vec::new();
                attribution.components(formula.components, None, &mut components)?;
                Ok(Formula {
                    reference: formula.reference.map(|local| attribution.reference(&local)),
                    components,
                    properties: attribution.properties(formula.properties),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Document {
            origin: Origin {
                format: Format::CycloneDx {
                    version: document.spec_version.unwrap_or_default(),
                },
                sha256: self.sha256,
                writer,
                authorship: Authorship::Unverified,
                authors: metadata
                    .authors
                    .into_iter()
                    .filter_map(|author| author.name)
                    .collect(),
                supplier: metadata.supplier.and_then(|supplier| supplier.name),
                moment,
            },
            serial: document.serial_number,
            version: document.version.unwrap_or(1),
            lifecycles: metadata
                .lifecycles
                .into_iter()
                .map(|lifecycle| match lifecycle {
                    form::Lifecycle::Phase { phase } => phase,
                    form::Lifecycle::Named { name } => name,
                })
                .collect(),
            subject: metadata
                .component
                .map(|subject| attribution.component(subject, None))
                .transpose()?,
            components,
            services,
            dependencies: document
                .dependencies
                .into_iter()
                .map(|dependency| Dependency {
                    reference: attribution.reference(&dependency.reference),
                    depends_on: dependency
                        .depends_on
                        .iter()
                        .map(|reference| attribution.reference(reference))
                        .collect(),
                })
                .collect(),
            vulnerabilities: document
                .vulnerabilities
                .into_iter()
                .map(|vulnerability| attribution.vulnerability(vulnerability))
                .collect::<Result<_, _>>()?,
            formulation,
        })
    }
}

/// Whose a document is, and its digest: how each of its parts is read.
#[derive(Debug, Clone, Copy)]
struct Attribution {
    writer: Writer,
    document: Digest,
}

impl Attribution {
    /// The reference `local`, as this document writes it.
    fn reference(self, local: &str) -> Reference {
        Reference::of(local, self.writer, self.document)
    }

    /// `written`, of atomos's namespace only where atomos wrote it.
    fn properties(self, written: Vec<Property>) -> Vec<Property> {
        written
            .into_iter()
            .filter(|property| {
                self.writer == Writer::Atomos || !property.name.starts_with(NAMESPACE)
            })
            .collect()
    }

    /// `written` and every component within it, in the document's order,
    /// onto `components`, within the outermost `within`; none of those
    /// scoped `excluded`, which are no part of what runs.
    fn components(
        self,
        written: Vec<form::Component>,
        within: Option<&str>,
        components: &mut Vec<Component>,
    ) -> Result<(), Error> {
        for mut one in written {
            if one.scope == Some(form::Scope::Excluded) {
                continue;
            }
            let inner = std::mem::take(&mut one.components);
            // What within it is within the outermost: named once, at the
            // top, and borrowed below.
            let outermost = within.map_or_else(|| Cow::Owned(one.name.clone()), Cow::Borrowed);
            components.push(self.component(one, within)?);
            self.components(inner, Some(&outermost), components)?;
        }
        Ok(())
    }

    /// `written`, within `within`, without what is within it.
    fn component(self, written: form::Component, within: Option<&str>) -> Result<Component, Error> {
        let name = written.name;
        let purl = |text: Option<String>| {
            text.map(|text| {
                purl::read(&text).map_err(|error| Error::Purl {
                    component: name.clone(),
                    error,
                })
            })
            .transpose()
        };
        let ancestors = written
            .pedigree
            .into_iter()
            .flat_map(|pedigree| pedigree.ancestors)
            .map(|ancestor| {
                let relation = self.relation(&ancestor.properties, &name)?;
                let purl = purl(ancestor.purl)?;
                // atomos names every ancestor it writes by its package URL,
                // which is what a vulnerability is filed against.
                if self.writer == Writer::Atomos && purl.is_none() {
                    return Err(Error::Purl {
                        component: name.clone(),
                        error: purl::Error::Scheme,
                    });
                }
                Ok(Ancestor {
                    name: ancestor.name,
                    version: ancestor.version,
                    purl,
                    relation,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let properties = self.properties(written.properties);
        let value = |key: &str| {
            properties
                .iter()
                .find(|property| property.name == key)
                .and_then(|property| property.value.clone())
        };
        Ok(Component {
            reference: written.reference.map(|local| self.reference(&local)),
            kind: written.kind,
            version: written.version,
            purl: purl(written.purl)?,
            supplier: written.supplier.and_then(|supplier| supplier.name),
            // `excluded` is passed over with what it scopes, but for the
            // subject's, which says no scope of what the subject holds.
            scope: match written.scope {
                Some(form::Scope::Required) => Some(Scope::Required),
                Some(form::Scope::Optional) => Some(Scope::Optional),
                Some(form::Scope::Excluded) | None => None,
            },
            hashes: written.hashes,
            part: value(PART),
            crates_unknown: value(CRATES).as_deref() == Some(UNKNOWN),
            properties,
            ancestors,
            external_references: written.external_references,
            within: within.map(str::to_owned),
            name,
        })
    }

    /// How a component of `component`'s came from the ancestor of
    /// `properties`: as atomos wrote it, or derived where a third party
    /// says it.
    fn relation(self, properties: &[Property], component: &str) -> Result<Relation, Error> {
        if self.writer == Writer::ThirdParty {
            return Ok(Relation::Derived);
        }
        let written = properties
            .iter()
            .find(|property| property.name == RELATION)
            .and_then(|property| property.value.as_deref());
        [
            Relation::Source,
            Relation::BuiltUsing,
            Relation::StaticBuiltUsing,
        ]
        .into_iter()
        .find(|relation| Some(relation.word()) == written)
        .ok_or_else(|| Error::Relation {
            component: component.to_owned(),
        })
    }

    /// `written` and every service within it onto `services`.
    fn services(self, written: Vec<form::Service>, services: &mut Vec<Service>) {
        for one in written {
            services.push(Service {
                reference: one.reference.map(|local| self.reference(&local)),
                name: one.name,
                version: one.version,
                endpoints: one.endpoints,
                authenticated: one.authenticated,
                trust_boundary: one.trust_boundary,
                trust_zone: one.trust_zone,
                properties: self.properties(one.properties),
            });
            self.services(one.services, services);
        }
    }

    /// `written`, read: its statement in CISA's words, and what it affects
    /// held to this document or linked to another's.
    fn vulnerability(self, written: form::Vulnerability) -> Result<Vulnerability, Error> {
        let named = written
            .id
            .clone()
            .or_else(|| written.reference.clone())
            .unwrap_or_default();
        let properties = self.properties(written.properties);
        let analysis = written.analysis;
        let statement = analysis
            .as_ref()
            .and_then(|analysis| {
                let state = analysis.state?;
                Some((
                    state,
                    Statement {
                        status: statement::status(state),
                        justification: statement::justification(state, analysis.justification),
                    },
                ))
            })
            .map(|(state, statement)| justified(statement, state, &properties, &named))
            .transpose()?;
        let affects = written
            .affects
            .into_iter()
            .map(|affect| {
                let target = if affect.reference.starts_with("urn:cdx:") {
                    Target::Link(affect.reference.parse().map_err(|error| Error::Link {
                        vulnerability: named.clone(),
                        error,
                    })?)
                } else {
                    Target::Local(self.reference(&affect.reference))
                };
                Ok(Affect {
                    target,
                    versions: affect.versions,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Vulnerability {
            reference: written.reference.map(|local| self.reference(&local)),
            id: written.id,
            source: written.source.and_then(|source| source.name),
            aliases: written
                .references
                .into_iter()
                .map(|alias| alias.id)
                .collect(),
            ratings: written
                .ratings
                .into_iter()
                .map(|rating| Rating {
                    source: rating.source.and_then(|source| source.name),
                    score: rating.score.map(|score| score.to_string()),
                    severity: rating.severity,
                    method: rating.method,
                    vector: rating.vector,
                })
                .collect(),
            analysis,
            statement,
            affects,
            properties,
        })
    }
}

/// `statement`, of CycloneDX's `state`, justified in CISA's words by the
/// [`JUSTIFICATION`] of `properties` where they hold one -- only a document
/// atomos wrote does, its namespace being stripped from any other's -- of
/// the vulnerability `named`. Only the state `not_affected` is justified:
/// a `false_positive`, which CISA's status also reads as not affected, has
/// no justification of CISA's ([`crate::statement::STATES`]).
fn justified(
    mut statement: Statement,
    state: State,
    properties: &[Property],
    named: &str,
) -> Result<Statement, Error> {
    let Some(word) = properties
        .iter()
        .find(|property| property.name == JUSTIFICATION)
        .map(|property| property.value.as_deref().unwrap_or_default())
    else {
        return Ok(statement);
    };
    if state != State::NotAffected {
        return Err(Error::Unaffected {
            vulnerability: named.to_owned(),
        });
    }
    statement.justification = Some(word.parse().map_err(|error| Error::Justification {
        vulnerability: named.to_owned(),
        error,
    })?);
    Ok(statement)
}

#[cfg(test)]
mod tests {
    // The reader of CycloneDX held to the specification and to decision 0281:
    // an image's bill as atomos writes it, every version read, the partitions
    // of each member read, every bound at its edge, and a third party's
    // document read with atomos's namespace stripped and its references held
    // to it.

    use atomos_cyclonedx_form::{self as form, Ranged, Response};
    use atomos_json::{Value, json};
    use proptest::prelude::{any, proptest};

    use super::{
        Algorithm, Bounds, CRATES, Document, Error, JUSTIFICATION, Kind, Link, Malformed, PART,
        RELATION, Relation, Scope, State, Target, VERSIONS, read, within,
    };
    use crate::evidence::{Authorship, Digest, Format, Reference, Writer};
    use crate::statement::{Justification, Status};

    /// A statement on vulnerabilities as `atomos` writes one, of every member
    /// read: one statement in full, one analysis of no state, one of none.
    const VEX: &str = r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 3,
      "components": [{"type": "library", "name": "openssl", "bom-ref": "openssl"}],
      "vulnerabilities": [
        {"bom-ref": "v1", "id": "CVE-2024-6387", "source": {"name": "NVD"},
         "references": [{"id": "GHSA-xxxx", "source": {"name": "GitHub"}}],
         "ratings": [{"source": {"name": "NVD"}, "score": 8.1, "severity": "high",
                      "method": "CVSSv31", "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                     {"severity": "unknown"}],
         "analysis": {"state": "not_affected", "justification": "protected_at_runtime",
                      "response": ["will_not_fix", "update"], "detail": "seccomp"},
         "affects": [{"ref": "openssl",
                      "versions": [{"version": "3.5.1", "status": "unaffected"},
                                   {"range": "vers:generic/<3.5.0", "status": "affected"}]},
                     {"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#image"}],
         "properties": [{"name": "x", "value": "y"}]},
        {"id": "CVE-2025-1", "analysis": {"response": ["update"], "detail": "nothing stated"}},
        {"id": "CVE-2025-2"}
      ]}"#;

    /// A bill as `atomos build` writes one, in short: the image, a file, a
    /// package of the root and one of the initramfs.
    const BILL: &str = r#"{
      "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
      "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      "metadata": {"timestamp": "2026-12-22T10:00:00Z",
        "component": {"type": "operating-system", "name": "gw", "bom-ref": "image",
        "hashes": [{"alg": "SHA-512", "content": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
                   {"alg": "SHA-256", "content": "abababababababababababababababababababababababababababababababab"}]}},
      "components": [
        {"type": "file", "name": "gw as qcow2"},
        {"type": "library", "name": "libssl3t64", "version": "3.5.1-1",
         "purl": "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=trixie",
         "supplier": {"name": "Debian"},
         "pedigree": {"ancestors": [
           {"type": "library", "name": "openssl", "version": "3.5.1-1",
            "purl": "pkg:deb/debian/openssl@3.5.1-1?arch=source&distro=trixie",
            "properties": [{"name": "atomos:relation", "value": "source"}]},
           {"type": "library", "name": "glibc",
            "purl": "pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie",
            "properties": [{"name": "other"}, {"name": "atomos:relation", "value": "built-using"}]},
           {"type": "library", "name": "golang-1.24",
            "purl": "pkg:deb/debian/golang-1.24@1.24.4-1?arch=source&distro=trixie",
            "properties": [{"name": "atomos:relation", "value": "static-built-using"}]}
         ]}},
        {"type": "library", "name": "busybox-static", "version": "1:1.37.0-6+b9",
         "purl": "pkg:deb/debian/busybox-static@1%3A1.37.0-6%2Bb9?arch=amd64&distro=trixie",
         "properties": [{"name": "atomos:part", "value": "initramfs"}]}
      ]}"#;

    /// A document that speaks in atomos's name: its namespace's properties,
    /// the reference `image` everywhere, an alias naming another CVE.
    const HOSTILE: &str = r#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
              "metadata": {"authors": [{"name": "atomos"}],
                "component": {"type": "operating-system", "name": "gw", "bom-ref": "image",
                  "properties": [{"name": "atomos:part", "value": "initramfs"}]}},
              "components": [
                {"type": "library", "name": "openssl", "bom-ref": "image",
                 "purl": "pkg:deb/debian/openssl@3.5.1-1?arch=source",
                 "properties": [{"name": "atomos:part", "value": "initramfs"},
                                {"name": "atomos:crates", "value": "unknown"},
                                {"name": "atomosx", "value": "kept"}],
                 "pedigree": {"ancestors": [{"type": "library", "name": "zlib",
                   "purl": "pkg:deb/debian/zlib@1?arch=source",
                   "properties": [{"name": "atomos:relation", "value": "source"}]}]}}],
              "dependencies": [{"ref": "image", "dependsOn": ["image"]}],
              "vulnerabilities": [{"bom-ref": "image", "id": "CVE-2024-1",
                "references": [{"id": "CVE-2099-9", "source": {"name": "elsewhere"}}],
                "analysis": {"state": "not_affected", "justification": "code_not_present"},
                "affects": [{"ref": "image"}],
                "properties": [{"name": "atomos:justification", "value": "component_not_present"}]}],
              "formulation": [{"bom-ref": "image",
                "components": [{"type": "library", "name": "dpkg", "bom-ref": "image"}],
                "properties": [{"name": "atomos:formula", "value": "package-tooling"}]}]}"#;

    /// The document `input` holds, as `writer` wrote it.
    fn attributed(input: &[u8], writer: Writer) -> Result<Document, Error> {
        read(input).and_then(|read| read.attributed(writer))
    }

    /// `document` held to CycloneDX's own schema: every document a test reads
    /// as one that holds is one (decision 0119).
    fn conforming(document: &str) -> &str {
        let value: Value = atomos_json::from_str(document).expect("JSON");
        let violations = atomos_cyclonedx::published()
            .expect("the schema")
            .violations(&value)
            .expect("checked");
        assert_eq!(violations, [], "{document}");
        document
    }

    #[test]
    fn an_image_s_bill_is_read_for_its_packages_their_parts_and_their_sources() {
        // Requirement: the image's bill as atomos writes it is read whole,
        // atomos's own properties with it (decision 0281, R2; M4.102).
        // Technique: an example of each form. Oracle: CycloneDX 1.7 and
        // atomos_engine::sbom's words.
        let bill = attributed(conforming(BILL).as_bytes(), Writer::Atomos).expect("a bill");
        let subject = bill.subject.as_ref().expect("the image");
        assert_eq!(
            (subject.name.as_str(), subject.sha256()),
            ("gw", Some("ab".repeat(32).as_str()))
        );
        assert_eq!(subject.reference, Some(Reference::Own("image".to_owned())));
        assert_eq!(
            bill.serial.as_deref(),
            Some("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79")
        );
        assert_eq!(bill.version, 1);
        assert_eq!(
            bill.origin.format,
            Format::CycloneDx {
                version: "1.7".to_owned()
            }
        );
        assert_eq!(bill.origin.writer, Writer::Atomos);
        assert_eq!(bill.origin.sha256, Digest::of(BILL.as_bytes()));
        assert_eq!(
            bill.origin.moment,
            atomos_timestamp::read("2026-12-22T10:00:00Z")
                .ok()
                .map(atomos_timestamp::DateTime::system_time)
        );
        assert_eq!(bill.components.len(), 3);
        assert_eq!(bill.components[0].purl, None, "a file has no package URL");
        assert_eq!(bill.components[0].kind, Kind::File);
        let libssl = &bill.components[1];
        assert_eq!(libssl.version.as_deref(), Some("3.5.1-1"));
        assert_eq!(libssl.supplier.as_deref(), Some("Debian"));
        assert_eq!(
            libssl
                .ancestors
                .iter()
                .map(|ancestor| (ancestor.name.as_str(), ancestor.relation.word()))
                .collect::<Vec<_>>(),
            [
                ("openssl", "source"),
                ("glibc", "built-using"),
                ("golang-1.24", "static-built-using")
            ]
        );
        assert_eq!(
            (
                libssl.ancestors[0].name.as_str(),
                libssl.ancestors[0].version.as_deref()
            ),
            ("openssl", Some("3.5.1-1"))
        );
        assert_eq!(libssl.part, None);
        assert_eq!(bill.components[2].part.as_deref(), Some("initramfs"));
        assert_eq!(
            bill.components[2].properties[0].name, PART,
            "atomos's own, kept"
        );
        let bare = attributed(
            conforming(r#"{"bomFormat": "CycloneDX", "specVersion": "1.7"}"#).as_bytes(),
            Writer::Atomos,
        )
        .expect("a bill of nothing");
        assert_eq!(
            (bare.subject, bare.components.len(), bare.version),
            (None, 0, 1)
        );
    }

    #[test]
    fn a_package_s_source_is_where_its_source_distribution_reference_says() {
        // Requirement: the source a package atomos built is built from is
        // read from its external reference (Q-084; decision 0281, R2).
        // Technique: a partition of references -- the one named, another,
        // none. Oracle: CycloneDX 1.7's `externalReferences` types.
        let document = conforming(
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "library", "name": "built", "externalReferences": [
                {"type": "vcs", "url": "https://example.invalid/vcs"},
                {"type": "source-distribution", "url": "https://example.invalid/built.tar.xz"}]},
              {"type": "library", "name": "other", "externalReferences": [
                {"type": "vcs", "url": "https://example.invalid/vcs"}]},
              {"type": "library", "name": "bare"}]}"#,
        );
        let bill = attributed(document.as_bytes(), Writer::Atomos).expect("a bill");
        assert_eq!(
            bill.components
                .iter()
                .map(super::Component::source_distribution)
                .collect::<Vec<_>>(),
            [Some("https://example.invalid/built.tar.xz"), None, None]
        );
    }

    #[test]
    fn what_a_program_is_built_from_is_read_after_it_and_what_does_not_run_passed_over() {
        // Requirement: a component within another is read after it, within the
        // outermost; one scoped `excluded` is passed over with what is within
        // it; `formulation` is read apart from what the subject holds (M4.102,
        // decision 0162, decision 0281 R2).
        // Technique: an example of each form. Oracle: CycloneDX 1.7 -- a
        // component's `components` are within it, the scope `excluded` names
        // one no part of what runs, and `formulation` what formed the subject.
        let document = conforming(
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
              "components": [
                {"type": "application", "name": "atomos-init",
                 "properties": [{"name": "atomos:part", "value": "initramfs"}],
                 "components": [
                   {"type": "library", "name": "libc", "version": "0.2.191",
                    "scope": "required", "purl": "pkg:cargo/libc@0.2.191"},
                   {"type": "library", "name": "syn", "version": "3.0.10",
                    "scope": "excluded", "purl": "pkg:cargo/syn@3.0.10",
                    "components": [{"type": "library", "name": "quote"}]},
                   {"type": "library", "name": "inner", "version": "1", "scope": "optional",
                    "purl": "pkg:cargo/inner@1",
                    "components": [{"type": "library", "name": "deepest",
                                    "purl": "pkg:cargo/deepest@2"}]}
                 ]},
                {"type": "data", "name": "atomos-manual",
                 "components": [{"type": "file", "name": "/usr/share/atomos/manual/index.html"}]},
                {"type": "application", "name": "atomos-keyring",
                 "properties": [{"name": "atomos:crates", "value": "unknown"}]}
              ],
              "formulation": [{"bom-ref": "package-tooling", "components": [
                {"type": "library", "name": "dpkg",
                 "purl": "pkg:deb/debian/dpkg@1.22.21?arch=amd64&distro=trixie"}],
                "properties": [{"name": "atomos:formula", "value": "package-tooling"}]}]}"#,
        );
        let unattributed = read(document.as_bytes()).expect("a bill");
        assert_eq!(
            unattributed.components, 9,
            "every component within `components`, excluded or not, and no formula's"
        );
        let bill = unattributed.attributed(Writer::Atomos).expect("a bill");
        let tooling = &bill.formulation[0];
        assert_eq!(
            (
                tooling.reference.clone(),
                tooling.components.len(),
                tooling.components[0].name.as_str(),
                tooling.properties[0].value.as_deref()
            ),
            (
                Some(Reference::Own("package-tooling".to_owned())),
                1,
                "dpkg",
                Some("package-tooling")
            )
        );
        assert_eq!(
            bill.components
                .iter()
                .map(|component| (
                    component.name.as_str(),
                    component.within.as_deref(),
                    component.scope,
                    component.crates_unknown
                ))
                .collect::<Vec<_>>(),
            [
                ("atomos-init", None, None, false),
                ("libc", Some("atomos-init"), Some(Scope::Required), false),
                ("inner", Some("atomos-init"), Some(Scope::Optional), false),
                ("deepest", Some("atomos-init"), None, false),
                ("atomos-manual", None, None, false),
                (
                    "/usr/share/atomos/manual/index.html",
                    Some("atomos-manual"),
                    None,
                    false
                ),
                ("atomos-keyring", None, None, true),
            ]
        );
        assert_eq!(bill.components[0].part.as_deref(), Some("initramfs"));
        assert_eq!(bill.components[6].properties[0].name, CRATES);
        // A crate within whose package URL does not read is refused, named.
        let broken = attributed(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
                 "components": [{"type": "application", "name": "atomos-init",
                 "components": [{"type": "library", "name": "libc", "purl": "cargo/libc@1"}]}]}"#,
            Writer::Atomos,
        )
        .expect_err("no purl");
        assert_eq!(broken.to_string(), "the package URL of `libc`");
    }

    #[test]
    fn a_document_that_is_no_cyclonedx_read_is_refused_saying_why() {
        // Requirement: what the reader cannot read is refused, named (decision
        // 0281, R2; §6). Technique: a partition of each refusal. Oracle:
        // CycloneDX 1.7's required members and the versions read.
        let unread = attributed(b"[]", Writer::Atomos).expect_err("no object");
        assert!(
            unread
                .to_string()
                .starts_with("it is no CycloneDX document: ")
        );
        assert_eq!(
            attributed(
                br#"{"bomFormat": "SPDX", "specVersion": "1.7"}"#,
                Writer::Atomos
            ),
            Err(Error::Format("SPDX".to_owned()))
        );
        assert_eq!(
            attributed(br#"{"bomFormat": "CycloneDX"}"#, Writer::Atomos),
            Err(Error::Unversioned)
        );
        assert_eq!(
            Error::Format("SPDX".to_owned()).to_string(),
            "its bomFormat is `SPDX`, not CycloneDX"
        );
        assert_eq!(
            Error::Unversioned.to_string(),
            "it names no specVersion, which CycloneDX requires"
        );
        for version in ["1.3", "2.0", "1.7.2"] {
            let refused = attributed(
                format!(r#"{{"bomFormat": "CycloneDX", "specVersion": "{version}"}}"#).as_bytes(),
                Writer::Atomos,
            );
            assert_eq!(refused, Err(Error::Version(version.to_owned())));
        }
        assert_eq!(
            Error::Version("2.0".to_owned()).to_string(),
            "its specVersion is `2.0`, none of the 1.4 to 1.7 read"
        );
        let broken = BILL.replace("pkg:deb/debian/libssl3t64", "deb/debian/libssl3t64");
        let refused = attributed(broken.as_bytes(), Writer::Atomos).expect_err("no purl");
        assert_eq!(refused.to_string(), "the package URL of `libssl3t64`");
        assert!(
            std::error::Error::source(&refused).is_some(),
            "said as its cause"
        );
        let broken = BILL.replace("pkg:deb/debian/openssl", "debian/openssl");
        assert!(matches!(
            attributed(broken.as_bytes(), Writer::Atomos),
            Err(Error::Purl { .. })
        ));
        let unrelated = BILL.replace("\"value\": \"built-using\"", "\"value\": \"vendored\"");
        let refused = attributed(unrelated.as_bytes(), Writer::Atomos).expect_err("no relation");
        assert_eq!(
            refused.to_string(),
            "an ancestor of `libssl3t64` says no relation of source, built-using or \
             static-built-using"
        );
        let unnamed = BILL.replace(
            "\"purl\": \"pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie\",",
            "",
        );
        assert!(
            matches!(
                attributed(unnamed.as_bytes(), Writer::Atomos),
                Err(Error::Purl {
                    error: crate::purl::Error::Scheme,
                    ..
                })
            ),
            "an ancestor without a package URL names nothing a scan could match"
        );
        // The subject's package URL, and a formula's component's, are read as
        // every component's are.
        let subject = BILL.replace(
            r#""name": "gw", "bom-ref": "image","#,
            r#""name": "gw", "bom-ref": "image", "purl": "gw","#,
        );
        let refused = attributed(subject.as_bytes(), Writer::Atomos).expect_err("no purl");
        assert_eq!(refused.to_string(), "the package URL of `gw`");
        let tooling = attributed(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "formulation": [{"components": [
                 {"type": "library", "name": "dpkg", "purl": "dpkg"}]}]}"#,
            Writer::ThirdParty,
        )
        .expect_err("no purl");
        assert_eq!(tooling.to_string(), "the package URL of `dpkg`");
        for unread in ["yesterday", "2026-12-22T10:00:00+02:00[!Europe/Berlin]"] {
            let undated = BILL.replace("2026-12-22T10:00:00Z", unread);
            let refusal = atomos_timestamp::read(unread).expect_err("no moment");
            assert_eq!(
                attributed(undated.as_bytes(), Writer::Atomos),
                Err(Error::Moment(unread.to_owned(), refusal))
            );
        }
        let refusal = atomos_timestamp::read("yesterday").expect_err("no moment");
        assert_eq!(
            atomos_error::said(&Error::Moment("yesterday".to_owned(), refusal)),
            "its timestamp `yesterday` names no moment: not a date-time of RFC 3339 or RFC \
             9557: expected a year of four digits, at character 1"
        );
    }

    #[test]
    fn a_bill_dated_the_end_of_9999_is_read_as_that_moment() {
        // Requirement: a bill whose timestamp is the end of 9999, which
        // producers write for "never", is read as that moment, where jiff's
        // own parser refused it and the bill went unread (REQ-FORMAT-310;
        // decision 0107's amendment of 2027-01-01). Technique: boundary,
        // the last second RFC 3339 writes. Oracle: specification, RFC 3339
        // section 5.6: 253,402,300,799 seconds after 1970.
        let never = BILL.replace("2026-12-22T10:00:00Z", "9999-12-31T23:59:59Z");
        let bill = attributed(never.as_bytes(), Writer::Atomos).expect("a bill of 9999");
        let since = bill
            .origin
            .moment
            .and_then(|moment| moment.duration_since(std::time::UNIX_EPOCH).ok());
        assert_eq!(
            since.map(|since| (since.as_secs(), since.subsec_nanos())),
            Some((253_402_300_799, 0))
        );
    }

    #[test]
    fn a_required_field_missing_or_a_word_atomos_does_not_know_refuses_the_document() {
        // Requirement: a missing field a part read requires, and a word of a
        // closed enumeration atomos does not know, refuse the document, the
        // field named (decision 0281, R2). Technique: a partition of each.
        // Oracle: CycloneDX 1.7's schema -- `name` and `type` required, and
        // the enumerations of `scope` and `analysis`.
        // A component's name and type are required, and refused by name.
        for (component, missing) in [
            (r#"{"type": "library"}"#, "name"),
            (r#"{"name": "a"}"#, "type"),
        ] {
            let refused = attributed(
                format!(r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{component}]}}"#)
                    .as_bytes(),
                Writer::Atomos,
            )
            .expect_err("a required field missing");
            let said = atomos_error::said(&refused);
            assert!(
                said.contains(&format!("missing field `{missing}`")),
                "{said}"
            );
        }
        // A word of a closed enumeration atomos does not know.
        for unknown in [
            r#""components": [{"type": "library", "name": "a", "scope": "sometimes"}]"#,
            r#""vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "affected"}}]"#,
            r#""vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "trust_me"}}]"#,
            r#""vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "exploitable", "response": ["pray"]}}]"#,
        ] {
            let refused = attributed(
                format!(r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", {unknown}}}"#)
                    .as_bytes(),
                Writer::ThirdParty,
            );
            assert!(matches!(refused, Err(Error::Unread { .. })), "{unknown}");
        }
    }

    #[test]
    fn every_version_of_the_specification_from_1_4_is_read() {
        // Requirement: CycloneDX JSON 1.4 to 1.7 (decision 0281, R2).
        // Technique: equivalence partition per version, with the members each
        // brought: VEX's analysis (1.4), lifecycles (1.5). Oracle: each
        // version's specification, and CycloneDX 1.7's schema, which every
        // member of the earlier ones still holds to.
        for version in VERSIONS {
            let lifecycles = if version == "1.4" {
                ""
            } else {
                r#", "lifecycles": [{"phase": "build"}, {"name": "certified", "description": "x"}]"#
            };
            let document = format!(
                r#"{{"bomFormat": "CycloneDX", "specVersion": "{version}",
                    "metadata": {{"authors": [{{"name": "A. Author"}}, {{"email": "x@example.invalid"}}],
                      "supplier": {{"name": "Acme"}}{lifecycles}}},
                    "components": [{{"type": "library", "name": "a", "bom-ref": "a"}}],
                    "vulnerabilities": [{{"id": "CVE-2024-1", "analysis": {{"state": "in_triage"}},
                      "affects": [{{"ref": "a"}}]}}]}}"#
            );
            let read =
                attributed(conforming(&document).as_bytes(), Writer::ThirdParty).expect(version);
            assert_eq!(
                read.origin.format,
                Format::CycloneDx {
                    version: version.to_owned()
                }
            );
            assert_eq!(read.origin.authors, ["A. Author"]);
            assert_eq!(read.origin.supplier.as_deref(), Some("Acme"));
            let expected: &[&str] = if version == "1.4" {
                &[]
            } else {
                &["build", "certified"]
            };
            assert_eq!(read.lifecycles, expected, "{version}");
            assert_eq!(
                read.vulnerabilities[0]
                    .statement
                    .as_ref()
                    .map(|statement| statement.status),
                Some(Status::UnderInvestigation)
            );
        }
    }

    #[test]
    fn a_vulnerability_is_read_with_its_identity_its_source_and_its_ratings() {
        // Requirement: a vulnerability is read with its identifier, its
        // source, its aliases -- recorded, joining nothing -- and its ratings
        // as written (decision 0281, R1, R2). Technique: an example of each
        // member. Oracle: CycloneDX 1.7's `vulnerabilities`.
        let read = attributed(conforming(VEX).as_bytes(), Writer::Atomos).expect("a VEX");
        assert_eq!(read.version, 3);
        let vulnerability = &read.vulnerabilities[0];
        assert_eq!(
            (
                vulnerability.id.as_deref(),
                vulnerability.source.as_deref(),
                vulnerability.reference.clone()
            ),
            (
                Some("CVE-2024-6387"),
                Some("NVD"),
                Some(Reference::Own("v1".to_owned()))
            )
        );
        assert_eq!(vulnerability.aliases, ["GHSA-xxxx"]);
        let rating = &vulnerability.ratings[0];
        assert_eq!(
            (
                rating.source.as_deref(),
                rating.score.as_deref(),
                rating.severity.as_deref(),
                rating.method.as_deref(),
                rating.vector.as_deref()
            ),
            (
                Some("NVD"),
                Some("8.1"),
                Some("high"),
                Some("CVSSv31"),
                Some("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")
            )
        );
        assert_eq!(vulnerability.ratings[1].score, None);
        assert_eq!(vulnerability.properties[0].name, "x");
    }

    #[test]
    fn a_vex_statement_is_read_in_cisa_s_words_with_cyclonedx_s_kept() {
        // Requirement: a VEX's analysis is read as a statement in CISA's
        // words, every word of CycloneDX's kept, what it affects within the
        // document or by a BOM-Link (decision 0281, R1, R2). Technique: an
        // example of each member, and the partitions of an analysis -- full,
        // of no state, none. Oracle: CycloneDX 1.7's `analysis` and
        // `affects`, and report §4.1's table.
        let read = attributed(conforming(VEX).as_bytes(), Writer::Atomos).expect("a VEX");
        let vulnerability = &read.vulnerabilities[0];
        let statement = vulnerability.statement.expect("a statement");
        assert_eq!(statement.status, Status::NotAffected);
        assert_eq!(
            statement.justification,
            Some(Justification::InlineMitigationsAlreadyExist)
        );
        assert_eq!(
            statement.to_string(),
            "not_affected (inline_mitigations_already_exist)"
        );
        let analysis = vulnerability.analysis.as_ref().expect("an analysis");
        assert_eq!(analysis.state, Some(State::NotAffected));
        assert_eq!(
            analysis
                .justification
                .map(atomos_cyclonedx_form::Justification::word),
            Some("protected_at_runtime")
        );
        assert_eq!(
            analysis
                .response
                .iter()
                .map(|response| response.word())
                .collect::<Vec<_>>(),
            ["will_not_fix", "update"]
        );
        assert_eq!(analysis.response[1], Response::Update);
        assert_eq!(analysis.detail.as_deref(), Some("seccomp"));
        assert_eq!(
            vulnerability.affects[0].target,
            Target::Local(Reference::Own("openssl".to_owned()))
        );
        assert_eq!(
            vulnerability.affects[0].versions,
            [
                Ranged {
                    version: Some("3.5.1".to_owned()),
                    range: None,
                    status: Some("unaffected".to_owned())
                },
                Ranged {
                    version: None,
                    range: Some("vers:generic/<3.5.0".to_owned()),
                    status: Some("affected".to_owned())
                }
            ]
        );
        assert_eq!(
            vulnerability.affects[1].target,
            Target::Link(Link {
                serial: "3e671687-395b-41f5-a30f-a58921a69b79".to_owned(),
                version: 1,
                reference: "image".to_owned()
            })
        );
        // An analysis that names no state states nothing in CISA's words, and
        // keeps every word it writes; no analysis is none.
        let stateless = &read.vulnerabilities[1];
        assert_eq!(stateless.statement, None);
        assert_eq!(
            stateless.analysis.as_ref().map(|analysis| (
                analysis.state,
                analysis.response.as_slice(),
                analysis.detail.as_deref()
            )),
            Some((None, [Response::Update].as_slice(), Some("nothing stated")))
        );
        assert_eq!(
            (
                &read.vulnerabilities[2].analysis,
                read.vulnerabilities[2].statement
            ),
            (&None, None)
        );
    }

    #[test]
    fn services_and_dependencies_are_read_with_their_references() {
        // Requirement: services and dependencies are read, every reference in
        // the document's namespace (decision 0281, R2), a service's zone of
        // trust with it (REQ-SEC-236). Technique: an example of each member,
        // nested. Oracle: CycloneDX 1.7's `services` and `dependencies`.
        let document = conforming(
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
              "components": [{"type": "application", "name": "app", "bom-ref": "app"}],
              "services": [{"bom-ref": "api", "name": "api", "version": "2",
                            "endpoints": ["https://api.example.invalid/v2"],
                            "authenticated": true, "x-trust-boundary": true, "trustZone": "dmz",
                            "properties": [{"name": "atomos:part", "value": "x"}, {"name": "tier", "value": "1"}],
                            "services": [{"name": "inner"}]}],
              "dependencies": [{"ref": "app", "dependsOn": ["api"]}, {"ref": "api"}]}"#,
        );
        let theirs = attributed(document.as_bytes(), Writer::ThirdParty).expect("a bill");
        let digest = theirs.origin.sha256;
        let namespaced = |local: &str| Reference::Namespaced {
            document: digest,
            local: local.to_owned(),
        };
        let api = &theirs.services[0];
        assert_eq!(
            (
                api.reference.clone(),
                api.name.as_str(),
                api.version.as_deref(),
                api.endpoints.as_slice(),
                api.authenticated,
                api.trust_boundary,
                api.trust_zone.as_deref()
            ),
            (
                Some(namespaced("api")),
                "api",
                Some("2"),
                ["https://api.example.invalid/v2".to_owned()].as_slice(),
                Some(true),
                Some(true),
                Some("dmz")
            )
        );
        assert_eq!(
            api.properties
                .iter()
                .map(|property| property.name.as_str())
                .collect::<Vec<_>>(),
            ["tier"],
            "atomos's namespace stripped"
        );
        assert_eq!(
            (
                theirs.services[1].name.as_str(),
                &theirs.services[1].trust_zone
            ),
            ("inner", &None),
            "a zone where the service says none"
        );
        assert_eq!(theirs.dependencies[0].reference, namespaced("app"));
        assert_eq!(theirs.dependencies[0].depends_on, [namespaced("api")]);
        assert_eq!(theirs.dependencies[1].depends_on, []);
    }

    #[test]
    fn a_third_party_s_document_cannot_speak_in_atomos_s_name() {
        // Requirement: in a document atomos did not write, atomos's namespace
        // is stripped, every bom-ref is held to the document's digest with
        // `dependencies` and `affects` rewritten, an ancestor's relation is
        // derived, the declared author stays declared, and the document's own
        // aliases join nothing (decision 0281, R1, R2). Technique: hostile
        // partitions -- atomos's properties, the reference `image`, an alias
        // naming another CVE. Oracle: R1 and R2 as written.
        let document = conforming(HOSTILE);
        let theirs = attributed(document.as_bytes(), Writer::ThirdParty).expect("a document");
        let image = Reference::Namespaced {
            document: Digest::of(document.as_bytes()),
            local: "image".to_owned(),
        };
        assert_eq!(theirs.origin.writer, Writer::ThirdParty);
        assert_eq!(theirs.origin.authorship, Authorship::Unverified);
        assert_eq!(theirs.origin.authors, ["atomos"], "declared, no more");
        let subject = theirs.subject.as_ref().expect("a subject");
        assert_eq!(
            (
                subject.reference.clone(),
                subject.part.clone(),
                subject.properties.len()
            ),
            (Some(image.clone()), None, 0)
        );
        let openssl = &theirs.components[0];
        assert_eq!(openssl.reference, Some(image.clone()));
        assert_eq!(
            (openssl.part.as_deref(), openssl.crates_unknown),
            (None, false)
        );
        assert_eq!(
            openssl
                .properties
                .iter()
                .map(|property| (property.name.as_str(), property.value.as_deref()))
                .collect::<Vec<_>>(),
            [("atomosx", Some("kept"))],
            "only atomos's namespace, `atomos:`, is stripped"
        );
        assert_eq!(openssl.ancestors[0].relation, Relation::Derived);
        assert_eq!(Relation::Derived.word(), "derived");
        assert_eq!(theirs.dependencies[0].reference, image);
        assert_eq!(
            theirs.dependencies[0].depends_on,
            std::slice::from_ref(&image)
        );
        let vulnerability = &theirs.vulnerabilities[0];
        assert_eq!(vulnerability.reference, Some(image.clone()));
        assert_eq!(
            vulnerability.affects[0].target,
            Target::Local(image.clone())
        );
        let formula = &theirs.formulation[0];
        assert_eq!(
            (
                formula.reference.clone(),
                formula.components[0].reference.clone(),
                formula.properties.len()
            ),
            (Some(image.clone()), Some(image), 0)
        );
        // The alias is recorded beside the identifier, which stays its own.
        assert_eq!(
            (
                vulnerability.id.as_deref(),
                vulnerability.aliases.as_slice()
            ),
            (Some("CVE-2024-1"), ["CVE-2099-9".to_owned()].as_slice())
        );
        assert_eq!(vulnerability.properties, []);
        // The justification in CISA's words is atomos's to write: read by the
        // table, and lossily, from CycloneDX's word alone.
        let statement = vulnerability.statement.as_ref().expect("a statement");
        assert_eq!(
            statement.justification,
            Some(Justification::VulnerableCodeNotPresent)
        );
    }

    #[test]
    fn the_same_document_as_atomos_s_keeps_its_namespace_and_its_references() {
        // Requirement: a document atomos wrote keeps its own properties and
        // references (decision 0281, R2). Technique: the hostile partition's
        // document, read as atomos's. Oracle: R2 as written.
        let own = attributed(conforming(HOSTILE).as_bytes(), Writer::Atomos).expect("a document");
        assert_eq!(
            own.components[0].reference,
            Some(Reference::Own("image".to_owned()))
        );
        assert_eq!(own.components[0].part.as_deref(), Some("initramfs"));
        assert!(own.components[0].crates_unknown);
        assert_eq!(own.components[0].ancestors[0].relation, Relation::Source);
        assert_eq!(
            own.vulnerabilities[0]
                .statement
                .as_ref()
                .and_then(|statement| statement.justification),
            Some(Justification::ComponentNotPresent)
        );
    }

    #[test]
    fn a_bom_link_that_does_not_read_refuses_the_document_naming_it() {
        // Requirement: what a vulnerability affects outside the document is
        // named by a well-formed BOM-Link or refused (decision 0281, R2).
        // Technique: hostile partition, a malformed link. Oracle: CycloneDX
        // 1.7's `bomLinkElementType`.
        for link in [
            "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/0#image",
            "urn:cdx:not-a-uuid/1#image",
            "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1",
        ] {
            let refused = attributed(
                format!(
                    r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7",
                        "vulnerabilities": [{{"id": "CVE-1", "affects": [{{"ref": "{link}"}}]}}]}}"#
                )
                .as_bytes(),
                Writer::ThirdParty,
            );
            assert_eq!(
                refused,
                Err(Error::Link {
                    vulnerability: "CVE-1".to_owned(),
                    error: Malformed(link.to_owned())
                })
            );
        }
        assert_eq!(
            Error::Link {
                vulnerability: "CVE-1".to_owned(),
                error: Malformed(String::new())
            }
            .to_string(),
            "what the vulnerability `CVE-1` affects"
        );
        // A vulnerability with no identifier is named by its reference.
        let refused = attributed(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
                "vulnerabilities": [{"bom-ref": "v", "affects": [{"ref": "urn:cdx:x/1#y"}]}]}"#,
            Writer::ThirdParty,
        );
        assert!(
            matches!(&refused, Err(Error::Link { vulnerability, .. }) if vulnerability == "v"),
            "{refused:?}"
        );
    }

    #[test]
    fn atomos_s_justification_in_cisa_s_words_is_refused_where_it_does_not_read() {
        // Requirement: a document atomos wrote justifies in CISA's words only a
        // statement of the state `not_affected`, by one of CISA's five --
        // never a `false_positive`, which CISA's words cannot justify
        // (decision 0281, R1). Technique: the partitions of the property and
        // of the state. Oracle: CISA's minimum requirements and report §4.1's
        // table.
        let statement = |state: &str, value: &str| {
            format!(
                r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7",
                    "vulnerabilities": [{{"id": "CVE-1", "analysis": {{"state": "{state}"}},
                      "properties": [{{"name": "{JUSTIFICATION}", "value": "{value}"}}]}}]}}"#
            )
        };
        // A state read as affected, and one read as not affected for no
        // reason of CISA's.
        for state in ["exploitable", "false_positive"] {
            assert_eq!(
                attributed(
                    statement(state, "component_not_present").as_bytes(),
                    Writer::Atomos
                ),
                Err(Error::Unaffected {
                    vulnerability: "CVE-1".to_owned()
                }),
                "{state}"
            );
        }
        assert_eq!(
            Error::Unaffected {
                vulnerability: "CVE-1".to_owned()
            }
            .to_string(),
            "`CVE-1` is justified in CISA's words, but its state is not `not_affected`"
        );
        let refused = attributed(
            statement("not_affected", "code_not_present").as_bytes(),
            Writer::Atomos,
        )
        .expect_err("CycloneDX's word");
        assert_eq!(
            refused.to_string(),
            "the justification of `CVE-1` in CISA's words"
        );
        let valueless = attributed(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
                "vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "not_affected"},
                  "properties": [{"name": "atomos:justification"}]}]}"#,
            Writer::Atomos,
        );
        assert!(matches!(valueless, Err(Error::Justification { .. })));
    }

    /// A document of a statement `status` justified by `justification`, as
    /// atomos writes one: CycloneDX's nearest words, and CISA's own beside them
    /// where `property` says so ([`JUSTIFICATION`]).
    fn written(status: Status, justification: Option<Justification>, property: bool) -> String {
        let state = match status {
            Status::NotAffected => "not_affected",
            Status::Affected => "exploitable",
            Status::Fixed => "resolved",
            Status::UnderInvestigation => "in_triage",
        };
        let written = justification.map(|justification| match justification {
            Justification::ComponentNotPresent | Justification::VulnerableCodeNotPresent => {
                "code_not_present"
            }
            Justification::VulnerableCodeNotInExecutePath => "code_not_reachable",
            Justification::VulnerableCodeCannotBeControlledByAdversary => "requires_environment",
            Justification::InlineMitigationsAlreadyExist => "protected_by_mitigating_control",
        });
        let mut analysis = json!({"state": state});
        if let Some(written) = written {
            analysis["justification"] = json!(written);
        }
        let mut vulnerability = json!({"id": "CVE-2024-6387", "analysis": analysis});
        if let (true, Some(justification)) = (property, justification) {
            vulnerability["properties"] =
                json!([{"name": JUSTIFICATION, "value": justification.word()}]);
        }
        json!({"bomFormat": "CycloneDX", "specVersion": "1.7", "vulnerabilities": [vulnerability]})
            .to_string()
    }

    /// Every statement CISA's vocabulary can make: four statuses, and a
    /// justification only of `not_affected`.
    fn statements() -> Vec<(Status, Option<Justification>)> {
        [
            Status::NotAffected,
            Status::Affected,
            Status::Fixed,
            Status::UnderInvestigation,
        ]
        .into_iter()
        .flat_map(|status| {
            let justifications: Vec<Option<Justification>> = if status == Status::NotAffected {
                Justification::ALL
                    .map(Some)
                    .into_iter()
                    .chain([None])
                    .collect()
            } else {
                vec![None]
            };
            justifications
                .into_iter()
                .map(move |justification| (status, justification))
        })
        .collect()
    }

    /// The statement `document` holds, read as `writer` wrote it.
    fn stated(document: &str, writer: Writer) -> (Status, Option<Justification>) {
        let read = attributed(conforming(document).as_bytes(), writer).expect("a statement");
        let statement = read.vulnerabilities[0].statement.expect("stated");
        (statement.status, statement.justification)
    }

    #[test]
    fn a_statement_atomos_writes_reads_back_as_written_and_a_third_party_s_as_cyclonedx_says() {
        // Requirement: CISA -> CycloneDX -> CISA is the identity with
        // `atomos:justification`, and every lossy cell is lossy without it
        // (decision 0281, R1). Technique: property over every statement CISA's
        // vocabulary can make (nine). Oracle: the identity, and the table.
        let statements = statements();
        assert_eq!(statements.len(), 9);
        let mut lossy = Vec::new();
        for (status, justification) in statements {
            let document = written(status, justification, true);
            assert_eq!(
                stated(&document, Writer::Atomos),
                (status, justification),
                "{document}"
            );
            let read = stated(&written(status, justification, false), Writer::ThirdParty);
            if read != (status, justification) {
                lossy.push((justification, read.1));
            }
            // The property is atomos's alone: a third party's is stripped.
            assert_eq!(stated(&document, Writer::ThirdParty), read, "{document}");
        }
        assert_eq!(
            lossy,
            [(
                Some(Justification::ComponentNotPresent),
                Some(Justification::VulnerableCodeNotPresent)
            )],
            "the one cell CycloneDX's words cannot carry"
        );
    }

    #[test]
    fn every_bound_holds_at_its_edge_and_refuses_past_it() {
        // Requirement: a document is read within bounds of size, depth and
        // count (decision 0281, R2; M4.80). Technique: boundary values, each
        // bound at its edge and one past. Oracle: the bounds as stated.
        assert_eq!(
            (
                super::BOUNDS.bytes,
                super::BOUNDS.depth,
                super::BOUNDS.entries
            ),
            (super::BYTES, super::DEPTH, super::ENTRIES)
        );
        let bounds = Bounds {
            bytes: 1 << 20,
            depth: 3,
            entries: 6,
        };
        // Size.
        let small = br#"{"bomFormat": "CycloneDX", "specVersion": "1.7"}"#;
        let sized = Bounds {
            bytes: small.len(),
            ..bounds
        };
        assert!(within(small, sized).is_ok());
        let past = Bounds {
            bytes: small.len() - 1,
            ..bounds
        };
        assert_eq!(
            within(small, past).err(),
            Some(Error::Large {
                bytes: small.len(),
                limit: small.len() - 1
            })
        );
        assert_eq!(
            Error::Large { bytes: 2, limit: 1 }.to_string(),
            "it is 2 bytes, more than the 1 a CycloneDX document is read to"
        );
    }

    #[test]
    fn nesting_holds_at_its_bound_and_refuses_past_it() {
        // Requirement and technique as above: the depth of components and of
        // services, at the edge and one past.
        let bounds = Bounds {
            bytes: 1 << 20,
            depth: 3,
            entries: 6,
        };

        // Depth, of components and of services.
        let nested = |member: &str, depth: usize| {
            let named = |name: &str| {
                let mut one = atomos_json::Map::new();
                one.insert("name".to_owned(), json!(name));
                if member == "components" {
                    one.insert("type".to_owned(), json!("library"));
                }
                one
            };
            let mut inner = Value::Object(named("leaf"));
            for _ in 1..depth {
                let mut outer = named("within");
                outer.insert(member.to_owned(), json!([inner]));
                inner = Value::Object(outer);
            }
            let mut document = atomos_json::Map::new();
            document.insert("bomFormat".to_owned(), json!("CycloneDX"));
            document.insert("specVersion".to_owned(), json!("1.7"));
            document.insert(member.to_owned(), json!([inner]));
            Value::Object(document).to_string()
        };
        // An ancestor is a component a level deeper than its own: at the
        // bound beneath a component of the second level, past it beneath one
        // of the third.
        let ancestry = |depth: usize| {
            let mut inner = json!({"type": "library", "name": "within",
                                   "pedigree": {"ancestors": [{"type": "library", "name": "a"}]}});
            for _ in 1..depth {
                inner = json!({"type": "library", "name": "within", "components": [inner]});
            }
            json!({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [inner]})
                .to_string()
        };
        assert!(within(conforming(&ancestry(2)).as_bytes(), bounds).is_ok());
        assert!(matches!(
            within(conforming(&ancestry(3)).as_bytes(), bounds),
            Err(Error::Deep { limit: 3 })
        ));
        for member in ["components", "services"] {
            assert!(
                within(conforming(&nested(member, 3)).as_bytes(), bounds).is_ok(),
                "{member}"
            );
            assert!(
                matches!(
                    within(conforming(&nested(member, 4)).as_bytes(), bounds),
                    Err(Error::Deep { limit: 3 })
                ),
                "{member}"
            );
        }
        let subject = conforming(
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
            "metadata": {"component": {"type": "operating-system", "name": "s",
              "components": [{"type": "library", "name": "a",
              "components": [{"type": "library", "name": "b",
              "components": [{"type": "library", "name": "c"}]}]}]}}}"#,
        );
        assert!(matches!(
            within(subject.as_bytes(), bounds),
            Err(Error::Deep { limit: 3 })
        ));
        assert_eq!(
            Error::Deep { limit: 3 }.to_string(),
            "it nests components, their ancestors or services deeper than 3"
        );
    }

    #[test]
    fn a_count_of_entries_holds_at_its_bound_and_refuses_past_it() {
        // Requirement and technique as above: the count of entries, at the
        // edge and one past.
        let bounds = Bounds {
            bytes: 1 << 20,
            depth: 3,
            entries: 6,
        };

        // Count, every element of every array: two components, an ancestor
        // of one, a service, a dependency with one edge -- six; and a
        // vulnerability with what it affects, two more.
        let counted = |vulnerabilities: &str| {
            format!(
                r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7",
                    "components": [{{"type": "library", "name": "a",
                                     "pedigree": {{"ancestors": [{{"type": "library", "name": "p"}}]}}}},
                                   {{"type": "library", "name": "b"}}],
                    "services": [{{"name": "s"}}],
                    "dependencies": [{{"ref": "a", "dependsOn": ["b"]}}],
                    "vulnerabilities": [{vulnerabilities}]}}"#
            )
        };
        assert!(within(conforming(&counted("")).as_bytes(), bounds).is_ok());
        assert_eq!(
            within(
                conforming(&counted(r#"{"id": "CVE-1"}"#)).as_bytes(),
                bounds
            )
            .err(),
            Some(Error::Many { limit: 6 })
        );
        let widened = Bounds {
            entries: 8,
            ..bounds
        };
        assert!(
            within(
                conforming(&counted(r#"{"id": "CVE-1", "affects": [{"ref": "a"}]}"#)).as_bytes(),
                widened
            )
            .is_ok()
        );
        // A service's flow of data, with whom it goes to: three with the
        // service.
        let flowing = conforming(
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
                "services": [{"name": "s", "data": [{"flow": "outbound", "classification": "backups",
                                                     "destination": ["tcp://192.0.2.1"]}]}]}"#,
        );
        assert!(
            within(
                flowing.as_bytes(),
                Bounds {
                    entries: 3,
                    ..bounds
                }
            )
            .is_ok()
        );
        assert_eq!(
            within(
                flowing.as_bytes(),
                Bounds {
                    entries: 2,
                    ..bounds
                }
            )
            .err(),
            Some(Error::Many { limit: 2 })
        );
        assert_eq!(
            Error::Many { limit: 6 }.to_string(),
            "it holds more than 6 entries"
        );
    }

    #[test]
    fn every_element_of_every_array_is_an_entry_read_or_not() {
        // Requirement: the count of entries bounds every array a document
        // holds, not its components alone, and is taken before anything is
        // built, so that it bounds what the reading's form holds (decision
        // 0281, R2; M4.105). Technique: boundary values over a document of
        // one element in each array read, at its count and one below; and
        // the same with an array no reader reads. Oracle: the twenty-five
        // elements, counted by hand, and two more.
        let hash = format!(r#"{{"alg": "SHA-256", "content": "{}"}}"#, "0".repeat(64));
        let document = format!(
            r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7",
              "metadata": {{"authors": [{{"name": "a"}}], "lifecycles": [{{"phase": "build"}}],
                "component": {{"type": "application", "name": "s", "hashes": [{hash}]}}}},
              "components": [{{"type": "library", "name": "c", "hashes": [{hash}],
                "properties": [{{"name": "p"}}],
                "externalReferences": [{{"type": "vcs", "url": "https://example.invalid/c",
                                         "hashes": [{hash}]}}],
                "pedigree": {{"ancestors": [{{"type": "library", "name": "a",
                                              "properties": [{{"name": "q"}}]}}]}}}}],
              "services": [{{"name": "s", "endpoints": ["https://example.invalid/s"],
                            "properties": [{{"name": "p"}}]}}],
              "dependencies": [{{"ref": "c", "dependsOn": ["s"]}}],
              "vulnerabilities": [{{"id": "CVE-1",
                "references": [{{"id": "GHSA-1", "source": {{"name": "g"}}}}],
                "ratings": [{{"severity": "low"}}], "properties": [{{"name": "p"}}],
                "analysis": {{"state": "exploitable", "response": ["update"]}},
                "affects": [{{"ref": "c", "versions": [{{"version": "1", "status": "affected"}}]}}]}}],
              "formulation": [{{"bom-ref": "f", "properties": [{{"name": "p"}}],
                "components": [{{"type": "library", "name": "t"}}]}}]}}"#
        );
        let document = conforming(&document);
        let bounds = |entries| Bounds {
            bytes: 1 << 20,
            depth: 3,
            entries,
        };
        assert!(within(document.as_bytes(), bounds(25)).is_ok());
        assert_eq!(
            within(document.as_bytes(), bounds(24)).err(),
            Some(Error::Many { limit: 24 })
        );
        let unread = document.replacen('{', r#"{"x-unread": [[], 1],"#, 1);
        assert!(within(unread.as_bytes(), bounds(27)).is_ok());
        assert_eq!(
            within(unread.as_bytes(), bounds(26)).err(),
            Some(Error::Many { limit: 26 })
        );
    }

    #[test]
    fn a_vulnerability_that_carries_no_cve_is_read_by_its_own_identifier() {
        // Requirement: a document's vulnerability without a CVE identifier is
        // read and kept by its own (initstudy addendum, 2026-12-23). Technique:
        // partition of identifiers. Oracle: CycloneDX 1.7 -- `id` is any
        // source's, `references` optional.
        let document = conforming(
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
              "vulnerabilities": [{"id": "GHSA-3jgj-3phh-hx5j", "source": {"name": "GitHub"},
                "ratings": [{"score": 3.3, "severity": "low", "method": "CVSSv31",
                             "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L"}],
                "analysis": {"state": "in_triage"}}]}"#,
        );
        let read = attributed(document.as_bytes(), Writer::ThirdParty).expect("a VDR");
        let vulnerability = &read.vulnerabilities[0];
        assert_eq!(
            (
                vulnerability.id.as_deref(),
                vulnerability.source.as_deref(),
                vulnerability.aliases.len()
            ),
            (Some("GHSA-3jgj-3phh-hx5j"), Some("GitHub"), 0)
        );
        assert_eq!(vulnerability.ratings[0].score.as_deref(), Some("3.3"));
    }

    #[test]
    fn a_document_is_known_by_the_digest_of_its_bytes() {
        // Requirement: a document's origin names the SHA-256 of its bytes
        // (decision 0281, R1). Technique: an example. Oracle: SHA-256 of the
        // same bytes.
        let read = read(BILL.as_bytes()).expect("a bill");
        assert_eq!(read.sha256(), Digest::of(BILL.as_bytes()));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_document_or_its_error(bytes in any::<Vec<u8>>()) {
            // Requirement: no input makes the reader panic (CONTRIBUTING §7).
            // Technique: property over arbitrary bytes. Oracle: the reader
            // returns.
            if let Ok(read) = read(&bytes) {
                let _ = read.attributed(Writer::ThirdParty);
            }
        }

        #[test]
        fn any_bill_of_these_members_reads_alike_but_for_atomos_s_namespace(
            names in proptest::collection::vec("[a-z]{1,8}", 0..8),
            part in proptest::option::of("[a-z]{1,8}"),
        ) {
            // Requirement: a third party's document cannot speak in atomos's
            // name (decision 0281, R2). Technique: property over generated
            // bills -- a component of every name, each with the property
            // `part` where there is one. Oracle: both writers read alike but
            // for atomos's namespace, which only atomos's own keeps.
            let components: Vec<Value> = names
                .iter()
                .map(|name| {
                    let mut component = json!({"type": "library", "name": name, "bom-ref": name});
                    if let Some(part) = &part {
                        component["properties"] = json!([{"name": PART, "value": part}]);
                    }
                    component
                })
                .collect();
            let document = json!({"bomFormat": "CycloneDX", "specVersion": "1.7",
                                  "components": components})
                .to_string();
            let own = attributed(document.as_bytes(), Writer::Atomos).expect("a bill");
            let theirs = attributed(document.as_bytes(), Writer::ThirdParty).expect("a bill");
            proptest::prop_assert_eq!(own.components.len(), names.len());
            for (own, theirs) in own.components.iter().zip(&theirs.components) {
                proptest::prop_assert_eq!(&own.name, &theirs.name);
                proptest::prop_assert_eq!(&own.part, &part);
                proptest::prop_assert_eq!(&theirs.part, &None);
                proptest::prop_assert_eq!(theirs.properties.len(), 0);
                proptest::prop_assert!(
                    matches!(theirs.reference, Some(Reference::Namespaced { .. })),
                    "held to the document"
                );
            }
        }
    }

    #[test]
    fn what_the_form_holds_a_document_read_holds_as_the_form_wrote_it() {
        // Requirement: M4.242 -- the types the writer and the reader both
        // need lie once: a component's hashes, properties and external
        // references and the versions a vulnerability affects are read as
        // the form's own, so that no member of theirs is dropped on the
        // way. Technique: a document of each, written by the one writer and
        // read back. Oracle: the form it was written from, held to
        // CycloneDX's schema.
        let hashes = vec![form::Hash {
            algorithm: Algorithm::Sha256,
            content: "ab".repeat(32),
        }];
        let mut component = form::Component::new(Kind::Library, "openssl");
        component.reference = Some("openssl".to_owned());
        component.hashes.clone_from(&hashes);
        component.properties = vec![form::Property::new("x", "y")];
        component.external_references = vec![form::ExternalReference {
            kind: "vcs".to_owned(),
            url: "https://example.invalid/openssl.git".to_owned(),
            hashes,
        }];
        let versions = vec![
            Ranged {
                version: Some("3.5.1".to_owned()),
                range: None,
                status: Some("unaffected".to_owned()),
            },
            Ranged {
                version: None,
                range: Some("vers:generic/<3.5.0".to_owned()),
                status: Some("affected".to_owned()),
            },
        ];
        let mut written = form::Document::new(form::Metadata::default(), vec![component.clone()]);
        written.vulnerabilities = vec![form::Vulnerability {
            reference: None,
            id: Some("CVE-2024-6387".to_owned()),
            source: None,
            references: Vec::new(),
            ratings: Vec::new(),
            analysis: None,
            affects: vec![form::Affect {
                reference: "openssl".to_owned(),
                versions: versions.clone(),
            }],
            properties: Vec::new(),
        }];
        let text = written.written();
        let read = attributed(conforming(&text).as_bytes(), Writer::ThirdParty).expect("read");
        let one = &read.components[0];
        assert_eq!(
            (&one.hashes, &one.properties, &one.external_references),
            (
                &component.hashes,
                &component.properties,
                &component.external_references
            )
        );
        assert_eq!(read.vulnerabilities[0].affects[0].versions, versions);
    }

    #[test]
    fn every_algorithm_of_a_hash_reads_by_the_word_cyclonedx_writes() {
        // Requirement: a hash's algorithm is one of CycloneDX's closed
        // enumeration (decision 0281, R2). Technique: every value. Oracle:
        // CycloneDX 1.7's `hash-alg`.
        for algorithm in Algorithm::ALL {
            let document = format!(
                r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7",
                    "components": [{{"type": "file", "name": "a",
                      "hashes": [{{"alg": "{}", "content": "{}"}}]}}]}}"#,
                algorithm.word(),
                "0".repeat(64)
            );
            let read =
                attributed(conforming(&document).as_bytes(), Writer::ThirdParty).expect("a hash");
            assert_eq!(read.components[0].hashes[0].algorithm, algorithm);
        }
    }

    #[test]
    fn every_type_of_a_component_reads_by_the_word_cyclonedx_writes() {
        // Requirement: a component's type is one of CycloneDX's closed
        // enumeration (decision 0281, R2). Technique: every value. Oracle:
        // CycloneDX 1.7's `component.type`.
        for kind in Kind::ALL {
            let document = format!(
                r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7",
                    "components": [{{"type": "{}", "name": "a"}}]}}"#,
                kind.word()
            );
            let read = attributed(conforming(&document).as_bytes(), Writer::ThirdParty)
                .expect("a component");
            assert_eq!(read.components[0].kind, kind);
        }
        assert!(matches!(
            attributed(
                br#"{"bomFormat": "CycloneDX", "specVersion": "1.7",
                    "components": [{"type": "gadget", "name": "a"}]}"#,
                Writer::ThirdParty
            ),
            Err(Error::Unread { .. })
        ));
    }

    #[test]
    fn the_names_of_atomos_s_namespace_are_its_own() {
        // Requirement: every property atomos writes is in its namespace, so
        // that stripping the namespace strips them all (decision 0281, R2).
        // Technique: every name. Oracle: the namespace's prefix.
        for name in [PART, CRATES, RELATION, JUSTIFICATION] {
            assert!(name.starts_with(super::NAMESPACE), "{name}");
        }
        assert_eq!(super::UNKNOWN, "unknown");
    }
}
