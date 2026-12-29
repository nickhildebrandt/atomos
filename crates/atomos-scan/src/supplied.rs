// SPDX-License-Identifier: Apache-2.0

//! What the suppliers of an image's copies declare and state, joined into
//! the software-advisory step (decision 0281, R4 and R7; roadmap M4.105).
//!
//! An image's bill names each copy the configuration made (`files`) as a
//! component of the SHA-256 the image holds there, and refers from it to
//! each document its supplier attached, by the document's SHA-256
//! ([`Subject::of`]); the bill itself holds none of what they say. The
//! step reads each document the bill refers to where the machine's
//! configuration names it, held to the digest the bill names -- any other
//! bytes are not the document the image was built with -- and joins them
//! ([`joined`]):
//!
//! - **What a supplier declares** its copy holds enters the step's
//!   inventory as the copy's, beside what atomos measured: a crate of
//!   `crates.io` is matched as every crate is, carried by the copy, its
//!   registry's qualifiers honoured before any public record is held to it
//!   ([`crate::matching::declared`]); a component of a type atomos
//!   inventories itself (`pkg:deb`) is passed over and said; one no feed
//!   can be held to is not assessed.
//! - **A document that alone holds an image at no verdict is a finding of
//!   its own** (R7): what a supplier declares and no feed can be held to
//!   is said of the document that declares it, never as the image's own
//!   "no verdict" -- the image's verdict is what atomos measured -- and a
//!   document the bill refers to that cannot be read is said so too.
//! - **What a supplier states** is said beside the finding it speaks of:
//!   a statement of the copy's documents, about the vulnerability the
//!   feeds identify the finding by -- its identifier or an alias the feeds
//!   give it, never the document's own aliases (decision 0075) -- and for
//!   the node of the copy the finding is on. Who stated it is said as
//!   declared, "author unverified" until a signature is checked (M4.111),
//!   and whether the document is bound to the copy's bytes. No statement
//!   lowers a finding here (R5, M4.108).
//! - **What a scanner of the project's own found** in a copy -- a SARIF log
//!   attached to it -- is held run by run: each run's open results counted
//!   by rule, whatever the log suppresses itself, and whether they bear on
//!   security or correctness ([`Analysed`]; R2 and R7, roadmap M4.107). The
//!   step raises one finding of each run and subject; a log never lowers
//!   one.

use std::collections::{BTreeMap, BTreeSet};

use atomos_cyclonedx_form::Algorithm;
use atomos_security_documents::attachment::{self, Referenced, Scope};
use atomos_security_documents::cyclonedx::{Component, Document};
use atomos_security_documents::evidence::{Digest, Integrity};
use atomos_security_documents::sarif;
use serde::Serialize;

use crate::finding::Vulnerability;
use crate::matching::{self, Crate, Unassessed};

/// The property of the image's bill that names where a copy is (atomos's
/// own namespace, read only from a bill atomos wrote).
const PATH: &str = "atomos:path";

/// A copy the image's bill names, with the documents its supplier attached
/// to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// Where it is in the image.
    pub place: String,
    /// The SHA-256 of its bytes: its one file's, or each file's of a tree.
    pub digests: BTreeSet<Digest>,
    /// The documents the bill refers to from it.
    pub documents: Vec<Referred>,
}

/// A document the image's bill refers to from a copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referred {
    /// Where the configuration names it, as the bill writes the reference.
    pub url: String,
    /// The SHA-256 of its bytes, as the bill names it.
    pub sha256: Digest,
}

impl Subject {
    /// Every copy of `bill` that refers to a document its supplier
    /// attached -- a reference of the type `bom`,
    /// `exploitability-statement` or `static-analysis-report` with its
    /// SHA-256 -- in the bill's order.
    /// Only a bill atomos wrote names where a copy is; one of a third
    /// party's names no copy, and refers to no document the step reads.
    #[must_use]
    pub fn of(bill: &Document) -> Vec<Self> {
        bill.components
            .iter()
            .filter_map(|component| {
                let documents: Vec<Referred> = component
                    .external_references
                    .iter()
                    .filter(|reference| {
                        [
                            Referenced::BillOfMaterials,
                            Referenced::ExploitabilityStatement,
                            Referenced::StaticAnalysisReport,
                        ]
                        .iter()
                        .any(|kind| kind.word() == reference.kind)
                    })
                    .filter_map(|reference| {
                        let sha256 = reference
                            .hashes
                            .iter()
                            .find(|hash| hash.algorithm == Algorithm::Sha256)?
                            .content
                            .parse()
                            .ok()?;
                        Some(Referred {
                            url: reference.url.clone(),
                            sha256,
                        })
                    })
                    .collect();
                let place = component
                    .properties
                    .iter()
                    .find(|property| property.name == PATH)?
                    .value
                    .clone()?;
                (!documents.is_empty()).then(|| Self {
                    place,
                    digests: digests(bill, component),
                    documents,
                })
            })
            .collect()
    }
}

/// The SHA-256 of a copy's bytes as `bill` names them: its own hash, or
/// each of the files within it.
fn digests(bill: &Document, copy: &Component) -> BTreeSet<Digest> {
    let within = bill
        .components
        .iter()
        .filter(|component| component.within.as_deref() == Some(copy.name.as_str()));
    std::iter::once(copy)
        .chain(within)
        .filter_map(Component::sha256)
        .filter_map(|written| written.parse().ok())
        .collect()
}

/// A document the bill refers to, as the step found it where the machine's
/// configuration names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Read.
    Read(attachment::Document),
    /// Not read, and why: no machine named, no copy of the configuration's
    /// naming a document of that digest, or one that does not read.
    Unread(String),
}

/// What the suppliers of an image's copies declare and state, joined.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Joined {
    /// The crates of `crates.io` they declare, each carried by its copy.
    pub crates: Vec<Crate>,
    /// Each document that declares what no feed can be held to, or that
    /// could not be read.
    pub unassessed: Vec<Unheld>,
    /// What they declare that is passed over: a component of a type atomos
    /// inventories itself.
    pub passed_over: Vec<PassedOver>,
    /// What they state, each statement held to the nodes it speaks for.
    pub statements: Vec<SubjectStatement>,
    /// What they state of no node of their copy's: kept out.
    pub unscoped: Vec<PassedOver>,
    /// Each run of a scanner's log attached to a copy.
    pub analysed: Vec<Analysed>,
}

/// One run of a scanner's SARIF log attached to a copy: what it leaves open
/// (decision 0281, R2 and R7; roadmap M4.107).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Analysed {
    /// The copy, by where it is in the image.
    pub subject: String,
    /// The log, where the configuration names it.
    pub document: String,
    /// The SHA-256 of the log's bytes.
    pub sha256: String,
    /// The run, counted from one in the log's order.
    pub run: usize,
    /// The tool that ran, by its driver's name.
    pub tool: String,
    /// Its version, where the log says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Whether the run ended: one that did not says nothing of what is open.
    pub completed: bool,
    /// How many results it leaves open.
    pub open: usize,
    /// Of those, how many of each rule, by the rule's identifier.
    pub rules: Vec<Ruled>,
    /// Of those, how many the log suppresses itself: open all the same.
    pub suppressed: usize,
    /// Whether they bear on security or correctness, or may.
    pub bearing: bool,
}

/// How many results a run leaves open of one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ruled {
    /// The rule, by its identifier; none for results of no rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// How many.
    pub open: usize,
}

impl Analysed {
    /// What it leaves open, in words: how many results, of which rules,
    /// how many of them the log suppresses itself -- or that the run did
    /// not end.
    #[must_use]
    pub fn said(&self) -> String {
        if !self.completed {
            return "the run did not end, and says nothing of what is open".to_owned();
        }
        let results = if self.open == 1 {
            "1 result".to_owned()
        } else {
            format!("{} results", self.open)
        };
        let rules: Vec<String> = self
            .rules
            .iter()
            .map(|one| {
                format!(
                    "{} ({})",
                    one.rule.as_deref().unwrap_or("of no rule"),
                    one.open
                )
            })
            .collect();
        let suppressed = match self.suppressed {
            0 => String::new(),
            suppressed => format!(
                "; {suppressed} of them suppressed by the log itself, and open all the same"
            ),
        };
        format!("{results} open: {}{suppressed}", rules.join(", "))
    }

    /// The tool, with its version where the log says it.
    #[must_use]
    pub fn tool(&self) -> String {
        self.version.as_ref().map_or_else(
            || self.tool.clone(),
            |version| format!("{} {version}", self.tool),
        )
    }

    /// What it is of, as an acknowledgement names it: the copy, the log and
    /// the tool -- and the run, where it is not the log's first.
    #[must_use]
    pub fn subject(&self) -> String {
        let of = format!("{} {} {}", self.subject, self.document, self.tool);
        if self.run == 1 {
            of
        } else {
            format!("{of} run {}", self.run)
        }
    }

    /// Each run of `log`, of `subject`'s document `document`.
    fn of(subject: &Subject, document: &Referred, log: &sarif::Document) -> Vec<Self> {
        log.runs
            .iter()
            .zip(1..)
            .map(|(run, number)| Self {
                subject: subject.place.clone(),
                document: document.url.clone(),
                sha256: log.origin.sha256.to_string(),
                run: number,
                tool: run.tool.clone(),
                version: run.version.clone(),
                completed: run.completed,
                open: run.open_results(),
                rules: run
                    .open
                    .iter()
                    .map(|(rule, open)| Ruled {
                        rule: rule.clone(),
                        open: *open,
                    })
                    .collect(),
                suppressed: run.suppressed,
                bearing: run.bearing,
            })
            .collect()
    }
}

/// A document of a copy's that holds something of it from every feed: what
/// it declares and no feed can be held to, or the document itself, unread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unheld {
    /// The copy, by where it is in the image.
    pub subject: String,
    /// The document, where the configuration names it.
    pub document: String,
    /// The SHA-256 of its bytes, as the bill names it.
    pub sha256: String,
    /// Why it could not be read, where it was not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread: Option<String>,
    /// What of what it declares could not be assessed, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<Unassessed>,
}

/// Something a supplier's document says that is kept out of the join, and
/// said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PassedOver {
    /// The copy, by where it is in the image.
    pub subject: String,
    /// The document, where the configuration names it.
    pub document: String,
    /// What it names, as it names it.
    pub named: String,
}

/// A statement a copy's supplier makes, as the step holds it to findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectStatement {
    /// The copy, by where it is in the image.
    pub subject: String,
    /// What it says, as a finding says it.
    pub said: Stated,
    /// The crates of the copy it speaks for, by name and version; none
    /// where it speaks for the copy and all it holds.
    pub crates: Option<BTreeSet<(String, String)>>,
}

/// A supplier's statement on a vulnerability, said beside the finding it
/// speaks of: never applied to it (decision 0281, R5; roadmap M4.108).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Stated {
    /// The copy it is attached to, by where it is in the image.
    pub subject: String,
    /// The document, where the configuration names it.
    pub document: String,
    /// The SHA-256 of the document's bytes.
    pub sha256: String,
    /// The vulnerability, as the document writes it.
    pub vulnerability: String,
    /// Its status, in CISA's words: `not_affected`, `affected`, `fixed`,
    /// `under_investigation`.
    pub status: &'static str,
    /// Why not, in CISA's words, where it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<&'static str>,
    /// Why not, in the document's words, where it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    /// What to do, where it is affected and says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Who the document says wrote it, as declared.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    /// Who vouches for it: "author unverified" until a signature is checked
    /// against a root atomos carries (roadmap M4.111).
    pub authorship: String,
    /// Whether the document names the copy's bytes (`bound`), no bytes at
    /// all (`unbound`), or only other bytes than the copy's (`refused`),
    /// which the check and the build refuse.
    pub integrity: &'static str,
}

/// What the suppliers of `subjects` declare and state, each document read
/// as `found` holds it by its digest.
#[must_use]
pub fn joined(subjects: &[Subject], found: &BTreeMap<Digest, Found>) -> Joined {
    let mut joined = Joined::default();
    let mut crates: BTreeMap<(String, String), Crate> = BTreeMap::new();
    for subject in subjects {
        let mut read = Vec::new();
        for document in &subject.documents {
            match found.get(&document.sha256) {
                Some(Found::Read(attachment::Document::Sarif(log))) => {
                    joined.analysed.extend(Analysed::of(subject, document, log));
                }
                Some(Found::Read(one)) => read.push(one.clone()),
                Some(Found::Unread(why)) => joined.unassessed.push(unread(subject, document, why)),
                None => joined.unassessed.push(unread(
                    subject,
                    document,
                    "no copy of the machine's configuration names a document of this digest",
                )),
            }
        }
        // Each document read is the one the bill refers to by its digest:
        // the step found it by that digest.
        let named: BTreeMap<&Digest, &Referred> = subject
            .documents
            .iter()
            .map(|document| (&document.sha256, document))
            .collect();
        let referred =
            |document: &attachment::Document| named.get(&document.origin().sha256).copied();
        let scoped = attachment::Subject {
            digests: &subject.digests,
            documents: &read,
        };
        let (declared, passed) = scoped.declared();
        joined
            .unassessed
            .extend(inventoried(subject, &declared, &named, &mut crates));
        joined
            .passed_over
            .extend(passed.into_iter().filter_map(|one| {
                Some(PassedOver {
                    subject: subject.place.clone(),
                    document: referred(one.document)?.url.clone(),
                    named: one
                        .component
                        .purl
                        .as_ref()
                        .map_or_else(|| one.component.name.clone(), |purl| purl.name.clone()),
                })
            }));
        let (stated, unscoped) = scoped.stated();
        for one in stated {
            let url =
                referred(one.document).map_or_else(String::new, |document| document.url.clone());
            joined.statements.push(statement(subject, &one, url));
        }
        joined
            .unscoped
            .extend(unscoped.into_iter().filter_map(|one| {
                Some(PassedOver {
                    subject: subject.place.clone(),
                    document: referred(one.document)?.url.clone(),
                    named: format!("{} for {}", one.vulnerability, one.named),
                })
            }));
    }
    joined.crates = crates.into_values().collect();
    joined
}

/// What `declared`, of `subject`'s documents -- each by its digest in
/// `named` -- puts into the step's inventory: each crate of `crates.io`
/// into `crates`, carried by the copy; and what no feed can be held to, by
/// the document that declares it.
fn inventoried(
    subject: &Subject,
    declared: &[attachment::Declared<'_>],
    named: &BTreeMap<&Digest, &Referred>,
    crates: &mut BTreeMap<(String, String), Crate>,
) -> Vec<Unheld> {
    let mut unheld: BTreeMap<Digest, Vec<Unassessed>> = BTreeMap::new();
    for one in declared {
        // The subject itself, named by no package URL, is the copy, which
        // atomos measured: nothing of it for a feed.
        if one.root && one.component.purl.is_none() {
            continue;
        }
        let by = matching::Declaration {
            subject: subject.place.clone(),
            document: one.document.origin().sha256.to_string(),
        };
        match matching::declared(one.component, &by) {
            Ok(Some(found)) => {
                crates
                    .entry((found.name.clone(), found.version.clone()))
                    .and_modify(|held| held.declared_by.extend(found.declared_by.clone()))
                    .or_insert(found);
            }
            Ok(None) => {}
            Err(not) => unheld
                .entry(one.document.origin().sha256)
                .or_default()
                .push(not),
        }
    }
    unheld
        .into_iter()
        .map(|(sha256, mut components)| {
            components.sort();
            components.dedup();
            Unheld {
                subject: subject.place.clone(),
                document: named
                    .get(&sha256)
                    .map_or_else(String::new, |document| document.url.clone()),
                sha256: sha256.to_string(),
                unread: None,
                components,
            }
        })
        .collect()
}

/// The statement `one` of `subject`'s document at `url`, as the step holds
/// it to findings: attributed, with its document's integrity, and the
/// crates it speaks for.
fn statement(subject: &Subject, one: &attachment::Stated<'_>, url: String) -> SubjectStatement {
    let origin = one.document.origin();
    // A document naming other bytes is refused by the check and by the
    // build; one the step reads anyway is said as it is.
    let integrity = match one.document.integrity(&subject.digests) {
        Integrity::Bound => "bound",
        Integrity::Unbound => "unbound",
        Integrity::Refused { .. } => "refused",
    };
    let by = matching::Declaration {
        subject: subject.place.clone(),
        document: origin.sha256.to_string(),
    };
    let crates = match &one.scope {
        Scope::Subject => None,
        // Each as the step's inventory takes it: a crate of `crates.io`,
        // its registry honoured -- never a package of another type or
        // registry that shares its name.
        Scope::Components(components) => Some(
            components
                .iter()
                .filter_map(|component| matching::declared(component, &by).ok().flatten())
                .map(|found| (found.name, found.version))
                .collect(),
        ),
    };
    SubjectStatement {
        subject: subject.place.clone(),
        said: Stated {
            subject: subject.place.clone(),
            document: url,
            sha256: origin.sha256.to_string(),
            vulnerability: one.vulnerability.to_owned(),
            status: one.statement.status.word(),
            justification: one
                .statement
                .justification
                .map(atomos_security_documents::statement::Justification::word),
            impact: one.impact.map(str::to_owned),
            action: one.action.map(str::to_owned),
            authors: origin.authors.clone(),
            authorship: origin.authorship.to_string(),
            integrity,
        },
        crates,
    }
}

/// A document of `subject`'s the bill refers to, unread for `why`.
fn unread(subject: &Subject, document: &Referred, why: &str) -> Unheld {
    Unheld {
        subject: subject.place.clone(),
        document: document.url.clone(),
        sha256: document.sha256.to_string(),
        unread: Some(why.to_owned()),
        components: Vec::new(),
    }
}

/// Each of `vulnerabilities` with what the suppliers in `statements` state
/// of it beside it: a statement of a copy whose supplier declares the crate
/// it is found in (`declared_by`), about its identifier or an alias the
/// feeds give it, for that crate or for the copy and all it holds -- never
/// of a crate atomos measured alone.
pub fn stated(vulnerabilities: &mut [Vulnerability], statements: &[SubjectStatement]) {
    for vulnerability in vulnerabilities {
        let names: BTreeSet<&str> = std::iter::once(vulnerability.id.as_str())
            .chain(vulnerability.aliases.iter().map(String::as_str))
            .collect();
        let package = (
            vulnerability.package.name.clone(),
            vulnerability.package.version.clone(),
        );
        let mut beside: Vec<Stated> = statements
            .iter()
            .filter(|one| {
                vulnerability
                    .package
                    .declared_by
                    .iter()
                    .any(|by| by.subject == one.subject)
                    && names.contains(one.said.vulnerability.as_str())
                    && one
                        .crates
                        .as_ref()
                        .is_none_or(|crates| crates.contains(&package))
            })
            .map(|one| one.said.clone())
            .collect();
        beside.sort();
        beside.dedup();
        vulnerability.statements = beside;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_json::{Value, json};
    use atomos_security_documents::attachment;
    use atomos_security_documents::evidence::{Digest, Writer};

    use super::{
        Analysed, Found, Joined, PassedOver, Referred, Ruled, Stated, Subject, joined, stated,
    };
    use crate::matching::{Crate, Declaration, Reason};

    /// Where the supplier's program is in the image.
    const PLACE: &str = "/usr/local/bin/shop";

    /// The SHA-256 of the supplier's program.
    fn program() -> Digest {
        Digest::of(b"the supplier's program")
    }

    /// `value`'s bytes.
    fn bytes(value: &Value) -> Vec<u8> {
        atomos_json::to_vec(value).expect("JSON")
    }

    /// The supplier's bill of the program: a crate of `crates.io`, a Debian
    /// package, an npm package, a library named by no package URL, a crate
    /// scoped `excluded` -- no part of what runs -- and a file.
    fn supplier_bill() -> Value {
        json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "shop",
                "hashes": [{"alg": "SHA-256", "content": program().to_string()}]}},
            "components": [
                {"type": "library", "name": "a", "version": "1.0",
                 "purl": "pkg:cargo/a@1.0?repository_url=https://github.com/rust-lang/crates.io-index"},
                {"type": "library", "name": "libc6", "version": "2.41-12",
                 "purl": "pkg:deb/debian/libc6@2.41-12"},
                {"type": "library", "name": "b", "version": "4.0", "purl": "pkg:npm/b@4.0"},
                {"type": "library", "name": "c", "version": "2.0"},
                {"type": "library", "name": "hidden", "version": "1.0",
                 "purl": "pkg:cargo/hidden@1.0", "scope": "excluded"},
                {"type": "file", "name": "README"}
            ]
        })
    }

    /// The supplier's statements: of the program by its SHA-256, of the
    /// crate `a` by its package URL, of a crate the bill declares not, and
    /// of the npm package `b`.
    fn supplier_statements() -> Value {
        json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://supplier.example/vex/shop", "author": "Supplier",
            "timestamp": "2026-12-01T09:00:00Z", "version": 1,
            "statements": [
                {"vulnerability": {"name": "CVE-2025-1"},
                 "products": [{"@id": "shop", "hashes": {"sha-256": program().to_string()}}],
                 "status": "not_affected",
                 "justification": "vulnerable_code_not_in_execute_path"},
                {"vulnerability": {"name": "CVE-2025-2"},
                 "products": [{"@id": "pkg:cargo/a@1.0"}],
                 "status": "affected", "action_statement": "update to 3.2"},
                {"vulnerability": {"name": "CVE-2025-3"},
                 "products": [{"@id": "pkg:cargo/elsewhere@9.0"}],
                 "status": "under_investigation"},
                {"vulnerability": {"name": "CVE-2025-2"},
                 "products": [{"@id": "pkg:npm/b@4.0"}],
                 "status": "affected", "action_statement": "update b"}
            ]
        })
    }

    /// The image's bill as atomos writes it, of the copy of the program
    /// referring to `references`, a tree with a bill, a copy with none, and
    /// one with a bill whose place is not written.
    fn image_bill(references: &Value) -> atomos_security_documents::cyclonedx::Document {
        let path = |place: &str| json!([{"name": "atomos:path", "value": place}]);
        let file = |name: &str, sha256: &Digest| {
            json!({"type": "file", "name": name,
                   "hashes": [{"alg": "SHA-256", "content": sha256.to_string()}]})
        };
        let tree_bill = Digest::of(b"the site's bill");
        let value = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": {"type": "operating-system", "name": "gw"}},
            "components": [
                {"type": "file", "bom-ref": "copied-0-usr-local-bin-shop", "name": PLACE,
                 "hashes": [{"alg": "SHA-256", "content": program().to_string()}],
                 "externalReferences": references, "properties": path(PLACE)},
                {"type": "data", "bom-ref": "copied-1-srv-site", "name": "/srv/site",
                 "externalReferences": [{"type": "bom", "url": "site.cdx.json",
                     "hashes": [{"alg": "SHA-256", "content": tree_bill.to_string()}]}],
                 "properties": path("/srv/site"),
                 "components": [file("/srv/site/a.html", &Digest::of(b"a")),
                                file("/srv/site/b.html", &Digest::of(b"b"))]},
                {"type": "file", "bom-ref": "copied-2-etc-motd", "name": "/etc/motd",
                 "properties": path("/etc/motd")},
                {"type": "file", "bom-ref": "copied-3-etc-unplaced", "name": "/etc/unplaced",
                 "externalReferences": [{"type": "bom", "url": "unplaced.cdx.json",
                     "hashes": [{"alg": "SHA-256", "content": tree_bill.to_string()}]}],
                 "properties": [{"name": "atomos:path"}]},
                {"type": "file", "bom-ref": "elsewhere", "name": "/etc/issue",
                 "externalReferences": [{"type": "bom", "url": "issue.cdx.json",
                     "hashes": [{"alg": "SHA-256", "content": tree_bill.to_string()}]}]}
            ]
        });
        atomos_security_documents::cyclonedx::read(&bytes(&value))
            .and_then(|unattributed| unattributed.attributed(Writer::Atomos))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A reference of the type `kind` to `url` of `sha256`.
    fn reference(kind: &str, url: &str, sha256: Option<&Digest>) -> Value {
        let hashes = sha256.map_or_else(
            || json!([{"alg": "MD5", "content": "0".repeat(32)}]),
            |digest| json!([{"alg": "SHA-256", "content": digest.to_string()}]),
        );
        json!({"type": kind, "url": url, "hashes": hashes})
    }

    #[test]
    fn a_copy_is_a_subject_by_the_documents_its_bill_refers_to() {
        // Requirement: the step finds each copy of an image's bill that
        // refers to its supplier's documents, by its place and the SHA-256
        // of its bytes -- its own or its files' -- and each document by its
        // type and SHA-256; a reference of another type, with no SHA-256 or
        // one that is no digest, a copy with none, one whose place is not
        // written, and a component no copy are not (decision 0281,
        // R7). Technique: partitions of the components and references.
        // Oracle: the bill's own values.
        let (bill, statements) = (Digest::of(b"bill"), Digest::of(b"statements"));
        let subjects = Subject::of(&image_bill(&json!([
            reference("bom", "vendor/shop.cdx.json", Some(&bill)),
            reference(
                "exploitability-statement",
                "vendor/shop.vex.json",
                Some(&statements)
            ),
            reference("website", "https://supplier.example", Some(&bill)),
            reference("bom", "vendor/old.cdx.json", None),
            json!({"type": "bom", "url": "vendor/short.cdx.json",
                   "hashes": [{"alg": "SHA-256", "content": "abc"}]}),
        ])));
        let referred = |url: &str, sha256: &Digest| Referred {
            url: url.to_owned(),
            sha256: *sha256,
        };
        assert_eq!(
            subjects,
            [
                Subject {
                    place: PLACE.to_owned(),
                    digests: [program()].into(),
                    documents: vec![
                        referred("vendor/shop.cdx.json", &bill),
                        referred("vendor/shop.vex.json", &statements),
                    ],
                },
                Subject {
                    place: "/srv/site".to_owned(),
                    digests: [Digest::of(b"a"), Digest::of(b"b")].into(),
                    documents: vec![referred("site.cdx.json", &Digest::of(b"the site's bill"))],
                },
            ]
        );
    }

    /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_project_scanner_s_log_joins_the_step_run_by_run() {
        // What decides it: REQ-SCAN-78 and decision 0281, R7 -- a project scanner's SARIF log
        // attached to a copy is held run by run to that copy, with its count and its rules, what
        // it suppresses itself counted open (raise-only) -- and CycloneDX's
        // `static-analysis-report`, the type of reference the bill names it by.
        let log = bytes(&json!({
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.20.1",
                    "rules": [{"id": "js/xss", "properties": {"tags": ["security"]}}]}},
                 "results": [
                    {"ruleId": "js/xss", "message": {"text": "a"}},
                    {"ruleId": "js/xss", "message": {"text": "b"},
                     "suppressions": [{"kind": "inSource"}]},
                    {"ruleId": "js/xss", "kind": "pass", "message": {"text": "c"}}
                 ]},
                {"tool": {"driver": {"name": "Linter",
                    "rules": [{"id": "style/one", "properties": {"tags": ["style"]}}]}},
                 "results": [{"ruleId": "style/one", "message": {"text": "d"}}]}
            ]
        }));
        let sha256 = Digest::of(&log);
        let subjects = Subject::of(&image_bill(&json!([reference(
            "static-analysis-report",
            "reports/shop.sarif",
            Some(&sha256)
        )])));
        assert_eq!(subjects[0].documents.len(), 1, "{subjects:?}");
        let found = BTreeMap::from([(sha256, Found::Read(attachment::read(&log).expect("read")))]);
        let joined = joined(&subjects[..1], &found);
        let run = |number,
                   tool: &str,
                   version: Option<&str>,
                   rule: &str,
                   counts: (usize, usize, bool)| Analysed {
            subject: PLACE.to_owned(),
            document: "reports/shop.sarif".to_owned(),
            sha256: sha256.to_string(),
            run: number,
            tool: tool.to_owned(),
            version: version.map(str::to_owned),
            completed: true,
            open: counts.0,
            rules: vec![Ruled {
                rule: Some(rule.to_owned()),
                open: counts.0,
            }],
            suppressed: counts.1,
            bearing: counts.2,
        };
        assert_eq!(
            joined.analysed,
            [
                run(1, "CodeQL", Some("2.20.1"), "js/xss", (2, 1, true)),
                run(2, "Linter", None, "style/one", (1, 0, false)),
            ]
        );
        assert!(joined.crates.is_empty() && joined.unassessed.is_empty());
    }

    /// The program's subject, referring to the bill, the statements, one
    /// document not found and one unread; and what the step found of each.
    fn found() -> (Vec<Subject>, BTreeMap<Digest, Found>) {
        let (bill, statements) = (bytes(&supplier_bill()), bytes(&supplier_statements()));
        let (gone, unread) = (Digest::of(b"gone"), Digest::of(b"unread"));
        let subject = Subject {
            place: PLACE.to_owned(),
            digests: [program()].into(),
            documents: vec![
                Referred {
                    url: "vendor/shop.cdx.json".to_owned(),
                    sha256: Digest::of(&bill),
                },
                Referred {
                    url: "vendor/shop.vex.json".to_owned(),
                    sha256: Digest::of(&statements),
                },
                Referred {
                    url: "vendor/gone.json".to_owned(),
                    sha256: gone,
                },
                Referred {
                    url: "vendor/unread.json".to_owned(),
                    sha256: unread,
                },
            ],
        };
        let read = |bytes: &[u8]| Found::Read(attachment::read(bytes).expect("read"));
        let found = BTreeMap::from([
            (Digest::of(&bill), read(&bill)),
            (Digest::of(&statements), read(&statements)),
            (unread, Found::Unread("it does not read".to_owned())),
        ]);
        (vec![subject], found)
    }

    #[test]
    fn what_a_supplier_declares_joins_the_step() {
        // Requirement: a supplier's crate of `crates.io` enters the
        // inventory declared by its copy's document, carried by nothing
        // atomos measured; a Debian package is passed over and
        // said; what no feed can be held to is said of the document that
        // declares it, as is a document not found or unread; a statement
        // naming no node is kept out and said (decision 0281, R4 and R7;
        // roadmap M4.105). Technique: one subject holding a partition of
        // each. Oracle: the fixtures' values.
        let (subjects, found) = found();
        let Joined {
            crates,
            unassessed,
            passed_over,
            unscoped,
            ..
        } = joined(&subjects, &found);
        assert_eq!(
            crates,
            [Crate {
                name: "a".to_owned(),
                version: "1.0".to_owned(),
                carried_by: BTreeSet::new(),
                declared_by: [declaration(PLACE)].into(),
            }]
        );
        let said: Vec<_> = unassessed
            .iter()
            .map(|one| {
                (
                    one.document.as_str(),
                    one.unread.as_deref(),
                    one.components
                        .iter()
                        .map(|component| (component.component.as_str(), component.reason))
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "vendor/gone.json",
                    Some("no copy of the machine's configuration names a document of this digest"),
                    Vec::new()
                ),
                ("vendor/unread.json", Some("it does not read"), Vec::new()),
                (
                    "vendor/shop.cdx.json",
                    None,
                    vec![("b", Reason::NoFeed), ("c", Reason::Unidentified)]
                ),
            ]
        );
        assert_eq!(
            unassessed
                .iter()
                .map(|one| one.subject.as_str())
                .collect::<BTreeSet<_>>(),
            [PLACE].into()
        );
        let passed = |document: &str, named: &str| PassedOver {
            subject: PLACE.to_owned(),
            document: document.to_owned(),
            named: named.to_owned(),
        };
        assert_eq!(passed_over, [passed("vendor/shop.cdx.json", "libc6")]);
        assert_eq!(
            unscoped,
            [passed(
                "vendor/shop.vex.json",
                "CVE-2025-3 for pkg:cargo/elsewhere@9.0"
            )]
        );
    }

    /// The declaration of the supplier's bill, [`supplier_bill`], of its
    /// copy at `subject`.
    fn declaration(subject: &str) -> Declaration {
        Declaration {
            subject: subject.to_owned(),
            document: Digest::of(&bytes(&supplier_bill())).to_string(),
        }
    }

    #[test]
    fn a_crate_two_copies_declare_is_one_declared_by_both() {
        // Requirement: a crate is scanned once, declared by every copy whose
        // supplier declares it, each by its document (decision 0281, R7;
        // roadmap M4.105). Technique: two copies of the program at two
        // places, each referring to the same bill. Oracle: the fixtures'
        // values.
        let (mut subjects, found) = found();
        let mut second = subjects[0].clone();
        second.place = "/opt/shop/bin/shop".to_owned();
        second.documents.truncate(1);
        subjects.push(second);
        let Joined { crates, .. } = joined(&subjects, &found);
        assert_eq!(
            crates,
            [Crate {
                name: "a".to_owned(),
                version: "1.0".to_owned(),
                carried_by: BTreeSet::new(),
                declared_by: [declaration(PLACE), declaration("/opt/shop/bin/shop")].into(),
            }]
        );
    }

    #[test]
    fn what_a_supplier_states_is_held_to_the_nodes_it_names() {
        // Requirement: each statement is held to the nodes it names --
        // the copy, or the crates of the inventory's among them --
        // attributed as declared and with its document's integrity
        // (decision 0281, R4; roadmap M4.105). Technique: one statement of
        // each scope: the copy by its digest, a crate by its package URL, an
        // npm package. Oracle: the fixtures' values.
        let (subjects, found) = found();
        let statements = joined(&subjects, &found).statements;
        let statements_sha256 = Digest::of(&bytes(&supplier_statements())).to_string();
        let one = |vulnerability: &str, status, justification, action: Option<&str>| Stated {
            subject: PLACE.to_owned(),
            document: "vendor/shop.vex.json".to_owned(),
            sha256: statements_sha256.clone(),
            vulnerability: vulnerability.to_owned(),
            status,
            justification,
            impact: None,
            action: action.map(str::to_owned),
            authors: vec!["Supplier".to_owned()],
            authorship: "author unverified".to_owned(),
            integrity: "bound",
        };
        let held: Vec<_> = statements
            .iter()
            .map(|statement| {
                (
                    statement.subject.as_str(),
                    &statement.said,
                    statement.crates.clone(),
                )
            })
            .collect();
        assert_eq!(
            held,
            [
                (
                    PLACE,
                    &one(
                        "CVE-2025-1",
                        "not_affected",
                        Some("vulnerable_code_not_in_execute_path"),
                        None
                    ),
                    None
                ),
                (
                    PLACE,
                    &one("CVE-2025-2", "affected", None, Some("update to 3.2")),
                    Some([("a".to_owned(), "1.0".to_owned())].into())
                ),
                // Of an npm package: no crate of the inventory's.
                (
                    PLACE,
                    &one("CVE-2025-2", "affected", None, Some("update b")),
                    Some(BTreeSet::new())
                ),
            ]
        );
    }

    #[test]
    fn a_statement_is_said_beside_the_finding_it_speaks_of_and_lowers_none() {
        // Requirement: a statement is said beside a finding on a crate its
        // copy's supplier declares, about the finding's identifier or an
        // alias the feeds give it, for that crate or the whole copy; never
        // beside another -- nor beside one atomos measured alone in a
        // program at the copy's place -- and the finding's rating and status
        // are what they were (decision 0281, R1, R4 and R5). Technique:
        // decision table -- the copy declares it or not, the name or an
        // alias or another, the crate in scope or not. Oracle: the
        // statements of `found`'s join.
        let (subjects, found) = found();
        let joined = joined(&subjects, &found);
        let finding = |id: &str, aliases: &[&str], name: &str, declared_by: &[&str]| {
            let mut vulnerability = crate::finding::tests::vulnerability();
            vulnerability.id = id.to_owned();
            vulnerability.aliases = aliases.iter().map(|alias| (*alias).to_owned()).collect();
            vulnerability.package.ecosystem = "crates.io".to_owned();
            vulnerability.package.name = name.to_owned();
            vulnerability.package.version = "1.0".to_owned();
            vulnerability.package.declared_by =
                declared_by.iter().map(|place| declaration(place)).collect();
            vulnerability
        };
        let mut findings = vec![
            finding("CVE-2025-1", &[], "a", &[PLACE]),
            finding(
                "RUSTSEC-2025-0002",
                &["CVE-2025-2"],
                "a",
                &[PLACE, "/usr/lib/x"],
            ),
            finding("CVE-2025-2", &[], "other", &[PLACE]),
            finding("CVE-2025-1", &[], "a", &["/usr/lib/x"]),
            finding("CVE-2025-9", &[], "a", &[PLACE]),
            // Measured by atomos in a program at the copy's very place, and
            // declared by no supplier: no supplier's word is of it.
            {
                let mut measured = finding("CVE-2025-1", &[], "a", &[]);
                measured.package.carried_by = [PLACE.to_owned()].into();
                measured
            },
            // A crate named as the npm package a statement is of, at its
            // version.
            {
                let mut b = finding("CVE-2025-2", &[], "b", &[PLACE]);
                b.package.version = "4.0".to_owned();
                b
            },
        ];
        let before: Vec<_> = findings
            .iter()
            .map(|one| (one.rating, one.status, one.judged()))
            .collect();
        stated(&mut findings, &joined.statements);
        let said: Vec<Vec<&str>> = findings
            .iter()
            .map(|one| {
                one.statements
                    .iter()
                    .map(|statement| statement.vulnerability.as_str())
                    .collect()
            })
            .collect();
        assert_eq!(
            said,
            [
                vec!["CVE-2025-1"],
                vec!["CVE-2025-2"],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new()
            ]
        );
        assert_eq!(
            findings
                .iter()
                .map(|one| (one.rating, one.status, one.judged()))
                .collect::<Vec<_>>(),
            before,
            "no statement lowers a finding (R5, M4.108)"
        );
    }

    #[test]
    fn a_statement_is_said_with_the_integrity_its_document_has() {
        // Requirement: whether a document is bound to the copy's bytes is
        // said beside each statement of it as it is -- a document of other
        // bytes, which the check and the build refuse, never as one of none
        // (decision 0281, R3). Technique: decision table of what the bill
        // names -- the copy's SHA-256, none, another's. Oracle: R3.
        let said = |named: Option<Digest>| {
            let hashes = named.map_or_else(
                || json!([]),
                |digest| json!([{"alg": "SHA-256", "content": digest.to_string()}]),
            );
            let bill = bytes(&json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": {"component": {"type": "application", "name": "shop",
                    "hashes": hashes}},
                "components": [{"type": "library", "bom-ref": "a", "name": "a",
                    "version": "1.0", "purl": "pkg:cargo/a@1.0"}],
                "vulnerabilities": [{"id": "CVE-2025-4",
                    "analysis": {"state": "not_affected",
                        "justification": "code_not_reachable"},
                    "affects": [{"ref": "a"}]}]
            }));
            let subject = Subject {
                place: PLACE.to_owned(),
                digests: [program()].into(),
                documents: vec![Referred {
                    url: "vendor/shop.cdx.json".to_owned(),
                    sha256: Digest::of(&bill),
                }],
            };
            let found = BTreeMap::from([(
                Digest::of(&bill),
                Found::Read(attachment::read(&bill).expect("read")),
            )]);
            joined(&[subject], &found)
                .statements
                .iter()
                .map(|one| (one.said.integrity, one.crates.clone()))
                .collect::<Vec<_>>()
        };
        let a = Some(BTreeSet::from([("a".to_owned(), "1.0".to_owned())]));
        assert_eq!(
            [
                said(Some(program())),
                said(None),
                said(Some(Digest::of(b"another build")))
            ],
            [
                vec![("bound", a.clone())],
                vec![("unbound", a.clone())],
                vec![("refused", a)]
            ]
        );
    }
}
