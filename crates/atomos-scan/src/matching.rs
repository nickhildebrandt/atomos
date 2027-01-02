// SPDX-License-Identifier: Apache-2.0

//! What an image's bill of materials names, held to what the feeds say.
//!
//! **What is matched** is a source package at a version: what Debian's
//! security tracker and OSV's Debian records file vulnerabilities against.
//! Each of the image's Debian packages names, as its ancestors in the bill,
//! the source it was built from and those it was built using; each of those
//! is one [`Subject`], with every package of the image it is in. A package
//! that names no source is not guessed at -- its binary name is often not
//! its source's (`libssl3t64` is `openssl`'s) -- but listed as not
//! assessed, with why ([`Unassessed`]). A package atomos built itself
//! (`pkg:deb/atomos/...`, Q-084) is the upstream release it was built from,
//! matched as the source package Debian packages that upstream as, in
//! upstream's order of versions ([`crate::upstream`]); one built from a
//! release of no upstream the scan knows is not assessed. A recipe of
//! atomos's base line an image took (`pkg:generic/atomos/...`, roadmap
//! M24.21) is matched the same way, at the recipe's version, as the source
//! package Debian packages its upstream as ([`crate::upstream::LINE`]); one
//! of no upstream the scan knows is not assessed. A crate of Rust's
//! registry (`pkg:cargo/...`), within a program atomos laid, is a [`Crate`]
//! of its own, with the programs it is built into (roadmap M4.117); a
//! module of Go's (`pkg:golang/...`), within a program atomos downloaded,
//! a [`Module`] of its own ([`crate::golang`]), with the programs it is
//! linked into (roadmap M4.82).
//!
//! **What is affected** is decided first by the tracker, the authority on
//! Debian's packages: for the image's release, an issue resolved at a
//! version above the one the image holds is fixable at that version, one
//! resolved at `0` or below is not there, one open is unfixed, one not yet
//! looked at undetermined. Then by OSV's records of the release's
//! ecosystem, by the versions and ranges each names -- for every issue the
//! tracker does not assess for that package. Where both assess one, the
//! tracker's assessment stands and OSV is named beside it as a source, with
//! its advisories; OSV's records of Debian are made from the tracker and
//! follow it by hours.
//!
//! **A crate** is held to OSV's records of `crates.io` alone -- RustSec's
//! advisories, GitHub's and OpenSSF's of malicious crates -- in SemVer's
//! order ([`crate::semver`]), by [`crates`]: the same evaluation of a
//! record as for Debian's packages, and the same one finding a
//! vulnerability however many records name it (`about`). An advisory
//! RustSec holds informational is no vulnerability -- a crate unmaintained,
//! a notice -- but said as an advisory of maintenance, which holds nothing
//! back; but where it says the crate is unsound: code that lets safe Rust
//! break memory safety (decision 0287).
//!
//! **A Go module** is held to OSV's records of `Go` -- Go's vulnerability
//! database's and GitHub's -- in SemVer's order too, by [`modules`]: the
//! same evaluation of a record as a crate's, by one function for both
//! (`registered_in`), RustSec's informational advisories being
//! `crates.io`'s alone. A module is held at the version the program links
//! -- a replacement's, where one replaces it -- and the standard library at
//! the release of Go's the program was built with, as OSV names Go's
//! releases ([`crate::golang::release`]). A program may link a fork in
//! place of a module it requires: the fork is held to its upstream's
//! records only as the table of forks maps it ([`crate::forks`]), and one
//! the table does not map is not assessed, never matched under the
//! upstream's name by likeness. What is held is the module, as OSV's
//! ranges speak of it: which of its packages a program imports, which Go's
//! records name beside their ranges, no bill says, so a finding stands for
//! every program that links the module.
//!
//! **What it means** comes after ([`enrich`]): its CVSS assessment from
//! NVD, whether it is known to be exploited from CISA's catalogue, the
//! probability that it will be from FIRST's scores, and from them its
//! severity.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use atomos_cyclonedx_form::Kind;
use atomos_debian::version::compare;
use atomos_security_documents::cyclonedx::{self, Component, Document, Relation};
use atomos_security_documents::osv::{self, Verdict};
use atomos_uri::Reference;

use crate::feeds::epss::Scores;
use crate::feeds::kev::Catalogue;
use crate::feeds::nvd;
use crate::feeds::tracker::{Status as Tracked, Tracker};
use crate::finding::{
    Advisory, Affected, Cvss, Debian, Findings, Maintenance, Rating, Status, Vulnerability,
};
use crate::golang::{self, Module};
use crate::{semver, upstream};

/// The Debian releases a scan knows, by codename, and OSV's name of each
/// release's ecosystem: the one Debian atomos builds on (decision 0044).
const RELEASES: [(&str, &str); 1] = [("trixie", "Debian:13")];

/// A source package at a version, as an image holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject {
    /// The source package's name.
    pub name: String,
    /// Its version: Debian's, or for a package atomos built, the upstream
    /// release's.
    pub version: String,
    /// The upstream project, by its name, where the image holds its release
    /// in a package atomos built rather than the source package itself:
    /// its version is upstream's, held to the source package's in
    /// [`upstream::order`].
    pub upstream: Option<String>,
    /// The image's packages built from it.
    pub binaries: BTreeSet<String>,
    /// The image's packages that carry its code built in.
    pub carried_by: BTreeSet<String>,
}

/// A component of the bill a scan could not hold to any feed, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct Unassessed {
    /// The component, by its name.
    pub component: String,
    /// Why it could not be assessed, as a reader of the report tells it
    /// apart.
    pub reason: Reason,
    /// Why, said.
    pub why: String,
}

/// Why a component could not be assessed. Whatever the reason, a package
/// not assessed holds the scan to no verdict: one rule for every package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// A package whose bill names no source: a Debian package no source
    /// package, one atomos built no release it was built from.
    NoSource,
    /// A Debian package whose source package is named with no version, a
    /// crate or a Go module named with none, or a Go module a directory of
    /// the program's own source replaces.
    NoVersion,
    /// A component of an ecosystem the scan has no feed for yet.
    NoFeed,
    /// A package atomos built from a release of no upstream the scan knows
    /// ([`upstream::KNOWN`]).
    UnknownUpstream,
    /// A recipe of atomos's line an image took above its base whose
    /// upstream the scan knows no Debian source package of
    /// ([`upstream::LINE`]): no package atomos built, and said apart.
    UnknownLine,
    /// A program atomos laid whose bill names none of the crates it is
    /// built from: it was handed with no list of them.
    UnknownCrates,
    /// A component a supplier's bill declares by no package URL, which a
    /// feed knows a component by.
    Unidentified,
    /// A Go module a program links a fork of in its place that no entry of
    /// the table of forks maps to its upstream ([`crate::forks`]) -- by its
    /// path, or at its version: what the fork carries of its upstream's
    /// releases is not known, and it is never matched under the upstream's
    /// name by likeness.
    Fork,
    /// A file the build downloaded that carries what no reader of the
    /// build opens, as its bill says ([`cyclonedx::CARRIED`]): k3s's
    /// programs its data archive unpacks at its first start, until each is
    /// built from a recipe with its record (roadmap M24.74). Its `why` is
    /// what the bill says it carries.
    Carried,
}

/// A crate of Rust's registry at a version, as an image holds it: built
/// into programs atomos laid, and declared by the documents a copy's
/// supplier attached -- each origin named apart: what atomos measured and
/// what a supplier declared are never one statement (decision 0281, R1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Crate {
    /// Its name on `crates.io`.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The image's programs built from it, as atomos measured them.
    pub carried_by: BTreeSet<String>,
    /// The suppliers' documents that declare a copy holds it, never
    /// measured (roadmap M4.105).
    pub declared_by: BTreeSet<Declaration>,
}

/// Who declared a component an image holds without atomos measuring it: a
/// document a copy's supplier attached (decision 0281, R7; roadmap M4.105).
/// The graph of what each node holds is M15.69's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct Declaration {
    /// The copy, by its place in the image.
    pub subject: String,
    /// The SHA-256 of the supplier's document that declares it.
    pub document: String,
}

/// What an image's bill of materials gives a scan to match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Subjects {
    /// The Debian release its packages are of, by codename and OSV's
    /// ecosystem, where it holds any.
    pub release: Option<(String, String)>,
    /// Every source package it holds, at each version.
    pub subjects: Vec<Subject>,
    /// Every crate of `crates.io` it holds, at each version.
    pub crates: Vec<Crate>,
    /// Every module of Go's it holds, at each version linked.
    pub modules: Vec<Module>,
    /// What could not be assessed.
    pub unassessed: Vec<Unassessed>,
}

atomos_error::error! {
    /// Why a bill's packages cannot be matched.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Its packages are of a Debian release the scan does not know.
        #[error(
            "its packages are of Debian `{0}`, and a scan knows trixie alone, the Debian atomos \
             builds on (decision 0044)"
        )]
        Release(String),
        /// Its packages name no Debian release (purl's `distro`): which one's
        /// assessments hold is not guessed.
        #[error("its Debian packages name no release (a package URL's `distro`)")]
        Unreleased,
        /// Its packages are of two releases.
        #[error("its packages are of two Debian releases, `{0}` and `{1}`: one image is of one")]
        Releases(String, String),
    }
}

/// What `bill` holds to match: the source packages, by its packages'
/// ancestors; the crates; and the modules of Go's.
///
/// # Errors
///
/// [`Error`], for packages of a release the scan does not know, or of two.
pub fn subjects(bill: &Document) -> Result<Subjects, Error> {
    let mut release: Option<String> = None;
    let mut found = Held::new();
    let mut crates = Crates::new();
    let mut modules = golang::Modules::new();
    let mut unassessed = Vec::new();
    for component in &bill.components {
        let Some(purl) = &component.purl else {
            unassessed.extend(unlisted(component));
            continue;
        };
        if purl.kind == "cargo" {
            unassessed.extend(held_crate(&mut crates, component, purl));
            continue;
        }
        if purl.kind == "golang" {
            unassessed.extend(golang::held(&mut modules, component, purl));
            continue;
        }
        if purl.kind == "generic" && purl.namespace == ["atomos"] {
            unassessed.extend(line_recipe(&mut found, component, purl));
            continue;
        }
        let built = purl.kind == "deb" && purl.namespace == ["atomos"];
        if !built && (purl.kind != "deb" || purl.namespace != ["debian"]) {
            // Data a program downloaded (`pkg:generic/...`), a file: no
            // software of its own, which no feed knows. A downloaded
            // program is assessed through the Go modules its build
            // information names, within it in the bill, and what it
            // carries unread is said: the gap that is left.
            if let Some(carried) = carried(component) {
                unassessed.push(Unassessed {
                    component: component.name.clone(),
                    reason: Reason::Carried,
                    why: carried,
                });
            } else if software(component.kind) && !read_through(bill, component) {
                unassessed.push(Unassessed {
                    component: component.name.clone(),
                    reason: Reason::NoFeed,
                    why: format!(
                        "a package of `{}`, for which a scan has no feed yet (roadmap M4.82)",
                        purl.kind
                    ),
                });
            }
            continue;
        }
        if let Some(distro) = purl.qualifiers.get("distro") {
            match &release {
                Some(known) if known != distro => {
                    return Err(Error::Releases(known.clone(), distro.clone()));
                }
                _ => release = Some(distro.clone()),
            }
        }
        if built {
            match built_from(component) {
                Ok((upstream, version)) => {
                    held(
                        &mut found,
                        upstream.debian,
                        &version,
                        Some(upstream.project),
                    )
                    .binaries
                    .insert(component.name.clone());
                }
                Err(not) => unassessed.push(not),
            }
            continue;
        }
        if !component
            .ancestors
            .iter()
            .any(|ancestor| ancestor.relation == Relation::Source)
        {
            unassessed.push(Unassessed {
                component: component.name.clone(),
                reason: Reason::NoSource,
                why: "its bill names no source package, which every vulnerability of Debian's \
                      is filed against"
                    .to_owned(),
            });
            continue;
        }
        unassessed.extend(ancestry(component, &mut found));
    }
    let release = release.map(known).transpose()?;
    // A crate of another registry several programs are built from is one
    // thing not assessed.
    unassessed.sort();
    unassessed.dedup();
    if release.is_none() && !found.is_empty() {
        return Err(Error::Unreleased);
    }
    Ok(Subjects {
        release,
        subjects: found.into_values().collect(),
        crates: crates.into_values().collect(),
        modules: modules.into_values().collect(),
        unassessed,
    })
}

/// The source packages `component` holds by its ancestors, among `found`:
/// the one it was built from, and those whose code it carries; and each
/// ancestor that names no version, which no feed can be held to.
fn ancestry(component: &Component, found: &mut Held) -> Vec<Unassessed> {
    let mut unassessed = Vec::new();
    for ancestor in &component.ancestors {
        let Some((version, name)) = ancestor
            .purl
            .as_ref()
            .and_then(|purl| Some((purl.version.as_ref()?, &purl.name)))
        else {
            unassessed.push(Unassessed {
                component: component.name.clone(),
                reason: Reason::NoVersion,
                why: format!(
                    "its ancestor `{}` names no version",
                    ancestor
                        .purl
                        .as_ref()
                        .map_or(&ancestor.name, |purl| &purl.name)
                ),
            });
            continue;
        };
        let subject = held(found, name, version, None);
        match ancestor.relation {
            Relation::Source => subject.binaries.insert(component.name.clone()),
            // `Derived` is only a third party's word: a bill handed to the
            // scan that no record of a build names (`crate::scanning`) is
            // matched as it says, its ancestors carrying what they derive;
            // a supplier's bill attached to a copy is joined by
            // `crate::supplied`, its `pkg:deb` entries passed over
            // (decision 0281, R4).
            Relation::BuiltUsing | Relation::StaticBuiltUsing | Relation::Derived => {
                subject.carried_by.insert(component.name.clone())
            }
        };
    }
    unassessed
}

/// The release of Debian `codename` names, by its codename and OSV's
/// ecosystem, where the scan knows it ([`RELEASES`]).
fn known(codename: String) -> Result<(String, String), Error> {
    RELEASES
        .iter()
        .find(|(known, _)| *known == codename)
        .map(|(known, ecosystem)| ((*known).to_owned(), (*ecosystem).to_owned()))
        .ok_or(Error::Release(codename))
}

/// The crates of a bill so far, by name and version.
type Crates = BTreeMap<(String, String), Crate>;

/// The crate `purl` names, `component` of the bill, among `crates`, carried
/// by the program it is within: there already or added; else why it is not
/// assessed.
fn held_crate(
    crates: &mut Crates,
    component: &Component,
    purl: &atomos_security_documents::purl::Purl,
) -> Option<Unassessed> {
    let version = match registered(component, purl) {
        Ok(version) => version,
        Err(not) => return Some(not),
    };
    crates
        .entry((purl.name.clone(), version.clone()))
        .or_insert_with(|| Crate {
            name: purl.name.clone(),
            version,
            carried_by: BTreeSet::new(),
            declared_by: BTreeSet::new(),
        })
        .carried_by
        .extend(component.within.clone());
    None
}

/// A component a supplier's bill declares its copy holds, `by` the
/// document of the copy's that declares it (decision 0281, R7; roadmap
/// M4.105), as the step's inventory takes it: a crate of `crates.io`
/// declared by that document and carried by nothing atomos measured, its
/// registry's qualifiers
/// honoured before any record of `crates.io`'s is held to it as for every
/// crate (as `registered` holds it); nothing for what is no software of its
/// own -- a file, data -- which no feed knows; and else why it is not assessed: a
/// package of an ecosystem the step has no feed for, or a component named
/// by no package URL.
///
/// # Errors
///
/// [`Unassessed`], for a component no feed can be held to.
pub fn declared(component: &Component, by: &Declaration) -> Result<Option<Crate>, Unassessed> {
    let Some(purl) = &component.purl else {
        return if software(component.kind) {
            Err(Unassessed {
                component: component.name.clone(),
                reason: Reason::Unidentified,
                why: "declared by its supplier with no package URL, which a feed knows a \
                      component by"
                    .to_owned(),
            })
        } else {
            Ok(None)
        };
    };
    if purl.kind == "golang" {
        return Err(Unassessed {
            component: component.name.clone(),
            reason: Reason::NoFeed,
            why: "a Go module its supplier declares: a scan holds OSV's records of Go to the \
                  modules atomos's own bill names alone, which names what each replaces \
                  (roadmap M4.82)"
                .to_owned(),
        });
    }
    if purl.kind != "cargo" {
        return Err(Unassessed {
            component: component.name.clone(),
            reason: Reason::NoFeed,
            why: format!(
                "a package of `{}`, for which a scan has no feed yet (roadmap M4.82)",
                purl.kind
            ),
        });
    }
    let version = registered(component, purl)?;
    Ok(Some(Crate {
        name: purl.name.clone(),
        version,
        carried_by: BTreeSet::new(),
        declared_by: BTreeSet::from([by.clone()]),
    }))
}

/// The version of the crate `purl` names, `component` of the bill, where
/// it is one of `crates.io` and names a version; else why it is not
/// assessed. A package URL of `cargo` names no namespace, and a crate of
/// `crates.io` unless a qualifier says it comes from elsewhere (purl's
/// specification of the type, cargo-cyclonedx's forms): another registry by
/// its `repository_url` -- `crates.io`'s own, or its index's, sparse or
/// not, is `crates.io` -- or a repository or an archive of its own by its
/// `vcs_url` or `download_url`, a fork that no record of `crates.io`'s
/// speaks of.
fn registered(
    component: &Component,
    purl: &atomos_security_documents::purl::Purl,
) -> Result<String, Unassessed> {
    let unassessed = |reason, why: String| Unassessed {
        component: component.name.clone(),
        reason,
        why,
    };
    let elsewhere = if purl.namespace.is_empty() {
        let qualifier = |key: &str| purl.qualifiers.get(key).map(String::as_str);
        qualifier("repository_url")
            .filter(|url| !crates_io(url))
            .or_else(|| qualifier("vcs_url"))
            .or_else(|| qualifier("download_url"))
            .map(str::to_owned)
    } else {
        Some(purl.namespace.join("/"))
    };
    if let Some(elsewhere) = elsewhere {
        return Err(unassessed(
            Reason::NoFeed,
            format!(
                "a crate of `{elsewhere}`, for which a scan has no feed: OSV's crates are \
                 crates.io's"
            ),
        ));
    }
    purl.version.clone().ok_or_else(|| {
        unassessed(
            Reason::NoVersion,
            "a crate named with no version, which no feed can be held to".to_owned(),
        )
    })
}

/// Whether a component of the type `kind` is software of its own, which a
/// feed may know: not a file, data, a model of machine learning, a
/// cryptographic asset or a device.
fn software(kind: Kind) -> bool {
    !matches!(
        kind,
        Kind::File
            | Kind::Data
            | Kind::MachineLearningModel
            | Kind::CryptographicAsset
            | Kind::Device
    )
}

/// What `component`, a file the build downloaded, carries that no reader
/// of the build opens, as its bill says ([`cyclonedx::CARRIED`]).
fn carried(component: &Component) -> Option<String> {
    component
        .properties
        .iter()
        .find(|property| property.name == cyclonedx::CARRIED)
        .and_then(|property| property.value.clone())
}

/// Whether `bill` names, within `component`, the Go modules its build
/// information names: a downloaded program assessed through them.
fn read_through(bill: &Document, component: &Component) -> bool {
    bill.components.iter().any(|within| {
        within.within.as_deref() == Some(component.name.as_str())
            && within
                .purl
                .as_ref()
                .is_some_and(|purl| purl.kind == "golang")
    })
}

/// Whether `url`, a crate's `repository_url`, is `crates.io`'s: its own
/// address or its index's, over HTTPS, sparse (Cargo's `sparse+`) or as
/// Git's -- read by the one reader of URI references (RFC 3986) and
/// compared as it writes one, its scheme and host in lower case, a final
/// `/` aside.
fn crates_io(url: &str) -> bool {
    let address = url.strip_prefix("sparse+").unwrap_or(url);
    Reference::read(address).is_ok_and(|read| {
        matches!(
            read.to_string().trim_end_matches('/'),
            "https://crates.io"
                | "https://index.crates.io"
                | "https://github.com/rust-lang/crates.io-index"
        )
    })
}

/// The subjects of a bill so far, by source package, version and upstream
/// project.
type Held = BTreeMap<(String, String, Option<String>), Subject>;

/// The subject `name` at `version`, of the upstream project `upstream` where
/// it is one's release, among `found`: there already, or added with no
/// package of the image's yet.
fn held<'a>(
    found: &'a mut Held,
    name: &str,
    version: &str,
    upstream: Option<&str>,
) -> &'a mut Subject {
    let upstream = upstream.map(str::to_owned);
    found
        .entry((name.to_owned(), version.to_owned(), upstream.clone()))
        .or_insert_with(|| Subject {
            name: name.to_owned(),
            version: version.to_owned(),
            upstream,
            binaries: BTreeSet::new(),
            carried_by: BTreeSet::new(),
        })
}

/// A recipe of atomos's line an image took, `component` of the bill, named
/// by `purl`, held in `found` as the source package Debian packages its
/// upstream as, at the recipe's version; else why it is not assessed.
fn line_recipe(
    found: &mut Held,
    component: &Component,
    purl: &atomos_security_documents::purl::Purl,
) -> Option<Unassessed> {
    let unassessed = |reason, why: String| Unassessed {
        component: component.name.clone(),
        reason,
        why,
    };
    let Some(version) = purl.version.as_deref() else {
        return Some(unassessed(
            Reason::NoVersion,
            "a recipe of atomos's line named with no version".to_owned(),
        ));
    };
    let Some(lined) = upstream::lined(&purl.name) else {
        return Some(unassessed(
            Reason::UnknownLine,
            format!(
                "the recipe {} of atomos's line, whose upstream a scan knows no Debian source \
                 package of",
                purl.name
            ),
        ));
    };
    held(found, lined.debian, version, Some(lined.project))
        .binaries
        .insert(component.name.clone());
    None
}

/// What of a component of no package URL is not assessed. A file the build
/// wrote -- the image in another format -- is no software of its own; what
/// atomos laid itself is atomos, the release that built the image, and what
/// of it a feed could know are the crates within it, each a component of
/// its own (roadmap M4.102): nothing, but where the bill says they are not
/// known.
fn unlisted(component: &Component) -> Option<Unassessed> {
    component.crates_unknown.then(|| Unassessed {
        component: component.name.clone(),
        reason: Reason::UnknownCrates,
        why: "a program atomos laid, handed with no list of the crates it is built from, which \
              a feed knows its vulnerabilities by"
            .to_owned(),
    })
}

/// The upstream release a package atomos built was built from, as the bill
/// names it, where it is one of an upstream the scan knows; else why it is
/// not assessed.
fn built_from(component: &Component) -> Result<(upstream::Upstream, String), Unassessed> {
    let unassessed = |reason, why: String| Unassessed {
        component: component.name.clone(),
        reason,
        why,
    };
    let Some(address) = component.source_distribution() else {
        return Err(unassessed(
            Reason::NoSource,
            "a package atomos built, whose bill names no release it was built from, which its \
             vulnerabilities are known by"
                .to_owned(),
        ));
    };
    upstream::release(address).ok_or_else(|| {
        unassessed(
            Reason::UnknownUpstream,
            format!(
                "a package atomos built from {address}, a release of no upstream a scan knows \
                 the Debian source package of"
            ),
        )
    })
}

impl Subject {
    /// Where the version held stands against `other`, a version of the
    /// source package's: in Debian's order, or for an upstream release in
    /// [`upstream::order`].
    fn against(&self, other: &str) -> Ordering {
        if self.upstream.is_some() {
            upstream::order(&self.version, other)
        } else {
            compare(&self.version, other)
        }
    }

    /// Whether an update mends what the source package's version `fixed`
    /// fixes, and the version that does, as the image holds it: that
    /// version for a Debian package; for an upstream release, the later
    /// release Debian's version is of -- and none where Debian fixed it by
    /// a patch of its own to the release held, which no release of
    /// upstream's is known to carry.
    fn mended(&self, fixed: String) -> (Status, Option<String>) {
        if self.upstream.is_none() {
            return (Status::Fixable, Some(fixed));
        }
        let release = upstream::of_debian(&fixed);
        if compare(release, &self.version).is_gt() {
            (Status::Fixable, Some(release.to_owned()))
        } else {
            (Status::Unfixed, None)
        }
    }
}

/// The findings of a scan so far, by vulnerability, source package, version
/// and upstream project.
type Found = BTreeMap<(String, String, String, Option<String>), Vulnerability>;

/// A finding's key in [`Found`]: `id` of `subject`.
fn key(id: &str, subject: &Subject) -> (String, String, String, Option<String>) {
    (
        id.to_owned(),
        subject.name.clone(),
        subject.version.clone(),
        subject.upstream.clone(),
    )
}

/// What the tracker and OSV's records say affects `subjects` in `release`
/// -- its codename and OSV's ecosystem -- each with its severity as far as
/// those two say ([`enrich`] says the rest).
#[must_use]
pub fn affected(
    subjects: &[Subject],
    release: (&str, &str),
    tracker: &Tracker,
    records: &[osv::Record],
) -> Vec<Vulnerability> {
    let mut found = Found::new();
    let assessed = tracked(subjects, release, tracker, &mut found);
    recorded(subjects, release.1, records, &assessed, &mut found);
    found.into_values().collect()
}

/// A finding's key among a scan's findings of a language's registry: its
/// name, the component's as the finding names it, the version it names,
/// and the fork linked in its place, where one is.
type RegisteredKey = (String, String, String, Option<String>);

/// A component of a language's registry -- a crate, a module of Go's -- as
/// OSV's records of its ecosystem are held to it: its name there, its
/// version in SemVer's order, and the package a finding of it names.
struct Listed {
    /// Its name in the ecosystem.
    name: String,
    /// Its version, as OSV writes the ecosystem's.
    version: String,
    /// What a finding of it names.
    package: Affected,
}

/// What OSV's `records` of `crates.io` say affects `crates`, each with its
/// severity as far as they say ([`enrich`] says the rest): every
/// vulnerability of a crate one finding, however many records name it
/// (`about`) -- RustSec's and GitHub's of the same, both its sources.
/// Fixed at the highest version a record that holds the version affected
/// says fixes it, and fixed by none where one of them says no version does.
/// What the advisories say of it beyond NVD -- GitHub's assessment and
/// rating, malicious, unsound -- is the vulnerability's, said by every
/// record of it, whichever versions each covers. A record withdrawn is
/// passed over. What RustSec holds informational -- the crate unmaintained,
/// a notice -- is no vulnerability, and said as what it is, a
/// [`Maintenance`], whatever rating another database's record of it gives;
/// but where a record of it says the crate is unsound, or its code
/// malicious (`informational`).
#[must_use]
pub fn crates(crates: &[Crate], records: &[osv::Record]) -> Findings {
    let listed: Vec<Listed> = crates
        .iter()
        .map(|held| Listed {
            name: held.name.clone(),
            version: held.version.clone(),
            package: Affected {
                ecosystem: osv::CRATES_IO.to_owned(),
                name: held.name.clone(),
                version: held.version.clone(),
                upstream: None,
                fork: None,
                binaries: BTreeSet::new(),
                carried_by: held.carried_by.clone(),
                declared_by: held.declared_by.clone(),
            },
        })
        .collect();
    registered_in(osv::CRATES_IO, &listed, records)
}

/// What OSV's `records` of `Go` say affects `modules`, as of crates
/// ([`crates`]): each vulnerability of a module one finding, however many
/// records name it -- Go's own and GitHub's of the same, its name a CVE's,
/// else Go's (`GO-...`), else GitHub's -- each module held at its version
/// in SemVer's order, a fork at the upstream's release it carries
/// ([`Module::version`]). A finding names the module by its path, at the
/// version the programs link, the fork they link in its place where they
/// link one, and those programs as what carries it; the version that fixes
/// it is the upstream's, as OSV's record writes it. No record of `Go`'s is
/// informational, as RustSec's of crates are: each is a vulnerability.
#[must_use]
pub fn modules(modules: &[Module], records: &[osv::Record]) -> Vec<Vulnerability> {
    let listed: Vec<Listed> = modules
        .iter()
        .map(|held| Listed {
            name: held.path.clone(),
            version: held.version.clone(),
            package: Affected {
                ecosystem: osv::GO.to_owned(),
                name: held.path.clone(),
                version: held.linked.clone(),
                upstream: None,
                fork: held.fork.clone(),
                binaries: BTreeSet::new(),
                carried_by: held.carried_by.clone(),
                declared_by: BTreeSet::new(),
            },
        })
        .collect();
    registered_in(osv::GO, &listed, records).vulnerabilities
}

/// What OSV's `records` of `ecosystem`, a language's registry's -- whose
/// versions are SemVer's -- say affects `listed`: the one evaluation of
/// [`crates`] and [`modules`]. RustSec's informational advisories are
/// `crates.io`'s alone: of another ecosystem, every finding is a
/// vulnerability.
fn registered_in(ecosystem: &str, listed: &[Listed], records: &[osv::Record]) -> Findings {
    let feed = crate::feeds::Feed::Osv(ecosystem.to_owned()).to_string();
    let standing: Vec<&osv::Record> = records
        .iter()
        .filter(|record| record.withdrawn.is_none())
        .collect();
    let identities = Identities::of(&standing);
    let mut found = BTreeMap::<RegisteredKey, Vulnerability>::new();
    // The findings a record holding the version affected says no version
    // fixes.
    let mut unmended = BTreeSet::<RegisteredKey>::new();
    // The findings RustSec holds informational, by its kind of them.
    let mut kinds = BTreeMap::<RegisteredKey, String>::new();
    for record in &standing {
        let ids = about(record, &identities);
        let advisories = advisories(record, &ids);
        let same = identities.records(record);
        for affected in record
            .affected
            .iter()
            .filter(|affected| affected.package.ecosystem == ecosystem)
        {
            let kind = if ecosystem == osv::CRATES_IO {
                informational(same, &affected.package.name)
            } else {
                None
            };
            for held in listed
                .iter()
                .filter(|held| held.name == affected.package.name)
            {
                let Verdict::Affected { fixed } =
                    affected.verdict(|other| semver::order(&held.version, other), semver::order)
                else {
                    continue;
                };
                for id in &ids {
                    let package = &held.package;
                    let key = (
                        id.clone(),
                        package.name.clone(),
                        package.version.clone(),
                        package.fork.clone(),
                    );
                    let known = found.entry(key.clone()).or_insert_with(|| Vulnerability {
                        id: id.clone(),
                        aliases: BTreeSet::new(),
                        package: package.clone(),
                        status: Status::Unfixed,
                        fixed: None,
                        rating: Rating::Unknown,
                        cvss: None,
                        nvd: None,
                        exploited: None,
                        epss: None,
                        debian: None,
                        advisory: Some(advised(same, ecosystem, &held.name)),
                        description: description(record),
                        sources: [feed.clone()].into(),
                        statements: Vec::new(),
                    });
                    known.aliases.extend(advisories.iter().cloned());
                    mend(known, fixed.as_ref(), unmended.contains(&key));
                    known.rating = known.judged();
                    if let Some(kind) = &kind {
                        kinds.insert(key.clone(), kind.clone());
                    }
                    if fixed.is_none() {
                        unmended.insert(key);
                    }
                }
            }
        }
    }
    let mut findings = Findings::default();
    for (key, vulnerability) in found {
        // Malicious code, or a crate unsound, is a vulnerability whatever
        // else a record of it says.
        let vulnerable = vulnerability
            .advisory
            .as_ref()
            .is_some_and(|advisory| advisory.malicious || advisory.unsound);
        match kinds.remove(&key) {
            Some(kind) if !vulnerable => findings
                .maintenance
                .push(Maintenance::of(vulnerability, kind)),
            _ => findings.vulnerabilities.push(vulnerability),
        }
    }
    findings
}

/// `known` mended as one more record that holds its version affected says:
/// at `fixed`, the highest fix said so far, unless a record said no version
/// fixes it (`unmended`) -- or, saying none, by no version.
fn mend(known: &mut Vulnerability, fixed: Option<&String>, unmended: bool) {
    match fixed {
        None => {
            known.status = Status::Unfixed;
            known.fixed = None;
        }
        Some(fixed)
            if !unmended
                && known
                    .fixed
                    .as_ref()
                    .is_none_or(|known| semver::order(fixed, known).is_gt()) =>
        {
            known.status = Status::Fixable;
            known.fixed = Some(fixed.clone());
        }
        Some(_) => {}
    }
}

/// What every record of a vulnerability, `same`, says of it beyond the
/// schema, of the package `name` of `ecosystem`.
fn advised(same: &[&osv::Record], ecosystem: &str, name: &str) -> Advisory {
    same.iter()
        .flat_map(|record| {
            record
                .affected
                .iter()
                .filter(|affected| {
                    affected.package.ecosystem == ecosystem && affected.package.name == name
                })
                .map(|affected| Advisory::of(record, affected))
        })
        .fold(Advisory::default(), |one, other| one.with(&other))
}

/// RustSec's kind of the advisory every record of which is `same`, of the
/// crate `name`, where it holds it informational and so no vulnerability
/// -- a crate unmaintained, a notice, a kind it names later -- whatever
/// another database's record of it says; none where it says the crate is
/// `unsound`, which lets safe code break memory safety.
fn informational(same: &[&osv::Record], name: &str) -> Option<String> {
    same.iter()
        .flat_map(|record| &record.affected)
        .filter(|affected| {
            affected.package.ecosystem == osv::CRATES_IO && affected.package.name == name
        })
        .filter_map(|affected| affected.database_specific.informational.as_deref())
        .find(|kind| *kind != "unsound")
        .map(str::to_owned)
}

/// What a record says it is: its one line, else its details.
fn description(record: &osv::Record) -> String {
    record
        .summary
        .clone()
        .filter(|summary| !summary.trim().is_empty())
        .or_else(|| record.details.clone())
        .unwrap_or_default()
}

/// `subject` as a finding names the package it affects, of `ecosystem`.
fn package(subject: &Subject, ecosystem: &str) -> Affected {
    Affected {
        ecosystem: ecosystem.to_owned(),
        name: subject.name.clone(),
        version: subject.version.clone(),
        upstream: subject.upstream.clone(),
        fork: None,
        binaries: subject.binaries.clone(),
        carried_by: subject.carried_by.clone(),
        declared_by: std::collections::BTreeSet::new(),
    }
}

/// What the tracker says affects `subjects` in `release`, added to `found`;
/// and every issue it assesses for each, by issue and source package.
fn tracked(
    subjects: &[Subject],
    (codename, ecosystem): (&str, &str),
    tracker: &Tracker,
    found: &mut Found,
) -> BTreeSet<(String, String)> {
    let feed = crate::feeds::Feed::Tracker.to_string();
    let mut assessed = BTreeSet::new();
    for subject in subjects {
        for issue in tracker.packages.get(&subject.name).into_iter().flatten() {
            let Some(assessment) = issue.releases.get(codename) else {
                continue;
            };
            assessed.insert((issue.name.clone(), subject.name.clone()));
            let (status, fixed) = match (assessment.status, &assessment.fixed) {
                (Tracked::Resolved, Some(fixed))
                    if fixed != "0" && subject.against(fixed).is_lt() =>
                {
                    subject.mended(fixed.clone())
                }
                (Tracked::Resolved, _) => continue,
                (Tracked::Open, _) => (Status::Unfixed, None),
                (Tracked::Undetermined, _) => (Status::Undetermined, None),
            };
            let mut vulnerability = Vulnerability {
                id: issue.name.clone(),
                aliases: BTreeSet::new(),
                package: package(subject, ecosystem),
                status,
                fixed,
                rating: Rating::Unknown,
                cvss: None,
                nvd: None,
                exploited: None,
                epss: None,
                debian: Some(Debian {
                    urgency: assessment.urgency,
                    scope: issue.scope,
                    no_advisory: assessment.no_advisory.clone(),
                }),
                advisory: None,
                description: issue.description.clone(),
                sources: [feed.clone()].into(),
                statements: Vec::new(),
            };
            vulnerability.rating = vulnerability.judged();
            found.insert(key(&issue.name, subject), vulnerability);
        }
    }
    assessed
}

/// What OSV's `records` of `ecosystem` say affects `subjects`, added to
/// `found`, under the CVE each record is about ([`about`]) -- so that
/// Debian's advisory (`DSA-5724-1`), OSV's record of the tracker's
/// (`DEBIAN-CVE-2024-6387`) and the tracker's own finding are one finding:
/// beside the tracker's finding where it has one, named among its sources
/// where OSV says this version is affected too, its advisories among its
/// names; on its own where the tracker does not assess the issue for that
/// package (`assessed`).
fn recorded(
    subjects: &[Subject],
    ecosystem: &str,
    records: &[osv::Record],
    assessed: &BTreeSet<(String, String)>,
    found: &mut Found,
) {
    let feed = crate::feeds::Feed::Osv(ecosystem.to_owned()).to_string();
    let standing: Vec<&osv::Record> = records
        .iter()
        .filter(|record| record.withdrawn.is_none())
        .collect();
    let identities = Identities::of(&standing);
    for record in &standing {
        let ids = about(record, &identities);
        let advisories = advisories(record, &ids);
        for affected in record
            .affected
            .iter()
            .filter(|affected| affected.package.ecosystem == ecosystem)
        {
            for subject in subjects
                .iter()
                .filter(|subject| subject.name == affected.package.name)
            {
                let verdict = affected.verdict(|other| subject.against(other), compare);
                for id in &ids {
                    let key = key(id, subject);
                    if let Some(known) = found.get_mut(&key) {
                        if matches!(verdict, Verdict::Affected { .. }) {
                            known.sources.insert(feed.clone());
                        }
                        known.aliases.extend(advisories.iter().cloned());
                        continue;
                    }
                    if assessed.contains(&(id.clone(), subject.name.clone())) {
                        continue;
                    }
                    let Verdict::Affected { fixed } = verdict.clone() else {
                        continue;
                    };
                    found.insert(
                        key,
                        finding(record, id, &advisories, (subject, ecosystem), fixed),
                    );
                }
            }
        }
    }
}

/// A finding OSV's `record` alone says of `subject`, of `ecosystem`: `id`,
/// with `advisories` as its other names, fixed at `fixed` where a version
/// fixes it.
fn finding(
    record: &osv::Record,
    id: &str,
    advisories: &BTreeSet<String>,
    (subject, ecosystem): (&Subject, &str),
    fixed: Option<String>,
) -> Vulnerability {
    let (status, fixed) = fixed.map_or((Status::Unfixed, None), |fixed| subject.mended(fixed));
    Vulnerability {
        id: id.to_owned(),
        aliases: advisories.clone(),
        package: package(subject, ecosystem),
        status,
        fixed,
        rating: Rating::Unknown,
        cvss: None,
        nvd: None,
        exploited: None,
        epss: None,
        debian: None,
        advisory: None,
        description: description(record),
        sources: [crate::feeds::Feed::Osv(ecosystem.to_owned()).to_string()].into(),
        statements: Vec::new(),
    }
}

/// The names a vulnerability is found under where no CVE names it, the
/// first a record or a record the same as it is named by: the database of
/// the ecosystem's own -- RustSec's of crates, Go's of Go's modules --
/// before GitHub's.
const NAMED_FIRST: [&str; 3] = ["RUSTSEC-", "GO-", "GHSA-"];

/// The vulnerabilities a record is about, each by the name its finding
/// takes, so that a vulnerability is one finding however many records name
/// it: its own name where it is a CVE's; else the CVEs it was made from
/// (`upstream`, as OSV's records of Debian's advisories name theirs) or
/// names as the same (`aliases`) -- one advisory may fix several; else
/// those of the records that are the same vulnerability ([`Identities`]) --
/// RustSec's `RUSTSEC-2024-0393`, of no CVE, is GitHub's
/// `GHSA-rm66-9gh4-4gp8`, and GitHub's record may name a CVE RustSec's does
/// not; else the first of [`NAMED_FIRST`] among those, else its own name.
fn about(record: &osv::Record, identities: &Identities<'_>) -> Vec<String> {
    if record.id.starts_with("CVE-") {
        return vec![record.id.clone()];
    }
    let cves = |names: &mut dyn Iterator<Item = &str>| -> Vec<String> {
        names
            .filter(|name| name.starts_with("CVE-"))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let named = cves(
        &mut record
            .upstream
            .iter()
            .chain(&record.aliases)
            .map(String::as_str),
    );
    if !named.is_empty() {
        return named;
    }
    let same = identities.names(record);
    let named = cves(&mut same.iter().copied());
    if !named.is_empty() {
        return named;
    }
    NAMED_FIRST
        .iter()
        .find_map(|prefix| same.iter().find(|name| name.starts_with(prefix)))
        .map_or_else(|| vec![record.id.clone()], |name| vec![(*name).to_owned()])
}

/// Which records are of the same vulnerability: a record and every name it
/// gives as its own (`id`, `aliases`) one, and two joined where they share
/// a name, however many steps apart -- in OSV's schema an alias is the same
/// vulnerability; a record `related` or `upstream` is not, and joins
/// nothing. Found once for all records, by the union of disjoint sets over
/// their names: linear in what the records name, whatever a feed chains.
struct Identities<'a> {
    /// Each record's set, by its name.
    set: BTreeMap<&'a str, usize>,
    /// Each set's names.
    names: BTreeMap<usize, BTreeSet<&'a str>>,
    /// Each set's records.
    records: BTreeMap<usize, Vec<&'a osv::Record>>,
}

impl<'a> Identities<'a> {
    /// The sets of `records`.
    fn of(records: &[&'a osv::Record]) -> Self {
        let mut index: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut parent: Vec<usize> = Vec::new();
        let mut at = |name: &'a str, parent: &mut Vec<usize>| {
            *index.entry(name).or_insert_with(|| {
                parent.push(parent.len());
                parent.len() - 1
            })
        };
        for record in records {
            let own = at(&record.id, &mut parent);
            for alias in &record.aliases {
                let other = at(alias, &mut parent);
                let (one, other) = (root(&mut parent, own), root(&mut parent, other));
                parent[one.max(other)] = one.min(other);
            }
        }
        let mut identities = Self {
            set: BTreeMap::new(),
            names: BTreeMap::new(),
            records: BTreeMap::new(),
        };
        for (name, at) in index {
            let set = root(&mut parent, at);
            identities.set.insert(name, set);
            identities.names.entry(set).or_default().insert(name);
        }
        for record in records {
            let set = identities.set[record.id.as_str()];
            identities.records.entry(set).or_default().push(record);
        }
        identities
    }

    /// Every name of the vulnerability `record` is of.
    fn names(&self, record: &osv::Record) -> &BTreeSet<&'a str> {
        &self.names[&self.set[record.id.as_str()]]
    }

    /// Every record of the vulnerability `record` is of, itself among them.
    fn records(&self, record: &osv::Record) -> &[&'a osv::Record] {
        &self.records[&self.set[record.id.as_str()]]
    }
}

/// The set `at` is of, among the sets `parent` holds -- each element's
/// parent, a set's root its own -- every element on the way made to point
/// past its parent (path halving).
fn root(parent: &mut [usize], mut at: usize) -> usize {
    while parent[at] != at {
        parent[at] = parent[parent[at]];
        at = parent[at];
    }
    at
}

/// The other names a finding of `record` about `ids` gives: the record's
/// own and those it names as the same or was made from, where they are
/// advisories ([`advisory`]); and of those it names `related`, Debian's
/// advisories -- OSV's records of Debian name the advisory that fixed a
/// CVE so -- and no other, a record related being no record of the same.
fn advisories(record: &osv::Record, ids: &[String]) -> BTreeSet<String> {
    let debian = |name: &&String| {
        ["DSA-", "DLA-", "DTSA-"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    };
    std::iter::once(&record.id)
        .chain(&record.aliases)
        .chain(&record.upstream)
        .chain(record.related.iter().filter(debian))
        .filter(|name| !ids.contains(name) && advisory(name))
        .cloned()
        .collect()
}

/// Whether a name is an advisory's, or another name of the same
/// vulnerability a report gives: Debian's DSA, DLA or DTSA, OSV's own
/// record of Debian's, RustSec's, Go's, GitHub's, OpenSSF's of a malicious
/// package.
fn advisory(name: &str) -> bool {
    [
        "DSA-", "DLA-", "DTSA-", "GHSA-", "DEBIAN-", "RUSTSEC-", "GO-", "MAL-",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

/// The years of the CVEs among `vulnerabilities`: the NVD feeds that
/// assess them -- NVD's first feed, [`nvd::FIRST`], holding every CVE
/// named for a year before it.
#[must_use]
pub fn years(vulnerabilities: &[Vulnerability]) -> BTreeSet<u16> {
    vulnerabilities
        .iter()
        .filter_map(|vulnerability| {
            vulnerability
                .id
                .strip_prefix("CVE-")?
                .split_once('-')?
                .0
                .parse::<u16>()
                .ok()
        })
        .map(|year| year.max(nvd::FIRST))
        .collect()
}

/// What the rest of the feeds say of `vulnerabilities`: each one's CVSS
/// assessment, whether it is known to be exploited and how likely it is to
/// be, and its rating judged again from all of it; then every one in the
/// order a report lists them -- of the greatest severity its rating maps to
/// first ([`Rating::mapped`]), exploited before not,
/// the more likely to be before the less, then by name and package.
pub fn enrich(
    vulnerabilities: &mut [Vulnerability],
    assessments: &BTreeMap<String, Vec<nvd::Assessment>>,
    catalogue: &Catalogue,
    scores: &Scores,
) {
    for vulnerability in vulnerabilities.iter_mut() {
        let assessed = assessments.get(&vulnerability.id);
        vulnerability.cvss = assessed.and_then(|assessed| Cvss::of(assessed));
        vulnerability.nvd = assessed.and_then(|assessed| Cvss::of_nvd(assessed));
        vulnerability.exploited = catalogue.entries.get(&vulnerability.id).cloned();
        vulnerability.epss = scores.scores.get(&vulnerability.id).copied();
        vulnerability.rating = vulnerability.judged();
    }
    vulnerabilities.sort_by(|one, other| {
        let severity = |vulnerability: &Vulnerability| vulnerability.rating.mapped().severity;
        severity(other)
            .cmp(&severity(one))
            .then_with(|| other.exploited.is_some().cmp(&one.exploited.is_some()))
            .then_with(|| other.epss.cmp(&one.epss))
            .then_with(|| one.id.cmp(&other.id))
            .then_with(|| one.package.cmp(&other.package))
    });
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_security_documents::cyclonedx::{self, Document};
    use atomos_security_documents::evidence::Writer;
    use atomos_security_documents::osv;

    use super::{
        Crate, Declaration, Error, Reason, Subject, affected, crates, crates_io, declared, enrich,
        modules, subjects, years,
    };
    use crate::feeds::epss::{Likelihood, Scores};
    use crate::feeds::kev::{Catalogue, Exploited};
    use crate::feeds::nvd::Assessment;
    use crate::feeds::tracker;
    use crate::finding::Rating;
    use crate::finding::Status;

    /// A bill of these packages: `(binary, distro, [(relation, source purl)])`.
    /// A package of a test's bill: its name, its `distro`, and its
    /// ancestors, `(relation, purl)` each.
    type Package<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

    /// The bill `input` holds, as atomos wrote it.
    fn own(input: &[u8]) -> Result<Document, cyclonedx::Error> {
        cyclonedx::read(input).and_then(|read| read.attributed(Writer::Atomos))
    }

    /// Where OpenZFS 2.4.5 is released, as `atomos-openzfs` names it.
    const OPENZFS: &str =
        "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz";

    /// A package atomos built, `name`, from the release at `from` where the
    /// bill names one, as the build writes it.
    fn built(name: &str, from: Option<&str>) -> String {
        let references = from.map_or_else(String::new, |url| {
            format!(", \"externalReferences\": [{{\"type\": \"source-distribution\", \"url\": \"{url}\"}}]")
        });
        format!(
            "{{\"type\": \"library\", \"name\": \"{name}\", \
             \"purl\": \"pkg:deb/atomos/{name}@1?arch=amd64&distro=trixie\"{references}}}"
        )
    }

    /// A bill of `packages`, a file, a crate, and the packages atomos
    /// built, `built`, as [`built`] writes them.
    fn bill_of(packages: &[Package<'_>], built: &[String]) -> Document {
        let components = packages
            .iter()
            .map(|(name, distro, ancestors)| {
                let ancestors = ancestors
                    .iter()
                    .map(|(relation, purl)| {
                        format!(
                            "{{\"type\": \"library\", \"name\": \"a\", \"purl\": \"{purl}\", \
                             \"properties\": [{{\"name\": \"atomos:relation\", \"value\": \"{relation}\"}}]}}"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let distro = if distro.is_empty() { String::new() } else { format!("&distro={distro}") };
                format!(
                    "{{\"type\": \"library\", \"name\": \"{name}\", \
                     \"purl\": \"pkg:deb/debian/{name}@1?arch=amd64{distro}\", \
                     \"pedigree\": {{\"ancestors\": [{ancestors}]}}}}"
                )
            })
            .chain([
                "{\"type\": \"file\", \"name\": \"gw as qcow2\"}".to_owned(),
                "{\"type\": \"library\", \"name\": \"a-module\", \"purl\": \"pkg:npm/a-module@1\"}"
                    .to_owned(),
            ])
            .chain(built.iter().cloned())
            .collect::<Vec<_>>()
            .join(", ");
        own(
            format!("{{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"components\": [{components}]}}").as_bytes(),
        )
        .expect("a bill")
    }

    #[test]
    fn crates_io_s_addresses_are_known_by_every_spelling_rfc_3986_makes_one() {
        // Requirement: a crate of crates.io is held to OSV's feed of it,
        // whatever spelling of crates.io's address its purl names (roadmap
        // M4.117). Technique: partition -- the scheme's and the host's
        // case, a trailing dot, an empty port; and a user, a port, a query,
        // another host, an IPv6 address read as one, an address that does
        // not read. Oracle: RFC 3986's equivalence (sections 6.2.2.1 and
        // 6.2.3) and its grammar (appendix A).
        for url in [
            "HTTPS://Index.Crates.IO/",
            "sparse+https://index.crates.io./",
            "https://crates.io:",
        ] {
            assert!(crates_io(url), "{url}");
        }
        for url in [
            "https://user@crates.io",
            "https://crates.io:443",
            "https://crates.io/?a",
            "https://crates.io.example",
            "https://[2001:db8::1]/",
            "https://crates.io/%zz",
        ] {
            assert!(!crates_io(url), "{url}");
        }
    }

    #[test]
    fn a_crate_two_programs_are_built_from_is_one_subject_carried_by_both() {
        // Requirement: the scan holds every crate an image's programs are
        // built from to a feed, each crate at each version once, and says
        // what it cannot (roadmap M4.117). Technique: an example of each
        // form a crate is named in. Oracle: purl's specification of
        // `cargo` -- no namespace, crates.io's unless a `repository_url`
        // says another registry -- and the bill's nesting.
        let bill = own(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "application", "name": "atomos-init",
               "components": [
                 {"type": "library", "name": "libc", "purl": "pkg:cargo/libc@0.2.191"},
                 {"type": "library", "name": "smallvec", "purl": "pkg:cargo/smallvec@1.15.1"},
                 {"type": "library", "name": "own",
                  "purl": "pkg:cargo/own@1?repository_url=https://registry.example.invalid/"}]},
              {"type": "application", "name": "atomos-pools",
               "components": [
                 {"type": "library", "name": "libc", "purl": "pkg:cargo/libc@0.2.191"},
                 {"type": "library", "name": "smallvec", "purl": "pkg:cargo/smallvec@0.6.5"},
                 {"type": "library", "name": "spaced", "purl": "pkg:cargo/spaced/name@1"},
                 {"type": "library", "name": "unversioned", "purl": "pkg:cargo/unversioned"},
                 {"type": "library", "name": "index",
                  "purl": "pkg:cargo/index@2?repository_url=https://index.crates.io"},
                 {"type": "library", "name": "sparse",
                  "purl": "pkg:cargo/sparse@1?repository_url=sparse%2Bhttps://index.crates.io/"},
                 {"type": "library", "name": "git-index",
                  "purl": "pkg:cargo/git-index@1?repository_url=https://github.com/rust-lang/crates.io-index"},
                 {"type": "library", "name": "fork",
                  "purl": "pkg:cargo/fork@1.4.0?vcs_url=git%2Bhttps://example.invalid/fork"},
                 {"type": "library", "name": "path",
                  "purl": "pkg:cargo/path@1?download_url=file:///src/path"},
                 {"type": "library", "name": "plain",
                  "purl": "pkg:cargo/plain@1?repository_url=http://crates.io"}]},
              {"type": "library", "name": "loose", "purl": "pkg:cargo/loose@3"}
            ]}"#,
        )
        .expect("a bill");
        let found = subjects(&bill).expect("subjects");
        assert_eq!((found.release, found.subjects), (None, Vec::new()));
        let held: Vec<(&str, &str, Vec<&str>)> = found
            .crates
            .iter()
            .map(|held| {
                (
                    held.name.as_str(),
                    held.version.as_str(),
                    held.carried_by.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            held,
            [
                ("git-index", "1", vec!["atomos-pools"]),
                ("index", "2", vec!["atomos-pools"]),
                ("libc", "0.2.191", vec!["atomos-init", "atomos-pools"]),
                // A crate of no program: carried by none.
                ("loose", "3", vec![]),
                // Two versions, two crates.
                ("smallvec", "0.6.5", vec!["atomos-pools"]),
                ("smallvec", "1.15.1", vec!["atomos-init"]),
                ("sparse", "1", vec!["atomos-pools"]),
            ]
        );
        let elsewhere = |at: &str| {
            format!("a crate of `{at}`, for which a scan has no feed: OSV's crates are crates.io's")
        };
        let said: Vec<(&str, Reason, String)> = found
            .unassessed
            .iter()
            .map(|unassessed| {
                (
                    unassessed.component.as_str(),
                    unassessed.reason,
                    unassessed.why.clone(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "fork",
                    Reason::NoFeed,
                    elsewhere("git+https://example.invalid/fork")
                ),
                (
                    "own",
                    Reason::NoFeed,
                    elsewhere("https://registry.example.invalid/")
                ),
                ("path", Reason::NoFeed, elsewhere("file:///src/path")),
                ("plain", Reason::NoFeed, elsewhere("http://crates.io")),
                ("spaced", Reason::NoFeed, elsewhere("spaced")),
                (
                    "unversioned",
                    Reason::NoVersion,
                    "a crate named with no version, which no feed can be held to".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn a_program_atomos_laid_whose_crates_are_not_known_is_not_assessed() {
        // Requirement: what an image runs that no feed was held to is
        // reported, never passed over (decisions 0075 and 0162, roadmap
        // M4.102). Technique: one program whose bill says its crates are
        // not known, beside one whose crates are named and none. Oracle:
        // the bill's property, as the engine's bill of materials writes it.
        let bill = own(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "application", "name": "atomos-keyring",
               "properties": [{"name": "atomos:crates", "value": "unknown"}]},
              {"type": "application", "name": "atomos-ingress"},
              {"type": "application", "name": "atomos-other",
               "properties": [{"name": "atomos:crates", "value": "listed"}]}
            ]}"#,
        )
        .expect("a bill");
        let found = subjects(&bill).expect("subjects");
        assert_eq!(found.unassessed.len(), 1, "{:?}", found.unassessed);
        let unassessed = &found.unassessed[0];
        assert_eq!(
            (unassessed.component.as_str(), unassessed.reason),
            ("atomos-keyring", Reason::UnknownCrates)
        );
        assert!(
            unassessed.why.contains("no list of the crates"),
            "{}",
            unassessed.why
        );
    }

    #[test]
    fn a_go_module_or_a_package_of_no_feed_its_supplier_declares_is_said_not_assessed() {
        // Requirement: what a supplier's bill declares that no feed is held
        // to is said as not assessed, never passed over: a Go module --
        // whose replacements a supplier's bill does not name -- and a
        // package of an ecosystem the step has no feed for, beside a crate
        // taken (decision 0281, R7; roadmap M4.82, M4.105). Technique:
        // partition, one of each. Oracle: the package URLs' types, by hand.
        let bill = own(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "library", "name": "golang.org/x/sys", "version": "v0.47.0",
               "purl": "pkg:golang/golang.org/x/sys@v0.47.0"},
              {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"},
              {"type": "library", "name": "serde", "purl": "pkg:cargo/serde@1.0.200"}
            ]}"#,
        )
        .expect("a bill");
        let by = Declaration {
            subject: "/usr/local/bin/shop".to_owned(),
            document: "ab".repeat(32),
        };
        let said: Vec<Result<Option<String>, (String, Reason, String)>> = bill
            .components
            .iter()
            .map(|component| {
                declared(component, &by)
                    .map(|taken| taken.map(|taken| taken.name))
                    .map_err(|unassessed| (unassessed.component, unassessed.reason, unassessed.why))
            })
            .collect();
        assert_eq!(
            said,
            [
                Err((
                    "golang.org/x/sys".to_owned(),
                    Reason::NoFeed,
                    "a Go module its supplier declares: a scan holds OSV's records of Go to the \
                     modules atomos's own bill names alone, which names what each replaces \
                     (roadmap M4.82)"
                        .to_owned()
                )),
                Err((
                    "left-pad".to_owned(),
                    Reason::NoFeed,
                    "a package of `npm`, for which a scan has no feed yet (roadmap M4.82)"
                        .to_owned()
                )),
                Ok(Some("serde".to_owned())),
            ]
        );
    }

    #[test]
    fn every_source_package_is_a_subject_with_the_packages_built_from_and_carrying_it() {
        let packages: &[Package<'_>] = &[
            (
                "libssl3t64",
                "trixie",
                &[("source", "pkg:deb/debian/openssl@3.5.1-1?arch=source")],
            ),
            (
                "openssl",
                "trixie",
                &[("source", "pkg:deb/debian/openssl@3.5.1-1?arch=source")],
            ),
            (
                "linux-image-amd64",
                "trixie",
                &[
                    (
                        "source",
                        "pkg:deb/debian/linux-signed-amd64@6.12.57%2B1?arch=source",
                    ),
                    ("built-using", "pkg:deb/debian/linux@6.12.57-1?arch=source"),
                ],
            ),
            ("old", "trixie", &[]),
            (
                "unversioned",
                "",
                &[("source", "pkg:deb/debian/unversioned?arch=source")],
            ),
        ];
        let found = subjects(&bill_of(packages, &[])).expect("subjects");
        assert_eq!(
            found.release,
            Some(("trixie".to_owned(), "Debian:13".to_owned()))
        );
        let named: Vec<(&str, &str, Vec<&str>, Vec<&str>)> = found
            .subjects
            .iter()
            .map(|subject| {
                (
                    subject.name.as_str(),
                    subject.version.as_str(),
                    subject.binaries.iter().map(String::as_str).collect(),
                    subject.carried_by.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("linux", "6.12.57-1", vec![], vec!["linux-image-amd64"]),
                (
                    "linux-signed-amd64",
                    "6.12.57+1",
                    vec!["linux-image-amd64"],
                    vec![]
                ),
                ("openssl", "3.5.1-1", vec!["libssl3t64", "openssl"], vec![]),
            ]
        );
        assert!(
            found
                .subjects
                .iter()
                .all(|subject| subject.upstream.is_none())
        );
        let unassessed: Vec<(&str, &str)> = found
            .unassessed
            .iter()
            .map(|unassessed| (unassessed.component.as_str(), unassessed.why.as_str()))
            .collect();
        assert_eq!(
            found
                .unassessed
                .iter()
                .map(|unassessed| unassessed.reason)
                .collect::<Vec<_>>(),
            [
                super::Reason::NoFeed,
                super::Reason::NoSource,
                super::Reason::NoVersion
            ]
        );
        assert!(unassessed[0].0 == "a-module" && unassessed[0].1.contains("M4.82"));
        assert!(unassessed[1].0 == "old" && unassessed[1].1.contains("names no source"));
        assert!(unassessed[2].0 == "unversioned" && unassessed[2].1.contains("no version"));
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// D-20261231-2152's check 4, both C libraries in the watch: a bill of
    /// Debian's libc6 and of the line's glibc an image took holds both as
    /// glibc, Debian's at its version, the line's at its release in
    /// upstream's order; a recipe of the line of no upstream the scan knows,
    /// and one named with no version, are not assessed. The line's C
    /// library left out of the bill, or passed over by the scan, fails it.
    #[test]
    fn a_recipe_of_the_line_is_watched_as_debian_s_source_of_its_upstream() {
        let taken = |name: &str, version: Option<&str>| {
            let version = version.map_or_else(String::new, |version| format!("@{version}"));
            format!(
                "{{\"type\": \"library\", \"name\": \"{name}\", \
                 \"purl\": \"pkg:generic/atomos/{name}{version}\"}}"
            )
        };
        let source = &[("source", "pkg:deb/debian/glibc@2.41-12?arch=source")][..];
        let found = subjects(&bill_of(
            &[("libc6", "trixie", source)],
            &[
                taken("glibc", Some("2.41")),
                taken("k3s", Some("1.37.4+k3s1")),
                taken("unversioned", None),
            ],
        ))
        .expect("subjects");
        let named: Vec<(&str, &str, Option<&str>, Vec<&str>)> = (found.subjects.iter())
            .map(|subject| {
                (
                    subject.name.as_str(),
                    subject.version.as_str(),
                    subject.upstream.as_deref(),
                    subject.binaries.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("glibc", "2.41", Some("the GNU C Library"), vec!["glibc"]),
                ("glibc", "2.41-12", None, vec!["libc6"]),
            ]
        );
        let unassessed: Vec<(&str, super::Reason)> = (found.unassessed.iter())
            .map(|unassessed| (unassessed.component.as_str(), unassessed.reason))
            .filter(|(component, _)| *component != "a-module")
            .collect();
        assert_eq!(
            unassessed,
            [
                ("k3s", super::Reason::UnknownLine),
                ("unversioned", super::Reason::NoVersion),
            ]
        );
    }

    #[test]
    fn a_package_atomos_built_is_the_upstream_release_it_was_built_from_or_not_assessed() {
        let source = &[("source", "pkg:deb/debian/zfs-linux@2.3.2-2?arch=source")][..];
        let found = subjects(&bill_of(
            &[("zfsutils-linux", "trixie", source)],
            &[
                built("atomos-openzfs", Some(OPENZFS)),
                built("atomos-other", Some("https://example.org/other-1.0.tar.gz")),
                built("atomos-unsourced", None),
            ],
        ))
        .expect("subjects");
        // OpenZFS, which atomos built: Debian's zfs-linux at the release,
        // beside Debian's own zfs-linux, never one with it.
        let named: Vec<(&str, &str, Option<&str>, Vec<&str>)> = found
            .subjects
            .iter()
            .map(|subject| {
                (
                    subject.name.as_str(),
                    subject.version.as_str(),
                    subject.upstream.as_deref(),
                    subject.binaries.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("zfs-linux", "2.3.2-2", None, vec!["zfsutils-linux"]),
                (
                    "zfs-linux",
                    "2.4.5",
                    Some("OpenZFS"),
                    vec!["atomos-openzfs"]
                ),
            ]
        );
        // Built from a release of no upstream the scan knows, or from none
        // the bill names: not guessed at.
        let unassessed: Vec<(&str, super::Reason, &str)> = found
            .unassessed
            .iter()
            .map(|unassessed| {
                (
                    unassessed.component.as_str(),
                    unassessed.reason,
                    unassessed.why.as_str(),
                )
            })
            .collect();
        assert_eq!(unassessed.len(), 3, "{unassessed:?}");
        assert_eq!(
            unassessed[1],
            (
                "atomos-other",
                super::Reason::UnknownUpstream,
                "a package atomos built from https://example.org/other-1.0.tar.gz, a release \
                 of no upstream a scan knows the Debian source package of"
            ),
        );
        assert!(
            unassessed[2].0 == "atomos-unsourced"
                && unassessed[2].1 == super::Reason::NoSource
                && unassessed[2]
                    .2
                    .contains("names no release it was built from"),
            "{unassessed:?}"
        );
    }

    #[test]
    fn a_bill_of_an_unknown_release_or_of_two_is_refused() {
        let source = &[("source", "pkg:deb/debian/a@1?arch=source")][..];
        assert_eq!(
            subjects(&bill_of(&[("a", "bookworm", source)], &[])),
            Err(Error::Release("bookworm".to_owned()))
        );
        let two = subjects(&bill_of(
            &[("a", "trixie", source), ("b", "forky", source)],
            &[],
        ))
        .expect_err("two releases");
        assert_eq!(
            two,
            Error::Releases("trixie".to_owned(), "forky".to_owned())
        );
        assert!(two.to_string().contains("one image is of one"));
        // A package atomos built names the release its upstream is held to
        // too.
        assert_eq!(
            subjects(&bill_of(
                &[("a", "bookworm", source)],
                &[built("atomos-openzfs", Some(OPENZFS))]
            )),
            Err(Error::Releases("bookworm".to_owned(), "trixie".to_owned()))
        );
        assert!(
            Error::Release("x".to_owned())
                .to_string()
                .contains("decision 0044")
        );
        // No release said is not guessed; no package at all names none.
        let unsaid = subjects(&bill_of(&[("a", "", source)], &[])).expect_err("unsaid");
        assert_eq!(unsaid, Error::Unreleased);
        assert!(unsaid.to_string().contains("distro"));
        assert_eq!(subjects(&bill_of(&[], &[])).expect("nothing").release, None);
    }

    fn subject(name: &str, version: &str) -> Subject {
        Subject {
            name: name.to_owned(),
            version: version.to_owned(),
            upstream: None,
            binaries: [format!("{name}-bin")].into(),
            carried_by: BTreeSet::new(),
        }
    }

    const TRACKER: &str = r#"
      {"openssh": {
        "CVE-2024-6387": {"description": "regreSSHion", "scope": "remote", "releases": {
            "trixie": {"status": "resolved", "fixed_version": "1:9.7p1-7", "urgency": "high"}}},
        "CVE-2008-3844": {"releases": {
            "trixie": {"status": "open", "urgency": "unimportant", "nodsa_reason": "ignored"}}},
        "CVE-2023-1": {"releases": {
            "trixie": {"status": "resolved", "fixed_version": "0", "urgency": "low"}}},
        "CVE-2023-2": {"releases": {
            "trixie": {"status": "resolved", "fixed_version": "1:9.0p1-1", "urgency": "low"}}},
        "CVE-2023-3": {"releases": {
            "trixie": {"status": "undetermined"}}},
        "CVE-2023-4": {"releases": {
            "bookworm": {"status": "open"}}}
    }}"#;

    fn record(text: &str) -> osv::Record {
        osv::read(text.as_bytes()).expect("a record")
    }

    /// OSV's records of openssh beside the tracker's: each kind of what a
    /// record says, and of how it bears on what the tracker says.
    fn openssh_records() -> Vec<osv::Record> {
        vec![
            // The same as the tracker's: named beside it, with its advisory.
            record(
                r#"
                  {"id": "CVE-2024-6387", "modified": "2026-01-01T00:00:00Z",
                   "related": ["DSA-5724-1", "USN-6859-1"],
                    "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.7p1-7"}]}]}]}"#,
            ),
            // Assessed by the tracker as not there: the tracker's word stands.
            record(
                r#"
                  {"id": "CVE-2023-1", "modified": "2026-01-01T00:00:00Z",
                   "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}"#,
            ),
            // The tracker's own record under OSV's name, by its alias.
            record(
                r#"
                  {"id": "DEBIAN-CVE-2025-9", "modified": "2026-01-01T00:00:00Z",
                   "aliases": ["CVE-2025-9"], "summary": "new",
                    "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.9p1-1"}]}]},
                    {"package": {"ecosystem": "Debian:12", "name": "openssh"}, "versions": ["1:9.2p1-2"]}]}"#,
            ),
            // Unfixed, named by its details; one with no name of a CVE; and
            // one withdrawn.
            record(
                r#"
                  {"id": "CVE-2025-10", "modified": "2026-01-01T00:00:00Z",
                   "details": "open", "affected": [{"package":
                    {"ecosystem": "Debian:13", "name": "openssh"}, "versions": ["1:9.2p1-2"]}]}"#,
            ),
            record(
                r#"
                  {"id": "GHSA-1", "modified": "2026-01-01T00:00:00Z",
                   "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "versions": ["1:9.2p1-2"]}, {"package": {"ecosystem": "Debian:13", "name": "zlib"}}]}"#,
            ),
            record(
                r#"
                  {"id": "CVE-2025-11", "modified": "2026-01-01T00:00:00Z",
                   "withdrawn": "2025-01-01T00:00:00Z", "affected": [{"package":
                    {"ecosystem": "Debian:13", "name": "openssh"}, "versions": ["1:9.2p1-2"]}]}"#,
            ),
            // Fixed below the version held.
            record(
                r#"
                  {"id": "CVE-2020-1", "modified": "2026-01-01T00:00:00Z",
                   "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:8.0p1-1"}]}]}]}"#,
            ),
            // Debian's advisory and OSV's record of the tracker's, as OSV's
            // archive of Debian 13 holds them: the CVE each is about is its
            // `upstream`, and each is the tracker's finding, not one more.
            record(
                r#"
                  {"id": "DSA-5724-1", "modified": "2026-01-01T00:00:00Z",
                   "upstream": ["CVE-2024-6387", "DEBIAN-CVE-2024-6387"],
                    "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.7p1-7"}]}]}]}"#,
            ),
            record(
                r#"
                  {"id": "DEBIAN-CVE-2024-6387", "modified": "2026-01-01T00:00:00Z",
                   "upstream": ["CVE-2024-6387"],
                    "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.7p1-7"}]}]}]}"#,
            ),
            // An advisory of two CVEs: one the tracker resolved, one it does
            // not know -- found under its CVE, the advisory its other name.
            record(
                r#"
                  {"id": "DSA-9999-1", "modified": "2026-01-01T00:00:00Z",
                   "upstream": ["CVE-2023-2", "CVE-2025-12"], "summary": "two",
                    "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.9p1-1"}]}]}]}"#,
            ),
            // OSV saying the version held is not affected by what the
            // tracker holds open: the tracker stands, and OSV is no source of
            // it.
            record(
                r#"
                  {"id": "CVE-2008-3844", "modified": "2026-01-01T00:00:00Z",
                   "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssh"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.0p1-1"}]}]}]}"#,
            ),
        ]
    }

    #[test]
    fn the_tracker_decides_what_affects_a_package_and_osv_adds_what_it_does_not_assess() {
        let tracker =
            tracker::read(TRACKER.as_bytes(), &["openssh".to_owned()].into()).expect("the tracker");
        let records = openssh_records();
        let found = affected(
            &[subject("openssh", "1:9.2p1-2"), subject("zlib", "1:1.3")],
            ("trixie", "Debian:13"),
            &tracker,
            &records,
        );
        let said: Vec<String> = found
            .iter()
            .map(|found| {
                let sources: Vec<&str> = found.sources.iter().map(String::as_str).collect();
                format!(
                    "{} {} {} {} {}",
                    found.id,
                    found.status.word(),
                    found.fixed.as_deref().unwrap_or("-"),
                    found.rating.word(),
                    sources.join(",")
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                "CVE-2008-3844 unfixed - negligible debian-security-tracker",
                "CVE-2023-3 undetermined - unknown debian-security-tracker",
                "CVE-2024-6387 fixable 1:9.7p1-7 high debian-security-tracker,osv-debian-13",
                "CVE-2025-10 unfixed - unknown osv-debian-13",
                "CVE-2025-12 fixable 1:9.9p1-1 unknown osv-debian-13",
                "CVE-2025-9 fixable 1:9.9p1-1 unknown osv-debian-13",
                "GHSA-1 unfixed - unknown osv-debian-13",
            ]
        );
        assert_eq!(
            found[2].aliases.iter().collect::<Vec<_>>(),
            ["DEBIAN-CVE-2024-6387", "DSA-5724-1"]
        );
        assert_eq!(found[4].aliases.iter().collect::<Vec<_>>(), ["DSA-9999-1"]);
        assert_eq!(found[4].description, "two");
        assert_eq!(found[2].description, "regreSSHion");
        assert_eq!(
            found[2].package.binaries.iter().collect::<Vec<_>>(),
            ["openssh-bin"]
        );
        assert_eq!(
            found[0]
                .debian
                .as_ref()
                .and_then(|debian| debian.no_advisory.as_deref()),
            Some("ignored")
        );
        assert_eq!(found[3].description, "open");
        assert_eq!(found[5].description, "new");
        assert_eq!(
            found[5].aliases.iter().collect::<Vec<_>>(),
            ["DEBIAN-CVE-2025-9"]
        );
        assert_eq!(found[6].description, "");
    }

    #[test]
    fn an_upstream_release_atomos_built_is_held_to_debian_s_versions_of_its_source_package() {
        const ZFS: &str = r#"
          {"zfs-linux": {
            "CVE-2026-1": {"releases": {
                "trixie": {"status": "resolved", "fixed_version": "2.4.6-1", "urgency": "high"}}},
            "CVE-2026-2": {"releases": {
                "trixie": {"status": "resolved", "fixed_version": "2.4.5-2", "urgency": "medium"}}},
            "CVE-2026-3": {"releases": {
                "trixie": {"status": "resolved", "fixed_version": "2.4.5-1", "urgency": "low"}}},
            "CVE-2026-4": {"releases": {
                "trixie": {"status": "resolved", "fixed_version": "2.3.2-2+deb13u1", "urgency": "low"}}},
            "CVE-2026-5": {"releases": {"trixie": {"status": "open", "urgency": "low"}}}
        }}"#;
        let tracker =
            tracker::read(ZFS.as_bytes(), &["zfs-linux".to_owned()].into()).expect("the tracker");
        // OSV's alone: fixed in a later release, by a later patch of
        // Debian's to it, or brought in by a patch of Debian's the release
        // never had.
        let zfs = |id: &str, events: &str, versions: &str| {
            record(&format!(
                concat!(
                    "{{\"id\": \"{}\", \"modified\": \"2026-01-01T00:00:00Z\", ",
                    "\"affected\": [{{\"package\": ",
                    "{{\"ecosystem\": \"Debian:13\", \"name\": \"zfs-linux\"}}, ",
                    "\"ranges\": [{{\"type\": \"ECOSYSTEM\", \"events\": {}}}], ",
                    "\"versions\": {}}}]}}"
                ),
                id, events, versions
            ))
        };
        let records = vec![
            zfs(
                "CVE-2026-6",
                "[{\"introduced\": \"0\"}, {\"fixed\": \"1:2.4.7-1\"}]",
                "[]",
            ),
            zfs(
                "CVE-2026-7",
                "[{\"introduced\": \"0\"}, {\"fixed\": \"2.4.5-3\"}]",
                "[]",
            ),
            zfs(
                "CVE-2026-8",
                "[{\"introduced\": \"2.4.5-3\"}]",
                "[\"2.4.5-4\"]",
            ),
        ];
        let upstream = Subject {
            upstream: Some("OpenZFS".to_owned()),
            binaries: ["atomos-openzfs".to_owned()].into(),
            ..subject("zfs-linux", "2.4.5")
        };
        // Debian's own zfs-linux, at the version the update fixed: none of
        // the upstream release's findings is its.
        let debian = subject("zfs-linux", "2.3.2-2+deb13u1");
        let found = affected(
            &[upstream, debian],
            ("trixie", "Debian:13"),
            &tracker,
            &records,
        );
        let said: Vec<String> = found
            .iter()
            .map(|found| {
                format!(
                    "{} {} {}@{} {} {}",
                    found.id,
                    found.package.upstream.as_deref().unwrap_or("Debian"),
                    found.package.name,
                    found.package.version,
                    found.status.word(),
                    found.fixed.as_deref().unwrap_or("-"),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                // Fixed in a later release: fixable at that release.
                "CVE-2026-1 Debian zfs-linux@2.3.2-2+deb13u1 fixable 2.4.6-1",
                "CVE-2026-1 OpenZFS zfs-linux@2.4.5 fixable 2.4.6",
                // Fixed by Debian's own patch to the release: no release of
                // upstream's is known to carry it.
                "CVE-2026-2 Debian zfs-linux@2.3.2-2+deb13u1 fixable 2.4.5-2",
                "CVE-2026-2 OpenZFS zfs-linux@2.4.5 unfixed -",
                "CVE-2026-3 Debian zfs-linux@2.3.2-2+deb13u1 fixable 2.4.5-1",
                "CVE-2026-5 Debian zfs-linux@2.3.2-2+deb13u1 unfixed -",
                "CVE-2026-5 OpenZFS zfs-linux@2.4.5 unfixed -",
                "CVE-2026-6 Debian zfs-linux@2.3.2-2+deb13u1 fixable 1:2.4.7-1",
                "CVE-2026-6 OpenZFS zfs-linux@2.4.5 fixable 2.4.7",
                "CVE-2026-7 Debian zfs-linux@2.3.2-2+deb13u1 fixable 2.4.5-3",
                "CVE-2026-7 OpenZFS zfs-linux@2.4.5 unfixed -",
            ]
        );
        assert_eq!(
            found[1].package.binaries.iter().collect::<Vec<_>>(),
            ["atomos-openzfs"]
        );
    }

    #[test]
    fn the_years_wanted_are_those_of_the_cves_found_and_nothing_else() {
        let tracker =
            tracker::read(TRACKER.as_bytes(), &["openssh".to_owned()].into()).expect("the tracker");
        let one = affected(
            &[subject("openssh", "1:9.2p1-2")],
            ("trixie", "Debian:13"),
            &tracker,
            &[],
        )
        .remove(0);
        let named = |id: &str| {
            let mut named = one.clone();
            named.id = id.to_owned();
            named
        };
        let found = [
            "CVE-2024-6387",
            "CVE-1999-0001",
            "GHSA-1",
            "CVE-2024",
            "CVE-year-1",
        ]
        .map(named);
        assert_eq!(
            years(&found).into_iter().collect::<Vec<_>>(),
            [2002, 2024],
            "a CVE of 1999 in NVD's first feed, of 2002"
        );
    }

    #[test]
    fn the_rest_of_the_feeds_say_what_each_finding_means_and_order_them() {
        let tracker =
            tracker::read(TRACKER.as_bytes(), &["openssh".to_owned()].into()).expect("the tracker");
        let mut found = affected(
            &[subject("openssh", "1:9.2p1-2")],
            ("trixie", "Debian:13"),
            &tracker,
            &[],
        );
        assert_eq!(
            years(&found).into_iter().collect::<Vec<_>>(),
            [2008, 2023, 2024]
        );
        let assessments: BTreeMap<String, Vec<Assessment>> = [(
            "CVE-2023-3".to_owned(),
            vec![Assessment {
                version: "3.1".to_owned(),
                vector: "CVSS:3.1/x".to_owned(),
                score: 98,
                source: "nvd.nist.gov".to_owned(),
                primary: true,
            }],
        )]
        .into();
        let catalogue = Catalogue {
            version: "1".to_owned(),
            released: std::time::UNIX_EPOCH,
            entries: [(
                "CVE-2024-6387".to_owned(),
                Exploited {
                    added: "2024-07-01".to_owned(),
                    due: None,
                    ransomware: false,
                },
            )]
            .into(),
        };
        let likely = |probability| Likelihood {
            probability,
            percentile: 1,
        };
        let scores = Scores {
            model: "v".to_owned(),
            scored: std::time::SystemTime::UNIX_EPOCH,
            scores: [
                ("CVE-2008-3844".to_owned(), likely(5)),
                ("CVE-2024-6387".to_owned(), likely(90_000)),
            ]
            .into(),
        };
        enrich(&mut found, &assessments, &catalogue, &scores);
        let order: Vec<(&str, Rating)> = found
            .iter()
            .map(|found| (found.id.as_str(), found.rating))
            .collect();
        assert_eq!(
            order,
            [
                ("CVE-2023-3", Rating::Critical),
                ("CVE-2024-6387", Rating::High),
                ("CVE-2008-3844", Rating::Negligible),
            ]
        );
        // A CVSS score of 9.8, and high but listed in KEV: both urgent.
        assert!(found[0].urgent() && found[1].urgent() && !found[2].urgent());
        assert_eq!(found[1].epss, Some(likely(90_000)));
        assert!(found[2].exploited.is_none() && found[0].epss.is_none());
        // Of one severity: exploited first, then the more likely, then by name.
        let mut tied = found.clone();
        for vulnerability in &mut tied {
            vulnerability.cvss = None;
            vulnerability.debian = None;
        }
        tied.push(tied[2].clone());
        tied[3].package.version = "0".to_owned();
        enrich(&mut tied, &BTreeMap::new(), &catalogue, &scores);
        assert_eq!(
            tied.iter()
                .map(|found| (found.id.as_str(), found.package.version.as_str()))
                .collect::<Vec<_>>(),
            [
                ("CVE-2024-6387", "1:9.2p1-2"),
                ("CVE-2008-3844", "0"),
                ("CVE-2008-3844", "1:9.2p1-2"),
                ("CVE-2023-3", "1:9.2p1-2"),
            ]
        );
    }

    /// The records of OSV's archive of `crates.io` the fixtures hold, as
    /// the archive of 2026-12-22 held them, in the archive's order.
    fn crate_records() -> Vec<osv::Record> {
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/feeds/osv-crates");
        let mut names: Vec<std::path::PathBuf> = std::fs::read_dir(directory)
            .expect("the records")
            .map(|entry| entry.expect("a record").path())
            .collect();
        names.sort();
        names
            .iter()
            .map(|path| osv::read(&std::fs::read(path).expect("a record")).expect("a record"))
            .collect()
    }

    /// `name` at `version`, built into the program `atomos-init`.
    fn held(name: &str, version: &str) -> Crate {
        Crate {
            name: name.to_owned(),
            version: version.to_owned(),
            carried_by: BTreeSet::from(["atomos-init".to_owned()]),
            declared_by: BTreeSet::new(),
        }
    }

    /// Crates at versions within each kind of advisory of the fixtures'
    /// records, at their edges and past them.
    fn each_kind_of_advisory() -> Vec<Crate> {
        vec![
            // RUSTSEC-2021-0003 = GHSA-43w2-9j62-hq99 = CVE-2021-25900:
            // 0.6.3 to 0.6.14 and 1.0.0 to 1.6.1; GitHub's vector scores 9.8.
            held("smallvec", "0.6.2"),
            held("smallvec", "0.6.5"),
            held("smallvec", "0.6.14"),
            held("smallvec", "1.4.0"),
            held("smallvec", "1.6.1"),
            // RUSTSEC-2022-0042 = GHSA-7pwq-f4pq-78gm = MAL-2022-1: every
            // version from RustSec's 0.0.0-0 on.
            held("rustdecimal", "1.23.1"),
            // RUSTSEC-2024-0393 = GHSA-rm66-9gh4-4gp8, no CVE: fixed 0.4.0.
            held("cggmp21", "0.3.0"),
            held("cggmp21", "0.4.0"),
            // RUSTSEC-2020-0053, withdrawn.
            held("dirs", "1.0.5"),
            // RUSTSEC-2022-0039 and -2020-0144: unmaintained, no
            // vulnerability.
            held("odbc", "0.17.0"),
            held("lzw", "0.10.0"),
            // RUSTSEC-2021-0065 = GHSA-hc92-9h3m-c39j = CVE-2021-38187:
            // unmaintained, as RustSec holds it, whatever GitHub's mirror,
            // critical by a vector of 9.8, says.
            held("anymap", "0.12.1"),
            // RUSTSEC-2025-0029: unsound, every version.
            held("totally-safe", "0.1.0"),
            // RUSTSEC-2025-0131, unsound, every version; GitHub's
            // GHSA-pq5v-rwp8-p7gm of the same up to 4.0.0.
            held("rtvm-interpreter", "4.0.0"),
            held("rtvm-interpreter", "4.0.1"),
            // GHSA-gq4p-4hxv-5rg9 = CVE-2022-34529: up to 0.5.0, of PyPI's
            // pywasm3 too.
            held("wasm3", "0.5.0"),
            held("wasm3", "0.5.1"),
            // GHSA-84x2-2qv6-qg56, GitHub's alone: critical by its word, of
            // no vector; fixed 0.34.0.
            held("ckb", "0.33.0"),
            held("ckb", "0.34.0"),
            // RUSTSEC-2022-0051 = GHSA-9q5j-jm53-v7vr, no CVE: GitHub's
            // vector scores 9.8; fixed 1.9.4.
            held("lz4-sys", "1.9.3"),
            held("lz4-sys", "1.9.4"),
            // A name of Debian's, of no record of crates.io.
            held("openssh", "1.0.0"),
        ]
    }

    #[test]
    fn a_crate_is_found_vulnerable_as_rustsec_github_and_openssf_say_once_each() {
        // Requirement: the crates of an image are held to OSV's records of
        // crates.io, every vulnerability one finding, a withdrawn record
        // none (roadmap M4.117, decision 0287). Technique: real
        // advisories, each crate at a version within a range, at its edges
        // and past it; smallvec 0.6.5 and 1.4.0 were yanked from
        // crates.io, which no record says. Oracle: each record's ranges as
        // OSV's specification evaluates them, read by hand; each vector's
        // score as the reference gives it (`data/cvss/scored.tsv`).
        let found = crates(&each_kind_of_advisory(), &crate_records()).vulnerabilities;
        let said: Vec<String> = found
            .iter()
            .map(|vulnerability| {
                format!(
                    "{} {} {} {} {} {}",
                    vulnerability.id,
                    vulnerability.package.name,
                    vulnerability.package.version,
                    vulnerability.rating.word(),
                    vulnerability.status.word(),
                    vulnerability.fixed.as_deref().unwrap_or("-"),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                "CVE-2021-25900 smallvec 0.6.5 critical fixable 0.6.14",
                "CVE-2021-25900 smallvec 1.4.0 critical fixable 1.6.1",
                "CVE-2022-34529 wasm3 0.5.0 medium unfixed -",
                "GHSA-84x2-2qv6-qg56 ckb 0.33.0 critical fixable 0.34.0",
                "RUSTSEC-2022-0042 rustdecimal 1.23.1 critical unfixed -",
                "RUSTSEC-2022-0051 lz4-sys 1.9.3 critical fixable 1.9.4",
                "RUSTSEC-2024-0393 cggmp21 0.3.0 low fixable 0.4.0",
                "RUSTSEC-2025-0029 totally-safe 0.1.0 unknown unfixed -",
                "RUSTSEC-2025-0131 rtvm-interpreter 4.0.0 low unfixed -",
                "RUSTSEC-2025-0131 rtvm-interpreter 4.0.1 low unfixed -",
            ]
        );
        let named = |at: usize| {
            found[at]
                .aliases
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        };
        assert_eq!(named(0), ["GHSA-43w2-9j62-hq99", "RUSTSEC-2021-0003"]);
        assert_eq!(named(2), ["GHSA-gq4p-4hxv-5rg9"], "PyPI's own name is none");
        assert_eq!(named(3), Vec::<&str>::new());
        assert_eq!(named(4), ["GHSA-7pwq-f4pq-78gm", "MAL-2022-1"]);
        assert_eq!(named(5), ["GHSA-9q5j-jm53-v7vr"]);
        assert_eq!(named(6), ["GHSA-rm66-9gh4-4gp8"]);
        assert_eq!(named(7), Vec::<&str>::new());
        assert_eq!(named(8), ["GHSA-pq5v-rwp8-p7gm"]);
        assert_eq!(
            named(9),
            ["GHSA-pq5v-rwp8-p7gm"],
            "the names of RustSec's record, which alone says 4.0.1 is affected"
        );
        for vulnerability in &found {
            assert_eq!(vulnerability.package.ecosystem, "crates.io");
            assert_eq!(
                vulnerability.package.carried_by,
                BTreeSet::from(["atomos-init".to_owned()])
            );
            assert_eq!(
                vulnerability.sources,
                BTreeSet::from(["osv-crates.io".to_owned()])
            );
            assert_eq!(vulnerability.debian, None);
        }
        assert_eq!(
            found[0].description,
            "Buffer overflow in SmallVec::insert_many"
        );
        assert_eq!(found[6].status, Status::Fixable);
    }

    #[test]
    fn a_crate_s_finding_says_what_its_advisories_say_and_blocks_by_a_score_or_as_malicious() {
        // Requirement: GitHub's vector rates a finding as CVSS does, its
        // word alone ranks one and holds nothing back, malicious code is
        // critical (decision 0287, the coordinator's rule of 2026-12-22).
        // Technique: real advisories of each kind, as above. Oracle: each
        // vector's score as the reference gives it (`data/cvss/scored.tsv`),
        // and the rule.
        let found = crates(&each_kind_of_advisory(), &crate_records()).vulnerabilities;
        let advisory = |at: usize| found[at].advisory.clone().expect("advised");
        let scored = |at: usize| {
            advisory(at)
                .cvss
                .map(|cvss| (cvss.version, cvss.score, cvss.source))
        };
        let rated = |at: usize| {
            let advisory = advisory(at);
            (advisory.rating, advisory.malicious, advisory.unsound)
        };
        assert_eq!(
            scored(0),
            Some(("3.1".to_owned(), 98, "GHSA-43w2-9j62-hq99".to_owned()))
        );
        assert_eq!(rated(0), (Some(Rating::Critical), false, false));
        assert_eq!(scored(2).map(|(_, score, _)| score), Some(55));
        assert_eq!(scored(3), None, "GitHub's word alone");
        assert_eq!(rated(3), (Some(Rating::Critical), false, false));
        assert_eq!(
            rated(4),
            (Some(Rating::High), true, false),
            "malicious, whatever GitHub rates it: critical"
        );
        assert_eq!(
            scored(5),
            Some(("3.1".to_owned(), 98, "GHSA-9q5j-jm53-v7vr".to_owned()))
        );
        assert_eq!(
            scored(6),
            Some(("4.0".to_owned(), 27, "GHSA-rm66-9gh4-4gp8".to_owned()))
        );
        assert_eq!(rated(7), (None, false, true));
        assert_eq!(rated(8), (Some(Rating::Low), false, true));
        assert_eq!(
            rated(9),
            (Some(Rating::Low), false, true),
            "GitHub's rating of the vulnerability, whichever versions its record covers"
        );
        let urgent: Vec<&str> = found
            .iter()
            .filter(|vulnerability| vulnerability.urgent())
            .map(|vulnerability| vulnerability.package.name.as_str())
            .collect();
        assert_eq!(
            urgent,
            ["smallvec", "smallvec", "rustdecimal", "lz4-sys"],
            "a score of 9.0 or more, or malicious; ckb, by GitHub's word alone, not"
        );
    }

    #[test]
    fn an_advisory_of_no_vulnerability_is_said_as_one_with_a_mirror_s_rating_and_holds_nothing() {
        // Requirement: RustSec's informational advisories -- a crate
        // unmaintained, a notice -- and GitHub's mirrors of them are said,
        // never suppressed, as advisories of maintenance; they hold
        // nothing back, whatever rating a mirror gives (decision 0287, the
        // coordinator's rule of 2026-12-22). Technique: real advisories,
        // one of them mirrored by GitHub with a vector of 9.8. Oracle: the
        // records, read by hand.
        let found = crates(&each_kind_of_advisory(), &crate_records());
        let said: Vec<String> = found
            .maintenance
            .iter()
            .map(|advised| {
                format!(
                    "{} {} {} {} {} {}",
                    advised.id,
                    advised.package.name,
                    advised.package.version,
                    advised.informational,
                    advised.rating.map_or("-", Rating::word),
                    advised.status.word(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                "CVE-2021-38187 anymap 0.12.1 unmaintained critical unfixed",
                "RUSTSEC-2020-0144 lzw 0.10.0 unmaintained - fixable",
                "RUSTSEC-2022-0039 odbc 0.17.0 unmaintained - unfixed",
            ]
        );
        assert_eq!(
            found.maintenance[1].fixed.as_deref(),
            Some("0.10.1-0"),
            "RustSec's way of writing every version from 0.10.1 on"
        );
        assert_eq!(
            found.maintenance[0].aliases,
            BTreeSet::from([
                "GHSA-hc92-9h3m-c39j".to_owned(),
                "RUSTSEC-2021-0065".to_owned()
            ])
        );
        assert!(
            found
                .vulnerabilities
                .iter()
                .all(|vulnerability| !["anymap", "lzw", "odbc"]
                    .contains(&vulnerability.package.name.as_str())),
            "no vulnerability"
        );
    }

    #[test]
    fn malicious_code_or_an_unsound_crate_is_a_vulnerability_whatever_kind_another_record_names() {
        // Requirement: malicious code holds an image back and an unsound
        // crate is a vulnerability, whatever informational kind another
        // record of the same names (decision 0287). Technique: records of
        // one vulnerability, an informational one beside a malicious and
        // an unsound one. Oracle: the rule.
        let of = |id: &str, aliases: &[&str], specific: atomos_json::Value| {
            record(
                &atomos_json::json!({
                    "id": id, "modified": "2026-12-20T00:00:00Z", "aliases": aliases,
                    "affected": [{"package": {"ecosystem": "crates.io", "name": "c"},
                                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}]}],
                                  "database_specific": specific}]
                })
                .to_string(),
            )
        };
        let records = [
            of(
                "RUSTSEC-2026-8",
                &["MAL-2026-8"],
                atomos_json::json!({"informational": "notice"}),
            ),
            of("MAL-2026-8", &["RUSTSEC-2026-8"], atomos_json::json!({})),
            of(
                "RUSTSEC-2026-9",
                &["GHSA-hhhh"],
                atomos_json::json!({"informational": "unmaintained"}),
            ),
            of(
                "GHSA-hhhh",
                &["RUSTSEC-2026-9"],
                atomos_json::json!({"informational": "unsound"}),
            ),
        ];
        let found = crates(&[held("c", "1.0.0")], &records);
        assert_eq!(found.maintenance, []);
        let said: Vec<(&str, Rating, bool)> = found
            .vulnerabilities
            .iter()
            .map(|vulnerability| {
                (
                    vulnerability.id.as_str(),
                    vulnerability.rating,
                    vulnerability.urgent(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("RUSTSEC-2026-8", Rating::Critical, true),
                ("RUSTSEC-2026-9", Rating::Unknown, false),
            ]
        );
    }

    #[test]
    fn records_of_one_vulnerability_are_one_finding_by_its_cve_its_rustsec_or_its_own_name() {
        // Requirement: a vulnerability is one finding however many records
        // name it (decision 0075), across RustSec's, GitHub's and OSV's
        // own. Technique: records linked as OSV's aliases link them, one
        // step and two apart, and records linked by nothing. Oracle: OSV's
        // schema -- an alias is the same vulnerability, a related record
        // not.
        let advisory =
            |id: &str, aliases: &[&str], related: &[&str], fixed: &str| {
                record(&atomos_json::json!({
                "id": id, "modified": "2026-12-20T00:00:00Z",
                "aliases": aliases, "related": related,
                "affected": [{"package": {"ecosystem": "crates.io", "name": "c"},
                              "ranges": [{"type": "SEMVER",
                                          "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]
            }).to_string())
            };
        // A record of every version of `c`, of RustSec's kind `kind` where
        // one is given.
        let unfixed = |id: &str, aliases: &[&str], kind: Option<&str>| {
            record(&atomos_json::json!({
                "id": id, "modified": "2026-12-20T00:00:00Z", "aliases": aliases,
                "affected": [{"package": {"ecosystem": "crates.io", "name": "c"},
                              "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}]}],
                              "database_specific": {"informational": kind}}]
            }).to_string())
        };
        let records = [
            // RustSec's of no CVE, the same as GitHub's, whose record the
            // same as a third's names the CVE: two steps apart.
            advisory("RUSTSEC-2026-1", &["GHSA-aaaa"], &[], "1.2.0"),
            advisory("GHSA-aaaa", &["RUSTSEC-2026-1"], &[], "1.3.0"),
            advisory("GHSA-bbbb", &["GHSA-aaaa", "CVE-2026-10"], &[], "1.2.5"),
            // GitHub's alone, of no other name; and one related to it,
            // which is not the same.
            advisory("GHSA-cccc", &[], &["RUSTSEC-2026-2"], "2.0.0"),
            advisory("RUSTSEC-2026-2", &[], &["GHSA-cccc"], "2.0.0"),
            // An identifier of no database a scan prefers, alone.
            advisory("OSV-2026-3", &[], &[], "2.0.0"),
            // One record of the same fixes it, the other says no version
            // does, in either order: no version does.
            advisory("GHSA-dddd", &["RUSTSEC-2026-4"], &[], "2.0.0"),
            unfixed("RUSTSEC-2026-4", &["GHSA-dddd"], None),
            unfixed("RUSTSEC-2026-5", &["GHSA-eeee"], None),
            advisory("GHSA-eeee", &["RUSTSEC-2026-5"], &[], "2.0.0"),
            // RustSec holds it a notice; GitHub's record of the same, as
            // GitHub mirrors one, says nothing of that: no vulnerability.
            unfixed("RUSTSEC-2026-6", &["GHSA-ffff"], Some("notice")),
            advisory("GHSA-ffff", &["RUSTSEC-2026-6"], &[], "2.0.0"),
            // RustSec holds the crate unmaintained; GitHub's mirror rates it
            // high: no vulnerability, the rating said beside it.
            unfixed("RUSTSEC-2026-7", &["GHSA-gggg"], Some("unmaintained")),
            record(
                &atomos_json::json!({
                    "id": "GHSA-gggg", "modified": "2026-12-20T00:00:00Z",
                    "aliases": ["RUSTSEC-2026-7"],
                    "affected": [{"package": {"ecosystem": "crates.io", "name": "c"},
                                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
                    "database_specific": {"severity": "HIGH"}
                })
                .to_string(),
            ),
        ];
        let found = crates(&[held("c", "1.0.0")], &records);
        let named: Vec<(&str, Vec<&str>, Option<&str>)> = found
            .vulnerabilities
            .iter()
            .map(|vulnerability| {
                (
                    vulnerability.id.as_str(),
                    vulnerability.aliases.iter().map(String::as_str).collect(),
                    vulnerability.fixed.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                (
                    "CVE-2026-10",
                    vec!["GHSA-aaaa", "GHSA-bbbb", "RUSTSEC-2026-1"],
                    Some("1.3.0")
                ),
                ("GHSA-cccc", vec![], Some("2.0.0")),
                ("OSV-2026-3", vec![], Some("2.0.0")),
                ("RUSTSEC-2026-2", vec![], Some("2.0.0")),
                ("RUSTSEC-2026-4", vec!["GHSA-dddd"], None),
                ("RUSTSEC-2026-5", vec!["GHSA-eeee"], None),
            ],
            "fixed at the highest version a record of it says"
        );
        let advised: Vec<(&str, &str, Option<Rating>)> = found
            .maintenance
            .iter()
            .map(|advised| {
                (
                    advised.id.as_str(),
                    advised.informational.as_str(),
                    advised.rating,
                )
            })
            .collect();
        assert_eq!(
            advised,
            [
                ("RUSTSEC-2026-6", "notice", None),
                ("RUSTSEC-2026-7", "unmaintained", Some(Rating::High)),
            ]
        );
    }

    /// A record of OSV's of `Go`, `id`, of the module `name` in the range
    /// `events`, the same as `aliases`.
    fn go_record(
        id: &str,
        aliases: &[&str],
        name: &str,
        events: &atomos_json::Value,
    ) -> osv::Record {
        record(
            &atomos_json::json!({
                "id": id, "modified": "2026-12-20T00:00:00Z", "aliases": aliases,
                "summary": format!("{id} of {name}"),
                "affected": [{"package": {"ecosystem": "Go", "name": name},
                              "ranges": [{"type": "SEMVER", "events": events}]}]
            })
            .to_string(),
        )
    }

    /// Each finding of `found` as a line: its name, its module, the version
    /// linked, the fork, its status and the version that fixes it.
    fn go_found(found: &[crate::finding::Vulnerability]) -> Vec<String> {
        found
            .iter()
            .map(|vulnerability| {
                let package = &vulnerability.package;
                format!(
                    "{} {} {} {} {} {}",
                    vulnerability.id,
                    package.name,
                    package.version,
                    package.fork.as_deref().unwrap_or("-"),
                    vulnerability.status.word(),
                    vulnerability.fixed.as_deref().unwrap_or("-"),
                )
            })
            .collect()
    }

    #[test]
    fn a_fork_is_held_to_its_upstream_s_records_at_the_release_it_carries() {
        // Requirement: the advisory step holds a Go module, a fork through
        // its named table, to OSV's Go records in SemVer order (roadmap
        // M4.82): k3s's containerd `v2.3.8-k3s1` carries containerd's
        // 2.3.8 -- affected by what 2.3.9 fixes, not by what 2.3.8 fixes.
        // Technique: boundary values of the fix, at the release carried and
        // one past it, end to end from the bill; and the breaker: the same
        // record held to the fork's own version in SemVer's order alone,
        // which calls it affected, `-k3s1` being a pre-release of 2.3.8.
        // Oracle: OSV's evaluation of a range, by hand, and SemVer 2.0.0's
        // paragraph 11.
        let held = subjects(&crate::golang::tests::k3s())
            .expect("subjects")
            .modules;
        let from_2_0 =
            |fixed: &str| atomos_json::json!([{"introduced": "2.0.0"}, {"fixed": fixed}]);
        let containerd = "github.com/containerd/containerd/v2";
        let records = [
            go_record(
                "GO-2026-9001",
                &["CVE-2026-9001"],
                containerd,
                &from_2_0("2.3.9"),
            ),
            go_record("GO-2026-9002", &[], containerd, &from_2_0("2.3.8")),
            // The fork's own path, which no record of OSV's names: never
            // the fork's records, nor the upstream's under its name.
            go_record(
                "GO-2026-9005",
                &[],
                "github.com/k3s-io/containerd/v2",
                &atomos_json::json!([{"introduced": "0"}]),
            ),
            // The standard library: a release of Go's.
            go_record(
                "GO-2026-9003",
                &["GHSA-9003-go00-std0"],
                "stdlib",
                &atomos_json::json!([{"introduced": "1.26.0-0"}, {"fixed": "1.26.13"}]),
            ),
            go_record(
                "GO-2026-9006",
                &[],
                "stdlib",
                &atomos_json::json!([{"introduced": "0"}, {"fixed": "1.26.12"}]),
            ),
            // A staging module, at the module's own version.
            go_record(
                "GO-2026-9004",
                &[],
                "k8s.io/api",
                &atomos_json::json!([{"introduced": "0"}, {"fixed": "0.37.5"}]),
            ),
            // A module held at the version linked, a replacement's: past
            // the fix of what the version required has.
            go_record(
                "GO-2026-9007",
                &[],
                "github.com/cilium/ebpf",
                &atomos_json::json!([{"introduced": "0.17.0"}, {"fixed": "0.17.4"}]),
            ),
        ];
        let found = modules(&held, &records);
        assert_eq!(
            go_found(&found),
            [
                "CVE-2026-9001 github.com/containerd/containerd/v2 v2.3.8-k3s1 \
                 github.com/k3s-io/containerd/v2 fixable 2.3.9",
                "GO-2026-9003 stdlib go1.26.12 - fixable 1.26.13",
                "GO-2026-9004 k8s.io/api v1.37.4-k3s1 \
                 github.com/k3s-io/kubernetes/staging/src/k8s.io/api fixable 0.37.5",
            ],
            "fixed at 2.3.8, the release the fork carries: not affected"
        );
        for vulnerability in &found {
            assert_eq!(vulnerability.package.ecosystem, "Go");
            assert_eq!(
                vulnerability.package.carried_by,
                BTreeSet::from(["k3s".to_owned()])
            );
            assert_eq!(vulnerability.sources, BTreeSet::from(["osv-go".to_owned()]));
        }
        assert_eq!(
            found[0].aliases,
            BTreeSet::from(["GO-2026-9001".to_owned()]),
            "its CVE its name, Go's record its other"
        );
        assert_eq!(
            found[1].aliases,
            BTreeSet::from(["GHSA-9003-go00-std0".to_owned()]),
            "of no CVE: Go's name before GitHub's"
        );
        assert_eq!(found[1].description, "GO-2026-9003 of stdlib");
        // The breaker: the fork's version held in SemVer's order alone.
        assert!(crate::semver::order("2.3.8-k3s1", "2.3.8").is_lt());
        let likeness = crate::golang::Module {
            version: "2.3.8-k3s1".to_owned(),
            ..held[1].clone()
        };
        assert_eq!(
            go_found(&modules(&[likeness], &records[1..2])),
            [
                "GO-2026-9002 github.com/containerd/containerd/v2 v2.3.8-k3s1 \
              github.com/k3s-io/containerd/v2 fixable 2.3.8"
            ],
            "what the table of forks exists to prevent"
        );
    }

    #[test]
    fn a_record_of_another_ecosystem_or_withdrawn_says_nothing_of_a_go_module() {
        // Requirement: a module of Go's is held to OSV's records of `Go`
        // alone, and RustSec's informational kinds are no word of Go's
        // (roadmap M4.82). Technique: one record of each kind beside a
        // record that holds. Oracle: OSV's schema -- a package is of its
        // ecosystem; a record withdrawn no longer holds.
        let held = [crate::golang::Module {
            path: "golang.org/x/net".to_owned(),
            version: "0.60.0".to_owned(),
            linked: "v0.60.0".to_owned(),
            fork: None,
            carried_by: BTreeSet::from(["k3s".to_owned()]),
        }];
        let every = atomos_json::json!([{"introduced": "0"}]);
        let crate_of = record(
            &atomos_json::json!({
                "id": "RUSTSEC-2026-1", "modified": "2026-12-20T00:00:00Z",
                "affected": [{"package": {"ecosystem": "crates.io", "name": "golang.org/x/net"},
                              "ranges": [{"type": "SEMVER", "events": every}]}]
            })
            .to_string(),
        );
        let withdrawn = record(
            &atomos_json::json!({
                "id": "GO-2026-2", "modified": "2026-12-20T00:00:00Z",
                "withdrawn": "2026-12-21T00:00:00Z",
                "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                              "ranges": [{"type": "SEMVER", "events": every}]}]
            })
            .to_string(),
        );
        let informational = record(
            &atomos_json::json!({
                "id": "GO-2026-3", "modified": "2026-12-20T00:00:00Z",
                "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                              "ranges": [{"type": "SEMVER", "events": every}],
                              "database_specific": {"informational": "unmaintained"}}]
            })
            .to_string(),
        );
        assert_eq!(
            go_found(&modules(&held, &[crate_of, withdrawn, informational])),
            ["GO-2026-3 golang.org/x/net v0.60.0 - unfixed -"],
            "a vulnerability, whatever a record of Go's says in RustSec's words"
        );
        assert_eq!(modules(&[], &[]), []);
    }
}
