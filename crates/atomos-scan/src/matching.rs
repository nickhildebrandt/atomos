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
//! release of no upstream the scan knows is not assessed.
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
//! **What it means** comes after ([`enrich`]): its CVSS assessment from
//! NVD, whether it is known to be exploited from CISA's catalogue, the
//! probability that it will be from FIRST's scores, and from them its
//! severity.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use atomos_engine::version::compare;

use crate::bill::{Bill, Relation};
use crate::feeds::epss::Scores;
use crate::feeds::kev::Catalogue;
use crate::feeds::nvd;
use crate::feeds::osv::{self, Verdict};
use crate::feeds::tracker::{Status as Tracked, Tracker};
use crate::finding::{Affected, Cvss, Debian, Severity, Status, Vulnerability};
use crate::upstream;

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
    /// A Debian package whose source package is named with no version.
    NoVersion,
    /// A component of an ecosystem the scan has no feed for yet.
    NoFeed,
    /// A package atomos built from a release of no upstream the scan knows
    /// ([`upstream::KNOWN`]).
    UnknownUpstream,
    /// A program atomos laid whose bill names none of the crates it is
    /// built from: it was handed with no list of them.
    UnknownCrates,
}

/// What an image's bill of materials gives a scan to match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Subjects {
    /// The Debian release its packages are of, by codename and OSV's
    /// ecosystem, where it holds any.
    pub release: Option<(String, String)>,
    /// Every source package it holds, at each version.
    pub subjects: Vec<Subject>,
    /// What could not be assessed.
    pub unassessed: Vec<Unassessed>,
}

/// Why a bill's packages cannot be matched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// The source packages `bill` holds, by its packages' ancestors.
///
/// # Errors
///
/// [`Error`], for packages of a release the scan does not know, or of two.
pub fn subjects(bill: &Bill) -> Result<Subjects, Error> {
    let mut release: Option<String> = None;
    let mut found = Held::new();
    let mut unassessed = Vec::new();
    for component in &bill.components {
        let Some(purl) = &component.purl else {
            unassessed.extend(unlisted(component));
            continue;
        };
        let built = purl.kind == "deb" && purl.namespace == ["atomos"];
        if !built && (purl.kind != "deb" || purl.namespace != ["debian"]) {
            unassessed.push(Unassessed {
                component: component.name.clone(),
                reason: Reason::NoFeed,
                why: format!(
                    "a package of `{}`, for which a scan has no feed yet (roadmap M4.82)",
                    purl.kind
                ),
            });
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
        for ancestor in &component.ancestors {
            let (Some(version), name) = (&ancestor.purl.version, &ancestor.purl.name) else {
                unassessed.push(Unassessed {
                    component: component.name.clone(),
                    reason: Reason::NoVersion,
                    why: format!("its ancestor `{}` names no version", ancestor.purl.name),
                });
                continue;
            };
            let subject = held(&mut found, name, version, None);
            match ancestor.relation {
                Relation::Source => subject.binaries.insert(component.name.clone()),
                Relation::BuiltUsing | Relation::StaticBuiltUsing => {
                    subject.carried_by.insert(component.name.clone())
                }
            };
        }
    }
    let release = release
        .map(|codename| {
            RELEASES
                .iter()
                .find(|(known, _)| *known == codename)
                .map(|(known, ecosystem)| ((*known).to_owned(), (*ecosystem).to_owned()))
                .ok_or(Error::Release(codename))
        })
        .transpose()?;
    // A crate several programs are built from is one thing not assessed.
    unassessed.sort();
    unassessed.dedup();
    if release.is_none() && !found.is_empty() {
        return Err(Error::Unreleased);
    }
    Ok(Subjects {
        release,
        subjects: found.into_values().collect(),
        unassessed,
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

/// What of a component of no package URL is not assessed. A file the build
/// wrote -- the image in another format -- is no software of its own; what
/// atomos laid itself is atomos, the release that built the image, and what
/// of it a feed could know are the crates within it, each a component of
/// its own (roadmap M4.102): nothing, but where the bill says they are not
/// known.
fn unlisted(component: &crate::bill::Component) -> Option<Unassessed> {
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
fn built_from(
    component: &crate::bill::Component,
) -> Result<(upstream::Upstream, String), Unassessed> {
    let unassessed = |reason, why: String| Unassessed {
        component: component.name.clone(),
        reason,
        why,
    };
    let Some(address) = &component.source_distribution else {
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

/// `subject` as a finding names the package it affects, of `ecosystem`.
fn package(subject: &Subject, ecosystem: &str) -> Affected {
    Affected {
        ecosystem: ecosystem.to_owned(),
        name: subject.name.clone(),
        version: subject.version.clone(),
        upstream: subject.upstream.clone(),
        binaries: subject.binaries.clone(),
        carried_by: subject.carried_by.clone(),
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
                severity: Severity::Unknown,
                cvss: None,
                exploited: None,
                epss: None,
                debian: Some(Debian {
                    urgency: assessment.urgency,
                    scope: issue.scope,
                    no_advisory: assessment.no_advisory.clone(),
                }),
                description: issue.description.clone(),
                sources: [feed.clone()].into(),
            };
            vulnerability.severity = vulnerability.judged();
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
    for record in records.iter().filter(|record| record.withdrawn.is_none()) {
        let ids = about(record);
        let advisories: BTreeSet<String> = std::iter::once(&record.id)
            .chain(&record.aliases)
            .chain(&record.related)
            .chain(&record.upstream)
            .filter(|name| !ids.contains(name) && advisory(name))
            .cloned()
            .collect();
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
        severity: Severity::Unknown,
        cvss: None,
        exploited: None,
        epss: None,
        debian: None,
        description: record
            .summary
            .clone()
            .or_else(|| record.details.clone())
            .unwrap_or_default(),
        sources: [crate::feeds::Feed::Osv(ecosystem.to_owned()).to_string()].into(),
    }
}

/// The CVEs a record is about: its own name where it is a CVE's; else the
/// CVEs it was made from (`upstream`, as OSV's records of Debian's
/// advisories name theirs) or names as the same (`aliases`) -- one
/// advisory may fix several; else its own name, where it names no CVE.
fn about(record: &osv::Record) -> Vec<String> {
    if record.id.starts_with("CVE-") {
        return vec![record.id.clone()];
    }
    let cves: BTreeSet<&String> = record
        .upstream
        .iter()
        .chain(&record.aliases)
        .filter(|name| name.starts_with("CVE-"))
        .collect();
    if cves.is_empty() {
        vec![record.id.clone()]
    } else {
        cves.into_iter().cloned().collect()
    }
}

/// Whether a name is one of Debian's advisories, or another name of the
/// same vulnerability a report gives: a DSA, DLA or DTSA, a GHSA, OSV's own
/// record of Debian's.
fn advisory(name: &str) -> bool {
    ["DSA-", "DLA-", "DTSA-", "GHSA-", "DEBIAN-"]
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
/// be, and its severity judged again from all of it; then every one in the
/// order a report lists them -- most severe first, exploited before not,
/// the more likely to be before the less, then by name and package.
pub fn enrich(
    vulnerabilities: &mut [Vulnerability],
    assessments: &BTreeMap<String, Vec<nvd::Assessment>>,
    catalogue: &Catalogue,
    scores: &Scores,
) {
    for vulnerability in vulnerabilities.iter_mut() {
        vulnerability.cvss = assessments
            .get(&vulnerability.id)
            .and_then(|assessed| Cvss::of(assessed));
        vulnerability.exploited = catalogue.entries.get(&vulnerability.id).cloned();
        vulnerability.epss = scores.scores.get(&vulnerability.id).copied();
        vulnerability.severity = vulnerability.judged();
    }
    vulnerabilities.sort_by(|one, other| {
        one.severity
            .cmp(&other.severity)
            .then_with(|| other.exploited.is_some().cmp(&one.exploited.is_some()))
            .then_with(|| other.epss.cmp(&one.epss))
            .then_with(|| one.id.cmp(&other.id))
            .then_with(|| one.package.cmp(&other.package))
    });
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Error, Reason, Subject, affected, enrich, subjects, years};
    use crate::bill;
    use crate::feeds::epss::{Likelihood, Scores};
    use crate::feeds::kev::{Catalogue, Exploited};
    use crate::feeds::nvd::Assessment;
    use crate::feeds::{osv, tracker};
    use crate::finding::Severity;

    /// A bill of these packages: `(binary, distro, [(relation, source purl)])`.
    /// A package of a test's bill: its name, its `distro`, and its
    /// ancestors, `(relation, purl)` each.
    type Package<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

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
    fn bill_of(packages: &[Package<'_>], built: &[String]) -> bill::Bill {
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
                "{\"type\": \"library\", \"name\": \"a-crate\", \"purl\": \"pkg:cargo/a-crate@1\"}"
                    .to_owned(),
            ])
            .chain(built.iter().cloned())
            .collect::<Vec<_>>()
            .join(", ");
        bill::read(
            format!("{{\"bomFormat\": \"CycloneDX\", \"components\": [{components}]}}").as_bytes(),
        )
        .expect("a bill")
    }

    #[test]
    fn a_crate_two_programs_are_built_from_is_one_component_not_assessed() {
        // Requirement: the scan reports what of an image it could not
        // assess, each thing once (roadmap M4.102). Technique: an example
        // of two programs atomos laid, built from one crate. Oracle: the
        // bill -- one crate of an ecosystem no feed covers yet, and two
        // programs that are atomos, of no package URL.
        let bill = bill::read(
            br#"{"bomFormat": "CycloneDX", "components": [
              {"type": "application", "name": "atomos-init",
               "components": [{"type": "library", "name": "libc", "purl": "pkg:cargo/libc@0.2.191"}]},
              {"type": "application", "name": "atomos-pools",
               "components": [{"type": "library", "name": "libc", "purl": "pkg:cargo/libc@0.2.191"}]}
            ]}"#,
        )
        .expect("a bill");
        let found = subjects(&bill).expect("subjects");
        assert_eq!(found.release, None);
        assert_eq!(found.subjects, Vec::new());
        assert_eq!(
            found
                .unassessed
                .iter()
                .map(|unassessed| (unassessed.component.as_str(), unassessed.reason))
                .collect::<Vec<_>>(),
            [("libc", Reason::NoFeed)]
        );
    }

    #[test]
    fn a_program_atomos_laid_whose_crates_are_not_known_is_not_assessed() {
        // Requirement: what an image runs that no feed was held to is
        // reported, never passed over (decisions 0075 and 0162, roadmap
        // M4.102). Technique: one program whose bill says its crates are
        // not known, beside one whose crates are named and none. Oracle:
        // the bill's property, as atomos_engine::sbom writes it.
        let bill = bill::read(
            br#"{"bomFormat": "CycloneDX", "components": [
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
        assert!(unassessed[0].0 == "a-crate" && unassessed[0].1.contains("M4.82"));
        assert!(unassessed[1].0 == "old" && unassessed[1].1.contains("names no source"));
        assert!(unassessed[2].0 == "unversioned" && unassessed[2].1.contains("no version"));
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
                    found.severity.word(),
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
        let order: Vec<(&str, Severity)> = found
            .iter()
            .map(|found| (found.id.as_str(), found.severity))
            .collect();
        assert_eq!(
            order,
            [
                ("CVE-2023-3", Severity::Critical),
                ("CVE-2024-6387", Severity::High),
                ("CVE-2008-3844", Severity::Negligible),
            ]
        );
        // Critical, and high but exploited in the wild: both hold back.
        assert!(found[0].blocking() && found[1].blocking() && !found[2].blocking());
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
}
