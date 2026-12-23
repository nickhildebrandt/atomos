// SPDX-License-Identifier: Apache-2.0

//! What a scan finds, one model for every kind it reports.
//!
//! Each kind is a type of its own, listed in a report's member of its own --
//! `vulnerabilities`; `maintenance`, the advisories of a crate that are no
//! vulnerability (decision 0287); and beside them, as the roadmap brings
//! them, a container image's packages (M4.4, the same [`Vulnerability`] of
//! another ecosystem, as atomos's own crates are since M4.117), the
//! configuration's findings (M4.5) and the attacker prober's (M4.7). No
//! member is one of several shapes told apart by a field (the API
//! standard's API-022 and API-305). A finding that can hold an image back
//! has a [`Severity`], so that a scan sorts and judges every one alike; a
//! [`Maintenance`] holds nothing back, and says the rating a database gives
//! it beside it.

use std::collections::BTreeSet;

use atomos_security_documents::osv;
use serde::{Serialize, Serializer};

use crate::feeds::epss::{self, Likelihood};
use crate::feeds::kev::Exploited;
use crate::feeds::nvd;
use crate::feeds::tracker::{Scope, Urgency};

/// How severe a finding is, most severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// CVSS's critical: a base score of 9.0 or more.
    Critical,
    /// CVSS's high: 7.0 to 8.9 -- or Debian's `high`, where no CVSS
    /// assessment is made.
    High,
    /// CVSS's medium: 4.0 to 6.9 -- or Debian's `medium`.
    Medium,
    /// CVSS's low: 0.1 to 3.9 -- or Debian's `low`.
    Low,
    /// Not a problem in practice: Debian's security team holds it
    /// `unimportant` for Debian's build, whatever its CVSS score, or its
    /// score is nought.
    Negligible,
    /// Nobody has said yet.
    Unknown,
}

impl Severity {
    /// The word a report writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Negligible => "negligible",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether a vulnerability can be mended by an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// A version that fixes it is out: `fixed` names it.
    Fixable,
    /// It is there, and no version fixes it yet.
    Unfixed,
    /// Its publisher has not yet said whether the package is affected.
    Undetermined,
}

impl Status {
    /// The word a report writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Fixable => "fixable",
            Self::Unfixed => "unfixed",
            Self::Undetermined => "undetermined",
        }
    }
}

/// The package a vulnerability affects: a source package, as its
/// ecosystem files vulnerabilities against it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Affected {
    /// Its ecosystem, as OSV names it: `Debian:13`.
    pub ecosystem: String,
    /// Its name: the source package's.
    pub name: String,
    /// The version the image holds: the source package's, or the upstream
    /// release's where [`Affected::upstream`] names one.
    pub version: String,
    /// The upstream project, where the image holds its release in a
    /// package atomos built rather than the source package itself
    /// (`OpenZFS`, matched as `zfs-linux`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// The image's packages built from it.
    pub binaries: BTreeSet<String>,
    /// The image's packages that carry its code built in (`Built-Using`):
    /// a signed kernel carries `linux`'s.
    pub carried_by: BTreeSet<String>,
}

/// A CVSS assessment, as a finding gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cvss {
    /// The version of CVSS: `3.1`.
    pub version: String,
    /// Its vector.
    pub vector: String,
    /// Its score, 0.0 to 10.0: of version 2 and 3.x the base score; of
    /// version 4.0 the score of every metric its vector gives -- threat and
    /// environmental as well, as FIRST's calculator and GitHub score one, so
    /// that an exploit unreported (`E:U`) lowers it.
    #[serde(serialize_with = "tenths")]
    pub score: u8,
    /// Who made it, as NVD names its source -- NVD itself, or the CVE's
    /// numbering authority -- or the record of another database it is
    /// scored from: `GHSA-43w2-9j62-hq99`.
    pub source: String,
}

impl Cvss {
    /// The assessment a finding gives of `assessments`: of the newest
    /// version of CVSS any of them is made in -- a newer version supersedes
    /// an older, and version 2 rates nothing critical -- NVD's own, else
    /// the numbering authority's.
    #[must_use]
    pub fn of(assessments: &[nvd::Assessment]) -> Option<Self> {
        let newest = assessments
            .iter()
            .map(|assessment| assessment.version.as_str())
            .max()?;
        let mut made = assessments
            .iter()
            .filter(|assessment| assessment.version == newest);
        let chosen = made
            .clone()
            .find(|assessment| assessment.primary)
            .or_else(|| made.next())?;
        Some(Self {
            version: chosen.version.clone(),
            vector: chosen.vector.clone(),
            score: chosen.score,
            source: chosen.source.clone(),
        })
    }

    /// The assessment `record`, of GitHub's, gives as its vector, scored
    /// ([`crate::cvss`]): of the newest version of CVSS it gives one in --
    /// GitHub gives a vulnerability of 3.1 and 4.0 alike, and 4.0 alone of
    /// many since. None for a record of another database's, or of no vector
    /// that scores.
    #[must_use]
    pub fn of_github(record: &osv::Record) -> Option<Self> {
        if !record.id.starts_with("GHSA-") {
            return None;
        }
        record
            .severity
            .iter()
            .filter(|scoring| matches!(scoring.kind.as_str(), "CVSS_V3" | "CVSS_V4"))
            .filter_map(|scoring| {
                let scored = crate::cvss::scored(&scoring.vector).ok()?;
                Some(Self {
                    version: scored.version.to_owned(),
                    vector: scoring.vector.clone(),
                    score: scored.score,
                    source: record.id.clone(),
                })
            })
            .max_by(|one, other| one.version.cmp(&other.version))
    }

    /// Its qualitative rating, as its version of CVSS rates a score:
    /// version 2 has no critical, and rates 7.0 and more high.
    #[must_use]
    pub fn severity(&self) -> Severity {
        match (self.version.starts_with('2'), self.score) {
            (_, 0) => Severity::Negligible,
            (_, 1..=39) => Severity::Low,
            (_, 40..=69) => Severity::Medium,
            (true, _) | (false, 70..=89) => Severity::High,
            (false, _) => Severity::Critical,
        }
    }
}

/// What Debian's security team says of a vulnerability in a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Debian {
    /// How urgent it holds it.
    pub urgency: Urgency,
    /// Whether it is reached from the machine or from anywhere, where it
    /// says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// Why it plans no advisory, where it plans none: `postponed`,
    /// `ignored`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_advisory: Option<String>,
}

/// What the advisories of a language's ecosystem say of a vulnerability
/// beyond NVD: OSV's records of `crates.io`, RustSec's, GitHub's and
/// OpenSSF's.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Advisory {
    /// GitHub's assessment of it, where a record of GitHub's gives a CVSS
    /// vector: scored as CVSS scores it, it rates the finding where NVD has
    /// no assessment, as CVSS does (decision 0287).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// GitHub's rating of it, where a record of GitHub's says one, critical
    /// to low: its word alone, where its record gives no vector, ranks the
    /// finding and holds nothing back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rating: Option<Severity>,
    /// Whether it is malicious code: a package published to attack whoever
    /// builds with it -- OpenSSF's record of it (`MAL-...`), or one RustSec
    /// files as `malicious`.
    pub malicious: bool,
    /// Whether RustSec holds the crate unsound: safe code of it can break
    /// memory safety.
    pub unsound: bool,
}

impl Advisory {
    /// What `record` says of the vulnerability, by what it says of
    /// `affected`, one of the packages it affects.
    #[must_use]
    pub fn of(record: &osv::Record, affected: &osv::Affected) -> Self {
        let rating = match record.database_specific.severity.as_deref() {
            Some("CRITICAL") => Some(Severity::Critical),
            Some("HIGH") => Some(Severity::High),
            Some("MODERATE") => Some(Severity::Medium),
            Some("LOW") => Some(Severity::Low),
            _ => None,
        };
        let specific = &affected.database_specific;
        Self {
            cvss: Cvss::of_github(record),
            rating,
            malicious: record.id.starts_with("MAL-")
                || specific
                    .categories
                    .iter()
                    .any(|category| category == "malicious"),
            unsound: specific.informational.as_deref() == Some("unsound"),
        }
    }

    /// What it and `other`, of another record of the same, say together:
    /// the higher score and the more severe rating, and malicious or unsound
    /// where either says.
    #[must_use]
    pub fn with(self, other: &Self) -> Self {
        Self {
            cvss: match (self.cvss, &other.cvss) {
                (Some(one), Some(other)) if other.score > one.score => Some(other.clone()),
                (Some(one), _) => Some(one),
                (None, other) => other.clone(),
            },
            rating: match (self.rating, other.rating) {
                (Some(one), Some(other)) => Some(one.min(other)),
                (one, other) => one.or(other),
            },
            malicious: self.malicious || other.malicious,
            unsound: self.unsound || other.unsound,
        }
    }
}

/// A known vulnerability of a package an image holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Vulnerability {
    /// Its name: a CVE's, where it has one.
    pub id: String,
    /// The advisories and other names of it: `DSA-5724-1`.
    pub aliases: BTreeSet<String>,
    /// The package it affects.
    pub package: Affected,
    /// Whether an update mends it.
    pub status: Status,
    /// The version that fixes it, where one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// How severe it is.
    pub severity: Severity,
    /// Its CVSS assessment, where NVD's feed has one: NVD's own, else its
    /// numbering authority's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// Whether, and since when, it is known to be exploited in the wild
    /// (CISA's KEV).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exploited: Option<Exploited>,
    /// The probability it is exploited within thirty days (FIRST's EPSS).
    #[serde(serialize_with = "likelihood", skip_serializing_if = "Option::is_none")]
    pub epss: Option<Likelihood>,
    /// What Debian's security team says of it, where the tracker says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debian: Option<Debian>,
    /// What the advisories of a language's ecosystem say of it, for a
    /// crate's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory: Option<Advisory>,
    /// What it is.
    pub description: String,
    /// The feeds that said the package is affected.
    pub sources: BTreeSet<String>,
}

impl Vulnerability {
    /// Its severity, from what is known of it: Debian's `unimportant` makes
    /// it negligible whatever else is said, and malicious code critical
    /// whatever else is said -- whoever builds with it is attacked, the
    /// worst there is; otherwise its CVSS assessment's rating ([`Self::assessed`]),
    /// and where there is none, GitHub's rating, then Debian's urgency.
    #[must_use]
    pub fn judged(&self) -> Severity {
        let urgency = self.debian.as_ref().map(|debian| debian.urgency);
        if urgency == Some(Urgency::Unimportant) {
            return Severity::Negligible;
        }
        let advisory = self.advisory.as_ref();
        if advisory.is_some_and(|advisory| advisory.malicious) {
            return Severity::Critical;
        }
        if let Some(cvss) = self.assessed() {
            return cvss.severity();
        }
        if let Some(rating) = advisory.and_then(|advisory| advisory.rating) {
            return rating;
        }
        match urgency {
            Some(Urgency::High) => Severity::High,
            Some(Urgency::Medium) => Severity::Medium,
            Some(Urgency::Low) => Severity::Low,
            _ => Severity::Unknown,
        }
    }

    /// Whether it holds a scan to failing (exit 4): critical, as round 16
    /// decided -- by CVSS, or as malicious code -- but not where GitHub's
    /// rating alone, of no vector, ranks it so, a word no score stands
    /// behind (decision 0287); or known to be exploited in the wild (CISA's
    /// KEV) and not negligible -- the strongest signal of risk there is,
    /// which the risk analysis weighs above any score (Q-338). Debian's
    /// `unimportant` stands even then: the code exploited is not in
    /// Debian's build.
    #[must_use]
    pub fn blocking(&self) -> bool {
        (self.severity == Severity::Critical && !self.rated_alone())
            || (self.exploited.is_some() && self.severity != Severity::Negligible)
    }

    /// The CVSS assessment that rates it: NVD's, or GitHub's scored from
    /// its vector -- of the newer version of CVSS where both are, a newer
    /// version superseding an older as of NVD's own ([`Cvss::of`]); NVD's
    /// where both are of one.
    #[must_use]
    pub fn assessed(&self) -> Option<&Cvss> {
        let github = self
            .advisory
            .as_ref()
            .and_then(|advisory| advisory.cvss.as_ref());
        match (self.cvss.as_ref(), github) {
            (Some(nvd), Some(github)) if github.version > nvd.version => Some(github),
            (Some(nvd), _) => Some(nvd),
            (None, github) => github,
        }
    }

    /// Whether its severity is GitHub's rating alone: no CVSS assessment,
    /// NVD's or GitHub's, and no malicious code.
    fn rated_alone(&self) -> bool {
        self.cvss.is_none()
            && self.advisory.as_ref().is_some_and(|advisory| {
                !advisory.malicious && advisory.cvss.is_none() && advisory.rating.is_some()
            })
    }
}

/// An advisory of a crate that is no vulnerability: RustSec's informational
/// advisory of it -- the crate unmaintained, or a notice -- with the records
/// of other databases of the same, GitHub's mirrors of it among them. Said,
/// and never rated: it holds nothing back, whatever rating a mirror gives
/// it, which is said beside it (decision 0287).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Maintenance {
    /// Its name: a CVE's, where a record of it names one; else RustSec's.
    pub id: String,
    /// The other names of it: `GHSA-hc92-9h3m-c39j`.
    pub aliases: BTreeSet<String>,
    /// The crate it is of.
    pub package: Affected,
    /// RustSec's kind of it: `unmaintained`, `notice`.
    pub informational: String,
    /// Whether a version of the crate is beyond it.
    pub status: Status,
    /// The version beyond it, where one is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// A mirror's rating of it, GitHub's, where one gives one: said beside
    /// it, and rating nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rating: Option<Severity>,
    /// What it is.
    pub description: String,
    /// The feeds that said the crate is affected.
    pub sources: BTreeSet<String>,
}

impl Maintenance {
    /// What `found` -- a crate's finding of every record of it -- is, where
    /// RustSec holds it of the kind `informational`.
    #[must_use]
    pub fn of(found: Vulnerability, informational: String) -> Self {
        Self {
            id: found.id,
            aliases: found.aliases,
            package: found.package,
            informational,
            status: found.status,
            fixed: found.fixed,
            rating: found.advisory.and_then(|advisory| advisory.rating),
            description: found.description,
            sources: found.sources,
        }
    }
}

/// What a scan finds of an image, by kind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Findings {
    /// Its vulnerabilities.
    pub vulnerabilities: Vec<Vulnerability>,
    /// The advisories of its crates that are no vulnerability.
    pub maintenance: Vec<Maintenance>,
}

/// A score of tenths, as a number with its one decimal: 98 is 9.8.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde hands a field over by reference"
)]
fn tenths<S: Serializer>(score: &u8, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64(f64::from(*score) / 10.0)
}

#[expect(clippy::ref_option, reason = "serde hands a field over by reference")]
fn likelihood<S: Serializer>(
    likelihood: &Option<Likelihood>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Said {
        probability: f64,
        percentile: f64,
    }
    let fraction = |value: u32| f64::from(value) / f64::from(epss::WHOLE);
    likelihood
        .map(|likelihood| Said {
            probability: fraction(likelihood.probability),
            percentile: fraction(likelihood.percentile),
        })
        .serialize(serializer)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Advisory, Affected, Cvss, Debian, Maintenance, Severity, Status, Vulnerability};
    use crate::feeds::epss::Likelihood;
    use crate::feeds::kev::Exploited;
    use crate::feeds::nvd::Assessment;
    use crate::feeds::tracker::{Scope, Urgency};

    fn assessment(version: &str, score: u8, primary: bool) -> Assessment {
        Assessment {
            version: version.to_owned(),
            vector: format!("CVSS:{version}/x"),
            score,
            source: if primary {
                "nvd.nist.gov"
            } else {
                "cna.example"
            }
            .to_owned(),
            primary,
        }
    }

    pub(crate) fn vulnerability() -> Vulnerability {
        Vulnerability {
            id: "CVE-2024-6387".to_owned(),
            aliases: BTreeSet::new(),
            package: Affected {
                ecosystem: "Debian:13".to_owned(),
                name: "openssh".to_owned(),
                version: "1:9.2p1-2".to_owned(),
                upstream: None,
                binaries: ["openssh-server".to_owned()].into(),
                carried_by: BTreeSet::new(),
            },
            status: Status::Fixable,
            fixed: Some("1:9.7p1-7".to_owned()),
            severity: Severity::Unknown,
            cvss: None,
            exploited: None,
            epss: None,
            debian: None,
            advisory: None,
            description: "a race".to_owned(),
            sources: ["debian-security-tracker".to_owned()].into(),
        }
    }

    #[test]
    fn the_assessment_given_is_of_the_newest_version_nvds_own_before_the_authoritys() {
        // NVD's own of an older version does not stand before the numbering
        // authority's of a newer: a CVSS 2 assessment rates nothing
        // critical.
        let older = [assessment("2.0", 100, true), assessment("3.1", 98, false)];
        let chosen = Cvss::of(&older).expect("one");
        assert_eq!((chosen.version.as_str(), chosen.score), ("3.1", 98));
        assert_eq!(chosen.severity(), Severity::Critical);
        // Of one version, NVD's own first, wherever it is listed.
        let both = [
            assessment("3.1", 75, false),
            assessment("4.0", 89, false),
            assessment("4.0", 81, true),
        ];
        let chosen = Cvss::of(&both).expect("one");
        assert_eq!((chosen.version.as_str(), chosen.score), ("4.0", 81));
        assert_eq!(chosen.source, "nvd.nist.gov");
        let theirs = [assessment("4.0", 89, false), assessment("3.1", 81, true)];
        let chosen = Cvss::of(&theirs).expect("one");
        assert_eq!((chosen.version.as_str(), chosen.score), ("4.0", 89));
        assert_eq!(chosen.source, "cna.example");
        assert_eq!(Cvss::of(&[]), None);
    }

    #[test]
    fn a_score_is_rated_as_its_version_of_cvss_rates_it() {
        for (version, score, rated) in [
            ("3.1", 0, Severity::Negligible),
            ("3.1", 1, Severity::Low),
            ("3.1", 39, Severity::Low),
            ("3.1", 40, Severity::Medium),
            ("4.0", 69, Severity::Medium),
            ("3.0", 70, Severity::High),
            ("3.1", 89, Severity::High),
            ("3.1", 90, Severity::Critical),
            ("4.0", 100, Severity::Critical),
            ("2.0", 100, Severity::High),
            ("2.0", 50, Severity::Medium),
        ] {
            let cvss = Cvss::of(&[assessment(version, score, true)]).expect("one");
            assert_eq!(cvss.severity(), rated, "{version} {score}");
        }
    }

    #[test]
    fn severity_is_debians_unimportant_else_cvss_else_debians_urgency() {
        let mut found = vulnerability();
        assert_eq!(found.judged(), Severity::Unknown, "nobody said");
        for (urgency, judged) in [
            (Urgency::High, Severity::High),
            (Urgency::Medium, Severity::Medium),
            (Urgency::Low, Severity::Low),
            (Urgency::Unassigned, Severity::Unknown),
            (Urgency::EndOfLife, Severity::Unknown),
            (Urgency::Unimportant, Severity::Negligible),
        ] {
            found.debian = Some(Debian {
                urgency,
                scope: None,
                no_advisory: None,
            });
            assert_eq!(found.judged(), judged, "{urgency:?}");
        }
        found.cvss = Cvss::of(&[assessment("3.1", 98, true)]);
        assert_eq!(found.judged(), Severity::Negligible, "Debian's word stands");
        found.debian = Some(Debian {
            urgency: Urgency::Low,
            scope: Some(Scope::Remote),
            no_advisory: None,
        });
        assert_eq!(found.judged(), Severity::Critical, "CVSS before an urgency");
    }

    #[test]
    fn a_crate_s_finding_is_critical_where_malicious_else_rated_by_nvd_then_github() {
        // Requirement: malicious code is critical whatever else is said;
        // NVD's CVSS rates a finding before GitHub's rating (decision
        // 0287). Technique: each source of a severity alone, and each
        // pair. Oracle: the decision's order.
        let advised = |rating, malicious, unsound| Advisory {
            cvss: None,
            rating,
            malicious,
            unsound,
        };
        let mut found = vulnerability();
        found.advisory = Some(advised(Some(Severity::Low), false, false));
        assert_eq!(found.judged(), Severity::Low, "GitHub's, NVD having none");
        found.cvss = Some(Cvss {
            version: "3.1".to_owned(),
            vector: "CVSS:3.1/AV:N".to_owned(),
            score: 75,
            source: "nvd.nist.gov".to_owned(),
        });
        assert_eq!(found.judged(), Severity::High, "NVD's before GitHub's");
        found.advisory = Some(advised(None, true, false));
        assert_eq!(
            found.judged(),
            Severity::Critical,
            "malicious, whatever NVD says"
        );
        found.debian = Some(Debian {
            urgency: Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        assert_eq!(
            found.judged(),
            Severity::Negligible,
            "Debian's word on its build"
        );
        // Two records of one vulnerability: the more severe rating, and
        // what either says.
        let together = advised(Some(Severity::Medium), false, true).with(&advised(
            Some(Severity::High),
            true,
            false,
        ));
        assert_eq!(together, advised(Some(Severity::High), true, true));
        assert_eq!(
            advised(None, false, false).with(&advised(Some(Severity::Low), false, false)),
            advised(Some(Severity::Low), false, false)
        );
        assert_eq!(
            advised(Some(Severity::Low), false, false).with(&advised(None, false, false)),
            advised(Some(Severity::Low), false, false)
        );
    }

    /// GitHub's record `id` of the vectors `vectors`.
    fn github(id: &str, vectors: &[&str]) -> atomos_security_documents::osv::Record {
        let severity: Vec<serde_json::Value> = vectors
            .iter()
            .map(|vector| {
                let kind = if vector.starts_with("CVSS:4.0/") {
                    "CVSS_V4"
                } else {
                    "CVSS_V3"
                };
                serde_json::json!({"type": kind, "score": vector})
            })
            .collect();
        atomos_security_documents::osv::read(
            serde_json::json!({"id": id, "modified": "2026-12-22T00:00:00Z", "severity": severity})
                .to_string()
                .as_bytes(),
        )
        .expect("a record")
    }

    #[test]
    fn github_s_assessment_is_its_newest_vector_scored_and_none_of_another_database() {
        // Requirement: GitHub's rating counts as CVSS only where its record
        // gives a vector, scored as CVSS scores it (decision 0287).
        // Technique: records of every case -- a vector of 3.1, of 3.1 and
        // 4.0, one that does not score, none, RustSec's. Oracle: the
        // vectors' scores, and the decision.
        let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        assert_eq!(
            Cvss::of_github(&github("GHSA-1", &[critical])),
            Some(Cvss {
                version: "3.1".to_owned(),
                vector: critical.to_owned(),
                score: 98,
                source: "GHSA-1".to_owned(),
            })
        );
        let newest = Cvss::of_github(&github("GHSA-2", &[four, critical])).expect("scored");
        assert_eq!((newest.version.as_str(), newest.score), ("4.0", 93));
        let scoring = Cvss::of_github(&github("GHSA-3", &["CVSS:3.1/AV:N", critical]));
        assert_eq!(
            scoring.map(|cvss| cvss.score),
            Some(98),
            "the one that scores"
        );
        assert_eq!(Cvss::of_github(&github("GHSA-4", &["CVSS:3.1/AV:N"])), None);
        let ubuntu = atomos_security_documents::osv::read(
            serde_json::json!({"id": "GHSA-6", "severity": [{"type": "Ubuntu", "score": critical}]})
                .to_string()
                .as_bytes(),
        )
        .expect("a record");
        assert_eq!(
            Cvss::of_github(&ubuntu),
            None,
            "a vector of CVSS's text, of no CVSS type"
        );
        assert_eq!(Cvss::of_github(&github("GHSA-5", &[])), None);
        assert_eq!(
            Cvss::of_github(&github("RUSTSEC-2026-1", &[critical])),
            None,
            "RustSec's vector is no GitHub's"
        );
        // Two records of one vulnerability: the higher score.
        let scored = |score| Advisory {
            cvss: Some(Cvss {
                version: "3.1".to_owned(),
                vector: String::new(),
                score,
                source: "GHSA-1".to_owned(),
            }),
            ..Advisory::default()
        };
        assert_eq!(scored(75).with(&scored(98)), scored(98));
        assert_eq!(scored(98).with(&scored(75)), scored(98));
        assert_eq!(Advisory::default().with(&scored(75)), scored(75));
        assert_eq!(scored(75).with(&Advisory::default()), scored(75));
    }

    #[test]
    fn a_critical_crate_blocks_by_its_cvss_or_as_malicious_and_by_github_s_word_alone_never() {
        // Requirement: GitHub's rating alone ranks a finding and never
        // holds an image back; GitHub's vector scored, NVD's CVSS and
        // malicious code do (decision 0287, the coordinator's rule of
        // 2026-12-22). Technique: each source of a critical severity alone.
        // Oracle: the rule.
        let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let mut found = vulnerability();
        found.advisory = Some(Advisory {
            rating: Some(Severity::Critical),
            ..Advisory::default()
        });
        found.severity = found.judged();
        assert_eq!(found.severity, Severity::Critical, "ranked critical");
        assert!(!found.blocking(), "GitHub's word alone holds nothing back");
        found.exploited = Some(Exploited {
            added: "2024-07-01".to_owned(),
            due: None,
            ransomware: false,
        });
        assert!(found.blocking(), "exploited in the wild, whoever rates it");
        found.exploited = None;
        found.advisory = Some(Advisory {
            cvss: Cvss::of_github(&github("GHSA-1", &[critical])),
            rating: Some(Severity::Low),
            ..Advisory::default()
        });
        found.severity = found.judged();
        assert_eq!(
            found.severity,
            Severity::Critical,
            "the vector before the word"
        );
        assert!(found.blocking(), "a CVSS score of 9.8");
        found.advisory = Some(Advisory {
            rating: Some(Severity::Critical),
            malicious: true,
            ..Advisory::default()
        });
        found.severity = found.judged();
        assert!(found.blocking(), "malicious code");
        found.advisory = Some(Advisory {
            rating: Some(Severity::Critical),
            ..Advisory::default()
        });
        found.cvss = Cvss::of(&[assessment("3.1", 98, true)]);
        found.severity = found.judged();
        assert!(found.blocking(), "NVD's CVSS");
    }

    #[test]
    fn the_newer_version_of_nvd_s_and_github_s_assessments_rates_a_finding() {
        // Requirement: GitHub's scored vector is CVSS as decision 0075
        // means it, and a newer version of CVSS supersedes an older (0075,
        // 0287). Technique: pairs of NVD's and GitHub's assessments, of
        // older, equal and newer versions. Oracle: the rule.
        let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let mut found = vulnerability();
        found.advisory = Some(Advisory {
            cvss: Cvss::of_github(&github("GHSA-1", &[critical])),
            ..Advisory::default()
        });
        found.cvss = Cvss::of(&[assessment("2.0", 100, true)]);
        assert_eq!(
            found.assessed().map(|cvss| cvss.source.as_str()),
            Some("GHSA-1"),
            "GitHub's 3.1 before NVD's 2.0"
        );
        found.severity = found.judged();
        assert!(found.blocking(), "a 9.8 of 3.1, NVD's 2.0 high");
        found.cvss = Cvss::of(&[assessment("3.1", 75, true)]);
        assert_eq!(
            found.assessed().map(|cvss| cvss.source.as_str()),
            Some("nvd.nist.gov"),
            "of one version, NVD's"
        );
        assert_eq!(found.judged(), Severity::High);
        found.cvss = Cvss::of(&[assessment("4.0", 75, true)]);
        assert_eq!(found.judged(), Severity::High, "NVD's newer");
        found.advisory = None;
        assert_eq!(found.assessed().map(|cvss| cvss.score), Some(75));
    }

    #[test]
    fn an_advisory_of_no_vulnerability_keeps_the_finding_s_names_and_a_mirror_s_rating() {
        // Requirement: an informational advisory is said as one, the
        // rating of a mirror beside it (decision 0287). Technique: a
        // finding of every member, made one. Oracle: the members, and the
        // API standard's form.
        let mut found = vulnerability();
        found.aliases = ["GHSA-hc92-9h3m-c39j".to_owned()].into();
        found.advisory = Some(Advisory {
            cvss: Cvss::of_github(&github(
                "GHSA-hc92-9h3m-c39j",
                &["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
            )),
            rating: Some(Severity::Critical),
            ..Advisory::default()
        });
        let said = Maintenance::of(found.clone(), "unmaintained".to_owned());
        assert_eq!(
            serde_json::to_value(&said).expect("JSON"),
            serde_json::json!({
                "id": "CVE-2024-6387",
                "aliases": ["GHSA-hc92-9h3m-c39j"],
                "package": {"ecosystem": "Debian:13", "name": "openssh", "version": "1:9.2p1-2",
                            "binaries": ["openssh-server"], "carried_by": []},
                "informational": "unmaintained",
                "status": "fixable",
                "fixed": "1:9.7p1-7",
                "rating": "critical",
                "description": "a race",
                "sources": ["debian-security-tracker"]
            })
        );
        found.advisory = None;
        found.fixed = None;
        let written =
            serde_json::to_value(Maintenance::of(found, "notice".to_owned())).expect("JSON");
        assert!(written.get("rating").is_none() && written.get("fixed").is_none());
    }

    #[test]
    fn a_critical_finding_blocks_and_so_does_one_exploited_in_the_wild_unless_negligible() {
        let mut found = vulnerability();
        for (severity, blocking, exploited) in [
            (Severity::Critical, true, true),
            (Severity::High, false, true),
            (Severity::Medium, false, true),
            (Severity::Low, false, true),
            (Severity::Negligible, false, false),
            (Severity::Unknown, false, true),
        ] {
            found.severity = severity;
            found.exploited = None;
            assert_eq!(found.blocking(), blocking, "{severity:?}");
            found.exploited = Some(Exploited {
                added: "2024-07-01".to_owned(),
                due: None,
                ransomware: false,
            });
            assert_eq!(found.blocking(), exploited, "{severity:?}, exploited");
        }
    }

    #[test]
    fn a_finding_is_written_in_the_api_standards_names_and_values() {
        let mut found = vulnerability();
        found.severity = Severity::Critical;
        found.cvss = Cvss::of(&[assessment("3.1", 81, true)]);
        found.exploited = Some(Exploited {
            added: "2024-07-01".to_owned(),
            due: Some("2024-07-22".to_owned()),
            ransomware: true,
        });
        found.epss = Some(Likelihood {
            probability: 3324,
            percentile: 100_000,
        });
        found.debian = Some(Debian {
            urgency: Urgency::Unassigned,
            scope: Some(Scope::Remote),
            no_advisory: Some("postponed".to_owned()),
        });
        let written = serde_json::to_value(&found).expect("JSON");
        assert_eq!(
            written,
            serde_json::json!({
                "id": "CVE-2024-6387",
                "aliases": [],
                "package": {"ecosystem": "Debian:13", "name": "openssh", "version": "1:9.2p1-2",
                            "binaries": ["openssh-server"], "carried_by": []},
                "status": "fixable",
                "fixed": "1:9.7p1-7",
                "severity": "critical",
                "cvss": {"version": "3.1", "vector": "CVSS:3.1/x", "score": 8.1,
                         "source": "nvd.nist.gov"},
                "exploited": {"added": "2024-07-01", "due": "2024-07-22", "ransomware": true},
                "epss": {"probability": 0.03324, "percentile": 1.0},
                "debian": {"urgency": "not_yet_assigned", "scope": "remote",
                           "no_advisory": "postponed"},
                "description": "a race",
                "sources": ["debian-security-tracker"]
            })
        );
        found.debian = Some(Debian {
            urgency: Urgency::EndOfLife,
            scope: None,
            no_advisory: None,
        });
        found.exploited = None;
        found.epss = None;
        let written = serde_json::to_value(&found).expect("JSON");
        assert_eq!(
            written["debian"],
            serde_json::json!({"urgency": "end_of_life"})
        );
        assert!(written.get("exploited").is_none() && written.get("epss").is_none());
        for (severity, word) in [
            (Severity::Critical, "critical"),
            (Severity::High, "high"),
            (Severity::Medium, "medium"),
            (Severity::Low, "low"),
            (Severity::Negligible, "negligible"),
            (Severity::Unknown, "unknown"),
        ] {
            assert_eq!(severity.word(), word);
            assert_eq!(serde_json::to_value(severity).expect("JSON"), word);
        }
        for (status, word) in [
            (Status::Fixable, "fixable"),
            (Status::Unfixed, "unfixed"),
            (Status::Undetermined, "undetermined"),
        ] {
            assert_eq!(status.word(), word);
            assert_eq!(serde_json::to_value(status).expect("JSON"), word);
        }
    }
}
