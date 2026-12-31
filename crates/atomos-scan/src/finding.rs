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
//! has a [`Rating`], so that a scan sorts and the software-advisory step
//! levels every one alike (`crate::level`), and is
//! [`Vulnerability::urgent`] or not; a [`Maintenance`] is a hint, and says
//! the rating a database gives it beside it.
//!
//! A rating is what a vulnerability's sources say, not a severity of
//! atomos's: it is mapped onto the one severity
//! ([`atomos_catalogue::Severity`]), and onto each format a finding
//! may be written in, by one table ([`Rating::mapped`]).

use std::collections::BTreeSet;

use atomos_catalogue::Severity;
use atomos_intake::rule::Rater;
use atomos_journal::Priority;
use atomos_security_documents::osv;
use serde::{Serialize, Serializer};

use crate::feeds::epss::{self, Likelihood};
use crate::feeds::kev::Exploited;
use crate::feeds::nvd;
use crate::feeds::tracker::{Scope, Urgency};

/// A vulnerability's rating as its sources say it: CVSS's qualitative
/// steps, GitHub's words and Debian's urgencies, and beside them Debian's
/// `unimportant` and the rating nobody has said yet.
///
/// It has no order of its own: the declaration order is no scale, and
/// `Unknown` stands on none. Ratings are compared by the severity they map
/// to ([`Rating::mapped`]), so that "worse" means one thing in atomos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rating {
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

/// What a [`Rating`] is in atomos's one severity and in each format a
/// finding may be written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// The one severity of atomos, which orders what a person mends first.
    pub severity: Severity,
    /// SARIF 2.1.0's `result.level` (section 3.27.10): `error`, `warning`,
    /// `note` or `none`.
    pub sarif_level: &'static str,
    /// OCSF 1.x's `severity_id` of a finding: 0 `Unknown`, 1
    /// `Informational`, 2 `Low`, 3 `Medium`, 4 `High`, 5 `Critical`.
    pub ocsf_severity_id: u8,
    /// CycloneDX 1.6's `vulnerability.ratings[].severity`: `critical`,
    /// `high`, `medium`, `low`, `info`, `none` or `unknown`.
    pub cyclonedx_severity: &'static str,
    /// The journal's `PRIORITY` (syslog's severity, RFC 5424 section
    /// 6.2.1): 0 `emerg` to 7 `debug`, the more urgent the lower.
    pub journal_priority: u8,
}

/// The rating as a person reads it: its word, and `not rated` where
/// nobody has rated it yet -- never `unknown`, which a machine's status
/// says of what could not be read (decision 0302), a sense of its own
/// beside it on one console. The formats keep their own words: `unknown`
/// in the scan's JSON, SARIF's, OCSF's and CycloneDX's in [`Mapping`].
impl std::fmt::Display for Rating {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unknown => "not rated",
            rated => rated.word(),
        })
    }
}

impl Rating {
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

    /// What it is in atomos's one severity and in each format: the one
    /// table, every rating a row.
    ///
    /// `Negligible` is the least severity there is, low -- no raised
    /// finding is of none. `Unknown` is mapped as a precaution: a warning
    /// when in doubt (Q-479), never dismissed as low, and never ranked above
    /// what is known worse -- medium, SARIF's `warning` and the journal's
    /// `warning`. A format that can say it is unknown says so: OCSF's 0 and
    /// CycloneDX's `unknown`. OCSF's severity of a known rating is its
    /// journal priority's, by the one pairing of the two
    /// ([`Priority::ocsf_severity`]), which a security event shipped to a
    /// SIEM is classed by as well.
    #[must_use]
    pub fn mapped(self) -> Mapping {
        let (severity, sarif_level, cyclonedx_severity, priority) = match self {
            Self::Critical => (Severity::Critical, "error", "critical", Priority::Critical),
            Self::High => (Severity::High, "error", "high", Priority::Error),
            Self::Medium => (Severity::Medium, "warning", "medium", Priority::Warning),
            Self::Low => (Severity::Low, "note", "low", Priority::Notice),
            Self::Negligible => (Severity::Low, "none", "none", Priority::Info),
            Self::Unknown => (Severity::Medium, "warning", "unknown", Priority::Warning),
        };
        Mapping {
            severity,
            sarif_level,
            ocsf_severity_id: match self {
                Self::Unknown => 0,
                _ => priority.ocsf_severity(),
            },
            cyclonedx_severity,
            journal_priority: journal_number(priority),
        }
    }
}

/// The number syslog counts `priority` by, from 0, the most urgent: the
/// field `journal_priority` of a published finding or event, never a
/// journal line's prefix, which the journal alone writes. It is the
/// priority's place in [`Priority::ALL`], which runs from the most severe;
/// the test of every rating's row holds it. Every priority is in the list:
/// the least urgent number, 7, were one not.
fn journal_number(priority: Priority) -> u8 {
    Priority::ALL
        .iter()
        .position(|each| *each == priority)
        .and_then(|place| u8::try_from(place).ok())
        .unwrap_or(7)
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

/// The package a vulnerability affects: a source package, a crate or a
/// module of Go's, as its ecosystem files vulnerabilities against it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Affected {
    /// Its ecosystem, as OSV names it: `Debian:13`, `crates.io`, `Go`.
    pub ecosystem: String,
    /// Its name: the source package's, the crate's, or the module's path.
    pub name: String,
    /// The version the image holds: the source package's, or the upstream
    /// release's where [`Affected::upstream`] names one; of a module of
    /// Go's, the version its programs link, as Go writes it -- the fork's
    /// where [`Affected::fork`] names one.
    pub version: String,
    /// The upstream project, where the image holds its release in a
    /// package atomos built rather than the source package itself
    /// (`OpenZFS`, matched as `zfs-linux`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Of a module of Go's, the fork its programs link in its place, by its
    /// module path, where they link one: held to the module's records as
    /// the table of forks maps its version to the module's
    /// (`crate::forks`) -- `github.com/k3s-io/containerd/v2` at
    /// `v2.3.8-k3s1`, matched as `github.com/containerd/containerd/v2` at
    /// `2.3.8`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fork: Option<String>,
    /// The image's packages built from it.
    pub binaries: BTreeSet<String>,
    /// The image's packages that carry its code built in (`Built-Using`):
    /// a signed kernel carries `linux`'s. Of a crate, the programs atomos
    /// measured built from it; of a module of Go's, the programs its bill
    /// names it linked into.
    pub carried_by: BTreeSet<String>,
    /// Of a crate, the suppliers' documents that declare a copy holds it,
    /// each by the copy and the document's SHA-256 -- what a supplier
    /// declared, never what atomos measured (decision 0281, R1; roadmap
    /// M4.105).
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub declared_by: BTreeSet<crate::matching::Declaration>,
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
    /// Whether NVD made it itself (`Primary`), rather than taking a
    /// numbering authority's or scoring another database's: what the
    /// intake's rule 2 weighs it by ([`Cvss::rater`]), and in a report
    /// said by its source.
    #[serde(skip)]
    pub primary: bool,
}

/// The domain NVD's own analysts' assessments name as their source.
const NVD: &str = "nist.gov";

/// The domains of the numbering authorities of the forges that host
/// projects, as NVD names their source: GitHub and GitLab each assign a
/// CVE for a hosted project's advisory as its maintainers publish it,
/// rated by them.
const FORGES: [&str; 2] = ["github.com", "gitlab.com"];

/// The database a record of malicious code is of, as a rater: OpenSSF's
/// malicious packages (`MAL-...`) or RustSec's category `malicious`
/// ([`Advisory::malicious`]).
const MALICIOUS: &str = "OpenSSF's or RustSec's record of malicious code";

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
        Some(Self::made(chosen))
    }

    /// NVD's own assessment of `assessments` -- marked `Primary` and of
    /// NVD's source ([`Cvss::rater`]) -- of the newest version of CVSS NVD
    /// made one in, whatever the one [`Cvss::of`] chooses: what the
    /// intake's rule 2 reads as NVD's rating where a newer version's
    /// assessment of another rates the finding. None where NVD made none.
    #[must_use]
    pub fn of_nvd(assessments: &[nvd::Assessment]) -> Option<Self> {
        assessments
            .iter()
            .map(Self::made)
            .filter(|cvss| cvss.rater() == Rater::Nvd)
            .max_by(|one, other| one.version.cmp(&other.version))
    }

    /// `assessment`, as a finding gives it.
    fn made(assessment: &nvd::Assessment) -> Self {
        Self {
            version: assessment.version.clone(),
            vector: assessment.vector.clone(),
            score: assessment.score,
            source: assessment.source.clone(),
            primary: assessment.primary,
        }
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
                    primary: false,
                })
            })
            .max_by(|one, other| one.version.cmp(&other.version))
    }

    /// Who made it, as the intake's rule 2 weighs a rating: NVD for its own
    /// assessment -- marked `Primary` and of NVD's own source, both, so
    /// that no other's assessment NVD's feed marks so is taken for its own;
    /// a numbering authority by the organisation its source names -- the
    /// domain after the `@`, or the identifier whole where it names none;
    /// another database by its record. A forge's numbering authority,
    /// GitHub's or GitLab's, is the project itself: it takes a hosted
    /// project's maintainers' rating as they publish it, and so a
    /// maintainer who rates their own release a critical fix there would open
    /// the fast lane for it (the study intakecare, finding 10). GitHub's
    /// database's score of a record (`GHSA-...`) is a database's, which
    /// opens none either.
    #[must_use]
    pub fn rater(&self) -> Rater {
        if self.source.starts_with("GHSA-") {
            return Rater::Database(format!("GitHub's {}", self.source));
        }
        let organisation = self
            .source
            .rsplit_once('@')
            .map_or(self.source.as_str(), |(_, domain)| domain);
        let of_nvd = organisation
            .strip_suffix(NVD)
            .is_some_and(|host| host.is_empty() || host.ends_with('.'));
        if self.primary && of_nvd {
            Rater::Nvd
        } else if FORGES.contains(&organisation) {
            Rater::Project
        } else {
            Rater::Authority(organisation.to_owned())
        }
    }

    /// Its qualitative rating, as its version of CVSS rates a score:
    /// version 2 has no critical, and rates 7.0 and more high.
    #[must_use]
    pub fn rating(&self) -> Rating {
        match (self.version.starts_with('2'), self.score) {
            (_, 0) => Rating::Negligible,
            (_, 1..=39) => Rating::Low,
            (_, 40..=69) => Rating::Medium,
            (true, _) | (false, 70..=89) => Rating::High,
            (false, _) => Rating::Critical,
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
/// OpenSSF's, and of `Go`, Go's and GitHub's.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Advisory {
    /// GitHub's assessment of it, where a record of GitHub's gives a CVSS
    /// vector: scored as CVSS scores it, it rates the finding where NVD has
    /// no assessment, as CVSS does (decision 0287).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// GitHub's rating of it, where a record of GitHub's says one, critical
    /// to low: its word alone, where its record gives no vector, ranks the
    /// finding, never makes it urgent, and is weighed by the risk analysis
    /// as every rating is (`crate::level`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rating: Option<Rating>,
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
            Some("CRITICAL") => Some(Rating::Critical),
            Some("HIGH") => Some(Rating::High),
            Some("MODERATE") => Some(Rating::Medium),
            Some("LOW") => Some(Rating::Low),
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
    /// the higher score and the rating of the greater severity -- its own
    /// where both are of one -- and malicious or unsound where either says.
    #[must_use]
    pub fn with(self, other: &Self) -> Self {
        Self {
            cvss: match (self.cvss, &other.cvss) {
                (Some(one), Some(other)) if other.score > one.score => Some(other.clone()),
                (Some(one), _) => Some(one),
                (None, other) => other.clone(),
            },
            rating: match (self.rating, other.rating) {
                (Some(one), Some(other)) if other.mapped().severity > one.mapped().severity => {
                    Some(other)
                }
                (one, other) => one.or(other),
            },
            malicious: self.malicious || other.malicious,
            unsound: self.unsound || other.unsound,
        }
    }
}

/// The CVSS score at and above which a vulnerability is urgent
/// ([`Vulnerability::urgent`]): 9.0, in tenths as a [`Cvss`] scores.
pub const URGENT_SCORE: u8 = 90;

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
    /// Its rating, as its sources say it ([`Vulnerability::judged`]).
    pub rating: Rating,
    /// Its CVSS assessment, where NVD's feed has one: NVD's own, else its
    /// numbering authority's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// NVD's own assessment, where NVD made one ([`Cvss::of_nvd`]), kept
    /// beside the one that rates it: where a newer version's assessment of
    /// another rates it, the intake's rule 2 still reads NVD's own rating
    /// ([`Self::urgent_by`]). In a report it is said by `cvss` where it is
    /// that one.
    #[serde(skip)]
    pub nvd: Option<Cvss>,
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
    /// crate's or a module of Go's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory: Option<Advisory>,
    /// What it is.
    pub description: String,
    /// The feeds that said the package is affected.
    pub sources: BTreeSet<String>,
    /// What the supplier of the copy that carries it states of it, said
    /// beside it and never applied to it: a statement of the copy's
    /// documents on this vulnerability, for the crate it is found in or for
    /// the copy and all it holds (decision 0281, R4 and R7; roadmap
    /// M4.105; lowering is R5's, M4.108).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<crate::supplied::Stated>,
}

impl Vulnerability {
    /// Its rating, from what is known of it: Debian's `unimportant` makes
    /// it negligible whatever else is said, and malicious code critical
    /// whatever else is said -- whoever builds with it is attacked, the
    /// worst there is; otherwise its CVSS assessment's rating ([`Self::assessed`]),
    /// and where there is none, GitHub's rating, then Debian's urgency.
    #[must_use]
    pub fn judged(&self) -> Rating {
        let urgency = self.debian.as_ref().map(|debian| debian.urgency);
        if urgency == Some(Urgency::Unimportant) {
            return Rating::Negligible;
        }
        let advisory = self.advisory.as_ref();
        if advisory.is_some_and(|advisory| advisory.malicious) {
            return Rating::Critical;
        }
        if let Some(cvss) = self.assessed() {
            return cvss.rating();
        }
        if let Some(rating) = advisory.and_then(|advisory| advisory.rating) {
            return rating;
        }
        match urgency {
            Some(Urgency::High) => Rating::High,
            Some(Urgency::Medium) => Rating::Medium,
            Some(Urgency::Low) => Rating::Low,
            _ => Rating::Unknown,
        }
    }

    /// Whether it is urgent: the one definition of a severe vulnerability,
    /// a warning of the software-advisory step on every machine
    /// (`crate::level`). The owner's words of
    /// 2026-12-23, 04:01: "KEV, CVSS >= 9, exploited, embargo lifted" --
    ///
    /// - listed in CISA's catalogue of known exploited vulnerabilities
    ///   (KEV), whatever its rating -- the strongest signal of risk there
    ///   is (Q-338);
    /// - a CVSS score of [`URGENT_SCORE`] or more, of the assessment that
    ///   rates it ([`Self::assessed`]), of whatever version of CVSS. GitHub's
    ///   rating of no vector is no score, and never makes one urgent
    ///   (decision 0287);
    /// - otherwise known exploited: malicious code, a package published to
    ///   attack whoever builds with it, is its own exploitation;
    /// - an embargo lifted: no feed the scan reads says one today -- the
    ///   input that is missing, and none is guessed.
    ///
    /// The first two hold one exception, the same for both, written once --
    /// the distribution's word on its build -- as the coordinator ruled on
    /// review finding 2 on 2026-12-23: "A known exploited vulnerability is
    /// urgent, unless the distribution's record says our build is not
    /// affected or the entry is `unimportant` there. The finding is still
    /// shown, with that reason; it doesn't fail the scan. Same rule as the
    /// CVSS branch, one function." The advisory step has no false positives
    /// (Q-567, decision 0162), and the distribution's verdict on its own
    /// build is how a listing or a score of code it does not build is told
    /// from one that matters -- CVE-2008-3844, the trojaned OpenSSH of Red
    /// Hat's, scores 9.3 and is no vulnerability of Debian's. Such a finding
    /// is still listed, with the reason ([`Self::exception`]).
    ///
    /// Malicious code holds no exception: it is no question of how a
    /// distribution builds a package -- the package itself is the attack,
    /// on whoever builds with it, and no distribution's record speaks of a
    /// crate of `crates.io`.
    ///
    /// The thresholds live here and nowhere else ([`Self::urgent_by`]).
    #[must_use]
    pub fn urgent(&self) -> bool {
        !self.urgent_by().is_empty()
    }

    /// Who makes it urgent ([`Self::urgent`]), each by the source of its
    /// rating, as the intake's rule 2 weighs a rating
    /// ([`atomos_intake::rule::Line::independent`]): CISA for a KEV
    /// listing; for a score of [`URGENT_SCORE`] or more, the maker of the
    /// assessment that rates it ([`Cvss::rater`]) and NVD besides where its
    /// own assessment scores so too ([`Self::nvd`]); and the database that
    /// records malicious code for that. None where it is not urgent: who
    /// rates it is asked only of what is urgent, so that `urgent()` stays
    /// the one predicate.
    #[must_use]
    pub fn urgent_by(&self) -> Vec<Rater> {
        let mut by = Vec::new();
        if self.distribution_exception().is_none() {
            if self.exploited.is_some() {
                by.push(Rater::Kev);
            }
            if let Some(cvss) = self.urgent_score() {
                let rater = cvss.rater();
                let by_nvd = self
                    .nvd
                    .as_ref()
                    .is_some_and(|nvd| nvd.score >= URGENT_SCORE);
                if by_nvd && rater != Rater::Nvd {
                    by.push(Rater::Nvd);
                }
                by.push(rater);
            }
        }
        if self.malicious() {
            by.push(Rater::MaliciousCode(MALICIOUS.to_owned()));
        }
        by
    }

    /// Why it is not urgent though a KEV listing or a CVSS score of
    /// [`URGENT_SCORE`] or more stands for it: what was said of it, and the
    /// distribution's word on its build that outweighs it
    /// ([`Self::urgent`]). None where nothing stands for it, where nothing
    /// outweighs it, and for malicious code, urgent whatever is said.
    #[must_use]
    pub fn exception(&self) -> Option<String> {
        let reason = self.distribution_exception()?;
        if self.malicious() {
            return None;
        }
        let listed = self
            .exploited
            .as_ref()
            .map(|exploited| format!("listed in CISA's catalogue since {}", exploited.added));
        let scored = self
            .urgent_score()
            .map(|cvss| format!("a CVSS score of {}.{}", cvss.score / 10, cvss.score % 10));
        let said: Vec<String> = listed.into_iter().chain(scored).collect();
        (!said.is_empty()).then(|| format!("{}, and not urgent: {reason}", said.join(", ")))
    }

    /// What the distribution's record says of its build that outweighs a
    /// KEV listing and a CVSS score alike, the one exception of
    /// [`Self::urgent`]: Debian's security team holds it `unimportant` for
    /// Debian's build. Its other word of the kind, that the release is not
    /// affected -- resolved at `0`, or at a version the image holds or
    /// passed -- never reaches here: such an issue is no finding at all,
    /// listed in KEV or not, and OSV's records of an issue the tracker assesses are not read
    /// over its verdict ([`crate::matching`]).
    fn distribution_exception(&self) -> Option<&'static str> {
        self.debian
            .as_ref()
            .is_some_and(|debian| debian.urgency == Urgency::Unimportant)
            .then_some("Debian holds it unimportant for its build")
    }

    /// Whether it is malicious code: a package published to attack whoever
    /// builds with it, OpenSSF's record of it or one RustSec files as
    /// `malicious` -- an error of the advisory step's, which no
    /// acknowledgement passes (evening item 4.9).
    #[must_use]
    pub fn malicious(&self) -> bool {
        self.advisory
            .as_ref()
            .is_some_and(|advisory| advisory.malicious)
    }

    /// The assessment that rates it, where its score is [`URGENT_SCORE`]
    /// or more.
    fn urgent_score(&self) -> Option<&Cvss> {
        self.assessed().filter(|cvss| cvss.score >= URGENT_SCORE)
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
}

/// A vulnerability as the one upstream watch's intake rule weighs a release
/// that fixes it (roadmap M24.9): by its name, and severe exactly where
/// [`Vulnerability::urgent`] says -- a KEV listing or a CVSS score of
/// [`URGENT_SCORE`] or more that no distribution's word outweighs, or
/// malicious code -- so that the rule holds no threshold of its own and a
/// caller none of its; each by the source of its rating
/// ([`Vulnerability::urgent_by`]), so that the rule takes at once only
/// what a source other than the project rates severe (rule 2 as amended
/// 2026-12-30, the owner's D-20261230-0003).
impl atomos_intake::rule::Finding for Vulnerability {
    fn id(&self) -> &str {
        &self.id
    }

    fn severe_by(&self) -> Vec<Rater> {
        self.urgent_by()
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
    pub rating: Option<Rating>,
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
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use atomos_intake::rule::Rater;

    use super::{
        Advisory, Affected, Cvss, Debian, Maintenance, Rating, Status, URGENT_SCORE, Vulnerability,
    };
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

    /// Verifies: REQ-DEP-15, REQ-DEP-16. A release that fixes a
    /// vulnerability is taken at once where the scan's own rule calls it
    /// urgent by a source other than the project -- a KEV listing, NVD's
    /// score of 9.0, another numbering authority's -- and held its week
    /// where it does not, at 8.9, and where the score of 9.0 is the
    /// project's own: by its own numbering authority, by GitHub's, which
    /// publishes a repository's maintainers' rating as it stands, or by
    /// GitHub's database (roadmap M24.9; archreview of onewatch, finding 6;
    /// rule 2 as amended 2026-12-30, the study intakecare's finding 10).
    /// Technique: boundary values of the score; partition by the source of
    /// the rating. Oracle: the intake's rules 1 and 2.
    #[test]
    fn the_intake_takes_a_fix_at_once_where_a_source_other_than_the_project_rates_it_urgent() {
        use atomos_intake::rule::{Cadence, Finding, Intake, Line, Release, due};
        use atomos_intake::version::{Depth, read};
        use jiff::civil::date;

        let line = Line {
            cadence: Cadence::Series,
            pinned: read("9.2").expect("a version"),
            depth: Depth::TWO,
            odd_minors: false,
            ceiling: None,
            authorities: ["openssh.example".to_owned()].into(),
        };
        let release = Release {
            version: read("9.3").expect("a version"),
            published: date(2026, 12, 1),
            series_opened: date(2026, 12, 1),
        };
        let today = date(2026, 12, 2);
        let scored = |source: &str, score| {
            let mut found = vulnerability();
            found.cvss = Cvss::of(&[Assessment {
                source: source.to_owned(),
                ..assessment("3.1", score, false)
            }]);
            found
        };
        let mut kev = vulnerability();
        kev.exploited = Some(listed());
        let mut critical = vulnerability();
        critical.cvss = Cvss::of(&[assessment("3.1", URGENT_SCORE, true)]);
        let another = scored("secalert@redhat.example", URGENT_SCORE);
        for (fixed, rater) in [
            (&kev, Rater::Kev),
            (&critical, Rater::Nvd),
            (&another, Rater::Authority("redhat.example".to_owned())),
        ] {
            assert_eq!(fixed.id(), "CVE-2024-6387");
            assert_eq!(
                due(&line, &release, &[fixed as &dyn Finding], today),
                Intake::Take {
                    due: date(2026, 12, 1),
                    fast_lane: Some(rater),
                },
                "{fixed:?}"
            );
        }
        let mut high = vulnerability();
        high.cvss = Cvss::of(&[assessment("3.1", URGENT_SCORE - 1, true)]);
        let own = scored("security@openssh.example", URGENT_SCORE);
        let github = scored("github.com", URGENT_SCORE);
        let mut database = vulnerability();
        database.advisory = Some(Advisory {
            cvss: Some(Cvss {
                version: "3.1".to_owned(),
                vector: "CVSS:3.1/x".to_owned(),
                score: URGENT_SCORE,
                source: "GHSA-1".to_owned(),
                primary: false,
            }),
            ..Advisory::default()
        });
        for (held, urgent) in [
            (&high, false),
            (&own, true),
            (&github, true),
            (&database, true),
        ] {
            assert_eq!(held.urgent(), urgent, "{held:?}");
            assert_eq!(
                due(&line, &release, &[held as &dyn Finding], today),
                Intake::Hold {
                    until: date(2026, 12, 8),
                },
                "{held:?}"
            );
        }
    }

    /// Verifies: REQ-DEP-16. NVD's own rating is read beside the one that
    /// rates a finding: GitHub's advisory scores it CVSS 4.0 at 9.3 and NVD
    /// 3.1 at 9.8, or the project's own numbering authority 4.0 at 9.3 and
    /// NVD 3.1 at 9.8 -- the newer version's assessment rates it, and NVD,
    /// a source other than the project, takes the release at once; where
    /// NVD's own scores 8.9 the release waits its week. Technique:
    /// partition by who scored which version; boundary of NVD's score.
    /// Oracle: rule 2 as amended 2026-12-30; the review of fastlane,
    /// finding 1.
    #[test]
    fn nvd_s_own_rating_is_read_beside_a_newer_one_of_another() {
        use atomos_intake::rule::{Cadence, Finding, Intake, Line, Release, due};
        use atomos_intake::version::{Depth, read};
        use jiff::civil::date;

        let line = Line {
            cadence: Cadence::Series,
            pinned: read("9.2").expect("a version"),
            depth: Depth::TWO,
            odd_minors: false,
            ceiling: None,
            authorities: ["openssh.example".to_owned()].into(),
        };
        let release = Release {
            version: read("9.3").expect("a version"),
            published: date(2026, 12, 1),
            series_opened: date(2026, 12, 1),
        };
        let today = date(2026, 12, 2);
        let nvd = |score| assessment("3.1", score, true);
        let project = Assessment {
            source: "security@openssh.example".to_owned(),
            ..assessment("4.0", 93, false)
        };
        let github = |found: &mut Vulnerability| {
            found.advisory = Some(Advisory {
                cvss: Some(Cvss {
                    version: "4.0".to_owned(),
                    vector: "CVSS:4.0/x".to_owned(),
                    score: 93,
                    source: "GHSA-1".to_owned(),
                    primary: false,
                }),
                ..Advisory::default()
            });
        };
        for (score, taken) in [(URGENT_SCORE + 8, true), (URGENT_SCORE - 1, false)] {
            let assessments = [nvd(score), project.clone()];
            let mut by_the_project = vulnerability();
            by_the_project.cvss = Cvss::of(&assessments);
            by_the_project.nvd = Cvss::of_nvd(&assessments);
            assert_eq!(
                by_the_project.cvss.as_ref().map(Cvss::rater),
                Some(Rater::Authority("openssh.example".to_owned()))
            );
            let mut by_github = vulnerability();
            by_github.cvss = Cvss::of(&[nvd(score)]);
            by_github.nvd = Cvss::of_nvd(&[nvd(score)]);
            github(&mut by_github);
            for found in [&by_the_project, &by_github] {
                assert!(found.urgent(), "{found:?}");
                let said = due(&line, &release, &[found as &dyn Finding], today);
                if taken {
                    assert_eq!(
                        said,
                        Intake::Take {
                            due: date(2026, 12, 1),
                            fast_lane: Some(Rater::Nvd),
                        },
                        "{found:?}"
                    );
                } else {
                    assert_eq!(
                        said,
                        Intake::Hold {
                            until: date(2026, 12, 8),
                        },
                        "{found:?}"
                    );
                }
            }
        }
        // NVD's own of the newest version it made one in; another's marked
        // `Primary`, and none at all, give none.
        let older = assessment("3.0", 50, true);
        assert_eq!(
            Cvss::of_nvd(&[older, nvd(98), project.clone()]).map(|cvss| cvss.version),
            Some("3.1".to_owned())
        );
        let marked = Assessment {
            primary: true,
            ..project
        };
        assert_eq!(Cvss::of_nvd(&[marked]), None);
        assert_eq!(Cvss::of_nvd(&[]), None);
    }

    /// Verifies: REQ-DEP-16. Who made an assessment, as the intake weighs
    /// it: NVD by its own (`Primary` and of NVD's source), a numbering
    /// authority by the domain its source names or the identifier whole --
    /// one the feed marks `Primary` among them -- a forge's authority as the
    /// project itself, GitHub's database by its record; and who makes a
    /// vulnerability urgent: KEV, the assessment's maker, the record of
    /// malicious code -- KEV and the score not where Debian holds it
    /// unimportant, malicious code whatever is said. Technique: partition.
    /// Oracle: rule 2 as amended 2026-12-30; [`Vulnerability::urgent`].
    #[test]
    fn each_rating_is_said_by_its_source() {
        let cvss = |source: &str, primary| Cvss {
            version: "3.1".to_owned(),
            vector: "CVSS:3.1/x".to_owned(),
            score: URGENT_SCORE,
            source: source.to_owned(),
            primary,
        };
        for (source, primary, rater) in [
            ("nvd.nist.gov", true, Rater::Nvd),
            ("nist.gov", true, Rater::Nvd),
            // Marked `Primary` of another's source: the source decides.
            (
                "psirt@vendor.example",
                true,
                Rater::Authority("vendor.example".to_owned()),
            ),
            (
                "nvd.nist.gov",
                false,
                Rater::Authority("nvd.nist.gov".to_owned()),
            ),
            ("gitlab.com", false, Rater::Project),
            (
                "psirt@vendor.example",
                false,
                Rater::Authority("vendor.example".to_owned()),
            ),
            (
                "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
                false,
                Rater::Authority("416baaa9-dc9f-4396-8d5f-8c081fb06d67".to_owned()),
            ),
            ("github.com", false, Rater::Project),
            (
                "GHSA-43w2-9j62-hq99",
                false,
                Rater::Database("GitHub's GHSA-43w2-9j62-hq99".to_owned()),
            ),
        ] {
            assert_eq!(cvss(source, primary).rater(), rater, "{source}");
        }
        let mut found = vulnerability();
        assert_eq!(found.urgent_by(), []);
        found.exploited = Some(listed());
        found.cvss = Some(cvss("nvd.nist.gov", true));
        found.advisory = Some(Advisory {
            malicious: true,
            ..Advisory::default()
        });
        assert_eq!(
            found.urgent_by(),
            [
                Rater::Kev,
                Rater::Nvd,
                Rater::MaliciousCode("OpenSSF's or RustSec's record of malicious code".to_owned()),
            ]
        );
        found.debian = Some(Debian {
            urgency: Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        assert_eq!(
            found.urgent_by(),
            [Rater::MaliciousCode(
                "OpenSSF's or RustSec's record of malicious code".to_owned()
            )]
        );
        assert!(found.urgent());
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
                fork: None,
                binaries: ["openssh-server".to_owned()].into(),
                carried_by: BTreeSet::new(),
                declared_by: std::collections::BTreeSet::new(),
            },
            status: Status::Fixable,
            fixed: Some("1:9.7p1-7".to_owned()),
            rating: Rating::Unknown,
            cvss: None,
            nvd: None,
            exploited: None,
            epss: None,
            debian: None,
            advisory: None,
            description: "a race".to_owned(),
            sources: ["debian-security-tracker".to_owned()].into(),
            statements: Vec::new(),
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
        assert_eq!(chosen.rating(), Rating::Critical);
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
            ("3.1", 0, Rating::Negligible),
            ("3.1", 1, Rating::Low),
            ("3.1", 39, Rating::Low),
            ("3.1", 40, Rating::Medium),
            ("4.0", 69, Rating::Medium),
            ("3.0", 70, Rating::High),
            ("3.1", 89, Rating::High),
            ("3.1", 90, Rating::Critical),
            ("4.0", 100, Rating::Critical),
            ("2.0", 100, Rating::High),
            ("2.0", 50, Rating::Medium),
        ] {
            let cvss = Cvss::of(&[assessment(version, score, true)]).expect("one");
            assert_eq!(cvss.rating(), rated, "{version} {score}");
        }
    }

    #[test]
    fn the_rating_is_debians_unimportant_else_cvss_else_debians_urgency() {
        let mut found = vulnerability();
        assert_eq!(found.judged(), Rating::Unknown, "nobody said");
        for (urgency, judged) in [
            (Urgency::High, Rating::High),
            (Urgency::Medium, Rating::Medium),
            (Urgency::Low, Rating::Low),
            (Urgency::Unassigned, Rating::Unknown),
            (Urgency::EndOfLife, Rating::Unknown),
            (Urgency::Unimportant, Rating::Negligible),
        ] {
            found.debian = Some(Debian {
                urgency,
                scope: None,
                no_advisory: None,
            });
            assert_eq!(found.judged(), judged, "{urgency:?}");
        }
        found.cvss = Cvss::of(&[assessment("3.1", 98, true)]);
        assert_eq!(found.judged(), Rating::Negligible, "Debian's word stands");
        found.debian = Some(Debian {
            urgency: Urgency::Low,
            scope: Some(Scope::Remote),
            no_advisory: None,
        });
        assert_eq!(found.judged(), Rating::Critical, "CVSS before an urgency");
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
        found.advisory = Some(advised(Some(Rating::Low), false, false));
        assert_eq!(found.judged(), Rating::Low, "GitHub's, NVD having none");
        found.cvss = Some(Cvss {
            version: "3.1".to_owned(),
            vector: "CVSS:3.1/AV:N".to_owned(),
            score: 75,
            source: "nvd.nist.gov".to_owned(),
            primary: true,
        });
        assert_eq!(found.judged(), Rating::High, "NVD's before GitHub's");
        found.advisory = Some(advised(None, true, false));
        assert_eq!(
            found.judged(),
            Rating::Critical,
            "malicious, whatever NVD says"
        );
        found.debian = Some(Debian {
            urgency: Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        assert_eq!(
            found.judged(),
            Rating::Negligible,
            "Debian's word on its build"
        );
        // Two records of one vulnerability: the more severe rating, and
        // what either says.
        let together = advised(Some(Rating::Medium), false, true).with(&advised(
            Some(Rating::High),
            true,
            false,
        ));
        assert_eq!(together, advised(Some(Rating::High), true, true));
        assert_eq!(
            advised(Some(Rating::High), false, false).with(&advised(
                Some(Rating::Medium),
                false,
                false
            )),
            advised(Some(Rating::High), false, false),
            "the graver kept where it is the first"
        );
        assert_eq!(
            advised(None, false, false).with(&advised(Some(Rating::Low), false, false)),
            advised(Some(Rating::Low), false, false)
        );
        assert_eq!(
            advised(Some(Rating::Low), false, false).with(&advised(None, false, false)),
            advised(Some(Rating::Low), false, false)
        );
    }

    /// GitHub's record `id` of the vectors `vectors`.
    fn github(id: &str, vectors: &[&str]) -> atomos_security_documents::osv::Record {
        let severity: Vec<atomos_json::Value> = vectors
            .iter()
            .map(|vector| {
                let kind = if vector.starts_with("CVSS:4.0/") {
                    "CVSS_V4"
                } else {
                    "CVSS_V3"
                };
                atomos_json::json!({"type": kind, "score": vector})
            })
            .collect();
        atomos_security_documents::osv::read(
            atomos_json::json!({"id": id, "modified": "2026-12-22T00:00:00Z", "severity": severity})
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
                primary: false,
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
            atomos_json::json!({"id": "GHSA-6", "severity": [{"type": "Ubuntu", "score": critical}]})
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
                primary: false,
            }),
            ..Advisory::default()
        };
        assert_eq!(scored(75).with(&scored(98)), scored(98));
        assert_eq!(scored(98).with(&scored(75)), scored(98));
        assert_eq!(Advisory::default().with(&scored(75)), scored(75));
        assert_eq!(scored(75).with(&Advisory::default()), scored(75));
    }

    #[test]
    fn a_crate_is_urgent_by_its_cvss_or_as_malicious_and_by_github_s_word_alone_never() {
        // Requirement: GitHub's rating alone ranks a finding and never
        // makes it urgent; GitHub's vector scored, NVD's CVSS and
        // malicious code do (decision 0287, the owner's words of
        // 2026-12-23 04:01). Technique: each source of a critical rating
        // alone. Oracle: the rule.
        let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let mut found = vulnerability();
        found.advisory = Some(Advisory {
            rating: Some(Rating::Critical),
            ..Advisory::default()
        });
        found.rating = found.judged();
        assert_eq!(found.rating, Rating::Critical, "ranked critical");
        assert!(!found.urgent(), "GitHub's word alone holds nothing back");
        found.exploited = Some(Exploited {
            added: "2024-07-01".to_owned(),
            due: None,
            ransomware: false,
        });
        assert!(found.urgent(), "exploited in the wild, whoever rates it");
        found.exploited = None;
        found.advisory = Some(Advisory {
            cvss: Cvss::of_github(&github("GHSA-1", &[critical])),
            rating: Some(Rating::Low),
            ..Advisory::default()
        });
        found.rating = found.judged();
        assert_eq!(found.rating, Rating::Critical, "the vector before the word");
        assert!(found.urgent(), "a CVSS score of 9.8");
        found.advisory = Some(Advisory {
            rating: Some(Rating::Critical),
            malicious: true,
            ..Advisory::default()
        });
        found.rating = found.judged();
        assert!(found.urgent(), "malicious code");
        found.advisory = Some(Advisory {
            rating: Some(Rating::Critical),
            ..Advisory::default()
        });
        found.cvss = Cvss::of(&[assessment("3.1", 98, true)]);
        found.rating = found.judged();
        assert!(found.urgent(), "NVD's CVSS");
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
        found.rating = found.judged();
        assert!(found.urgent(), "a 9.8 of 3.1, NVD's 2.0 high");
        found.cvss = Cvss::of(&[assessment("3.1", 75, true)]);
        assert_eq!(
            found.assessed().map(|cvss| cvss.source.as_str()),
            Some("nvd.nist.gov"),
            "of one version, NVD's"
        );
        assert_eq!(found.judged(), Rating::High);
        found.cvss = Cvss::of(&[assessment("4.0", 75, true)]);
        assert_eq!(found.judged(), Rating::High, "NVD's newer");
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
            rating: Some(Rating::Critical),
            ..Advisory::default()
        });
        let said = Maintenance::of(found.clone(), "unmaintained".to_owned());
        assert_eq!(
            atomos_json::to_value(&said).expect("JSON"),
            atomos_json::json!({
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
            atomos_json::to_value(Maintenance::of(found, "notice".to_owned())).expect("JSON");
        assert!(written.get("rating").is_none() && written.get("fixed").is_none());
    }

    /// Every rating, in the order of the severity it maps to, the least
    /// first; `Unknown` beside them, on no scale.
    const KNOWN: [Rating; 5] = [
        Rating::Negligible,
        Rating::Low,
        Rating::Medium,
        Rating::High,
        Rating::Critical,
    ];

    /// CISA's entry of a vulnerability it lists as exploited.
    fn listed() -> Exploited {
        Exploited {
            added: "2024-07-01".to_owned(),
            due: None,
            ransomware: false,
        }
    }

    #[test]
    fn each_rating_maps_to_one_severity_and_one_word_of_every_format() {
        // Requirement: one table maps a source's rating onto atomos's one
        // severity, SARIF 2.1.0's level, OCSF 1.x's severity_id, CycloneDX
        // 1.6's severity and the journal's priority; an unknown rating is a
        // warning when in doubt (Q-479). Technique: every rating, a row
        // each. Oracle: the formats' specifications (SARIF 3.27.10, OCSF's
        // severity_id enumeration, CycloneDX's severity enumeration, RFC
        // 5424 6.2.1).
        use atomos_catalogue::Severity;
        let rows = [
            (
                Rating::Critical,
                Severity::Critical,
                "error",
                5,
                "critical",
                2,
            ),
            (Rating::High, Severity::High, "error", 4, "high", 3),
            (Rating::Medium, Severity::Medium, "warning", 3, "medium", 4),
            (Rating::Low, Severity::Low, "note", 2, "low", 5),
            (Rating::Negligible, Severity::Low, "none", 1, "none", 6),
            (
                Rating::Unknown,
                Severity::Medium,
                "warning",
                0,
                "unknown",
                4,
            ),
        ];
        for (rating, severity, sarif, ocsf, cyclonedx, priority) in rows {
            let mapped = rating.mapped();
            assert_eq!(
                (
                    mapped.severity,
                    mapped.sarif_level,
                    mapped.ocsf_severity_id,
                    mapped.cyclonedx_severity,
                    mapped.journal_priority
                ),
                (severity, sarif, ocsf, cyclonedx, priority),
                "{rating:?}"
            );
        }
    }

    #[test]
    fn a_known_rating_s_ocsf_severity_is_its_journal_priority_s() {
        // Requirement (decision 0356): one pairing of the journal's
        // priorities with OCSF's severities, which a security event shipped
        // to a SIEM is classed by too -- a finding and an event of one
        // priority are of one severity. Unknown alone is OCSF's own 0.
        for rating in KNOWN {
            let mapped = rating.mapped();
            let priority = atomos_journal::Priority::of_level(mapped.journal_priority)
                .unwrap_or_else(|| panic!("{rating:?}: a priority"));
            assert_eq!(
                mapped.ocsf_severity_id,
                priority.ocsf_severity(),
                "{rating:?}"
            );
        }
        assert_eq!(Rating::Unknown.mapped().ocsf_severity_id, 0);
    }

    #[test]
    fn a_worse_rating_never_maps_to_a_lesser_severity_or_a_less_urgent_word() {
        // Requirement: the mapping is monotone -- a worse rating never maps
        // to a lesser severity, SARIF level, OCSF id or CycloneDX word, nor
        // to a higher (less urgent) journal priority. Technique: property,
        // checked exhaustively over every ordered pair of the known
        // ratings. Oracle: each format's own order.
        let sarif = |level: &str| {
            ["none", "note", "warning", "error"]
                .iter()
                .position(|word| *word == level)
        };
        let cyclonedx = |word: &str| {
            ["none", "info", "low", "medium", "high", "critical"]
                .iter()
                .position(|step| *step == word)
        };
        for (less, lesser) in KNOWN.iter().enumerate() {
            for worse in &KNOWN[less..] {
                let (one, other) = (lesser.mapped(), worse.mapped());
                assert!(other.severity >= one.severity, "{lesser:?} {worse:?}");
                assert!(
                    sarif(other.sarif_level) >= sarif(one.sarif_level),
                    "{lesser:?} {worse:?}"
                );
                assert!(other.ocsf_severity_id >= one.ocsf_severity_id);
                assert!(
                    cyclonedx(other.cyclonedx_severity) >= cyclonedx(one.cyclonedx_severity),
                    "{lesser:?} {worse:?}"
                );
                assert!(other.journal_priority <= one.journal_priority);
            }
        }
        assert!(
            KNOWN
                .iter()
                .all(|rating| sarif(rating.mapped().sarif_level).is_some()
                    && cyclonedx(rating.mapped().cyclonedx_severity).is_some())
        );
    }

    #[test]
    fn a_rating_alone_makes_nothing_urgent_and_cisa_s_catalogue_makes_any_rating_urgent() {
        // Requirement: urgent is KEV, a CVSS score of 9.0 or more,
        // otherwise known exploited, an embargo lifted -- the owner's words
        // of 2026-12-23 04:01; a rating said by no score (GitHub's word,
        // Debian's urgency) is none of them. Technique: partition by
        // rating, listed in KEV or not, of no word of Debian's. Oracle: the
        // owner's words.
        let mut found = vulnerability();
        for rating in KNOWN.into_iter().chain([Rating::Unknown]) {
            found.rating = rating;
            found.exploited = None;
            assert!(!found.urgent(), "{rating:?}, of no score and not listed");
            found.exploited = Some(listed());
            assert!(found.urgent(), "{rating:?}, listed in KEV");
            assert_eq!(found.exception(), None, "{rating:?}: nothing outweighs it");
        }
    }

    /// `urgency`, as Debian's security team says it of a finding.
    fn debian(urgency: Urgency) -> Debian {
        Debian {
            urgency,
            scope: None,
            no_advisory: None,
        }
    }

    #[test]
    fn a_kev_entry_debian_holds_unimportant_is_not_urgent_and_is_shown_with_why() {
        // Requirement: a known exploited vulnerability is urgent unless
        // the distribution's record holds it `unimportant` for its build;
        // the finding is still shown, with that reason, and does not fail
        // the scan (the coordinator's ruling of 2026-12-23 on review
        // finding 2). Technique: the boundary the ruling moves -- a KEV
        // entry of Debian's `unimportant`, of no score and of a score of
        // 9.3 -- and the report it is written in. Oracle: the ruling's
        // words, and the reason written by hand.
        let mut found = vulnerability();
        found.exploited = Some(listed());
        found.debian = Some(debian(Urgency::Unimportant));
        found.rating = found.judged();
        assert_eq!(found.rating, Rating::Negligible);
        assert!(!found.urgent(), "Debian's word on its build outweighs KEV");
        assert_eq!(
            found.exception().as_deref(),
            Some(
                "listed in CISA's catalogue since 2024-07-01, and not urgent: Debian holds it \
                 unimportant for its build"
            )
        );
        found.cvss = Cvss::of(&[assessment("2.0", 93, true)]);
        found.rating = found.judged();
        assert!(
            !found.urgent(),
            "listed and scored 9.3: one exception for both"
        );
        assert_eq!(
            found.exception().as_deref(),
            Some(
                "listed in CISA's catalogue since 2024-07-01, a CVSS score of 9.3, and not \
                 urgent: Debian holds it unimportant for its build"
            )
        );
        // Shown: written with the listing and Debian's word beside it, and
        // counted, but not as urgent.
        let written = atomos_json::to_value(&found).expect("JSON");
        assert_eq!(written["exploited"]["added"], "2024-07-01");
        assert_eq!(written["debian"]["urgency"], "unimportant");
        let counts = crate::report::Counts::of(std::slice::from_ref(&found));
        assert_eq!((counts.negligible, counts.urgent), (1, 0));
    }

    #[test]
    fn a_kev_entry_debian_rates_otherwise_stays_urgent_whatever_it_is_rated() {
        // Requirement: the exception is Debian's `unimportant` alone; a
        // KEV entry of any other word of Debian's, or none, stays urgent
        // (the coordinator's ruling of 2026-12-23 on review finding 2).
        // Technique: every other urgency of the tracker's, and the boundary
        // a rating would wrongly draw -- negligible by a CVSS score of 0.0,
        // which is no word of Debian's. Oracle: the ruling's words.
        let mut found = vulnerability();
        found.exploited = Some(listed());
        for urgency in [
            Urgency::Low,
            Urgency::Medium,
            Urgency::High,
            Urgency::EndOfLife,
            Urgency::Unassigned,
        ] {
            found.debian = Some(debian(urgency));
            found.rating = found.judged();
            assert!(found.urgent(), "{urgency:?}");
            assert_eq!(found.exception(), None, "{urgency:?}");
        }
        found.debian = Some(debian(Urgency::Low));
        found.cvss = Cvss::of(&[assessment("3.1", 0, true)]);
        found.rating = found.judged();
        assert_eq!(found.rating, Rating::Negligible, "a score of 0.0");
        assert!(
            found.urgent(),
            "negligible by its score, not by Debian's word"
        );
        let counts = crate::report::Counts::of(std::slice::from_ref(&found));
        assert_eq!((counts.negligible, counts.urgent), (1, 1));
    }

    #[test]
    fn malicious_code_stays_urgent_whatever_debian_holds_and_says_no_exception() {
        // Requirement: malicious code is urgent -- no distribution's word
        // on its build excepts it, the package itself being the attack
        // (the owner's words of 2026-12-23 04:01, the coordinator's ruling
        // of the same day on review finding 2). Technique: malicious code
        // with every signal the exception outweighs, and Debian's
        // `unimportant`. Oracle: the rule.
        let mut found = vulnerability();
        found.advisory = Some(Advisory {
            malicious: true,
            ..Advisory::default()
        });
        found.debian = Some(debian(Urgency::Unimportant));
        found.rating = found.judged();
        assert!(found.urgent(), "malicious, Debian's unimportant beside it");
        found.exploited = Some(listed());
        found.cvss = Cvss::of(&[assessment("3.1", 98, true)]);
        found.rating = found.judged();
        assert!(found.urgent(), "malicious, listed and scored");
        assert_eq!(found.exception(), None, "no exception is said of it");
    }

    #[test]
    fn a_cvss_score_of_nine_is_urgent_and_eight_point_nine_is_not_of_every_version() {
        // Requirement: a CVSS score of 9.0 or more is urgent (the owner's
        // words of 2026-12-23 04:01), but not where Debian holds it
        // unimportant for its build: the advisory step has no false
        // positives (Q-567, decision 0162) -- the one exception of KEV's
        // too (the coordinator's ruling of 2026-12-23 on review finding 2).
        // Technique: boundary values 8.9 and 9.0 of every version of CVSS
        // -- version 2, which rates nothing critical, too: the score, not
        // its rating -- and the partition unimportant or not. Oracle: the
        // owner's words and the rulings.
        let mut found = vulnerability();
        for version in ["2.0", "3.1", "4.0"] {
            found.cvss = Cvss::of(&[assessment(version, URGENT_SCORE - 1, true)]);
            found.rating = found.judged();
            assert!(!found.urgent(), "{version}: 8.9");
            found.cvss = Cvss::of(&[assessment(version, URGENT_SCORE, true)]);
            found.rating = found.judged();
            assert!(found.urgent(), "{version}: 9.0");
        }
        found.cvss = Cvss::of(&[assessment("2.0", 100, true)]);
        found.rating = found.judged();
        assert_eq!(found.rating, Rating::High, "version 2 rates it high");
        assert!(found.urgent(), "and its 10.0 is urgent");
        found.debian = Some(Debian {
            urgency: Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        found.rating = found.judged();
        assert_eq!(found.rating, Rating::Negligible);
        assert!(
            !found.urgent(),
            "a 10.0 Debian holds unimportant: no false positive"
        );
        assert_eq!(
            found.exception().as_deref(),
            Some("a CVSS score of 10.0, and not urgent: Debian holds it unimportant for its build")
        );
        found.exploited = Some(listed());
        assert!(!found.urgent(), "listed in KEV too: the same exception");
        found.exploited = None;
        found.advisory = Some(Advisory {
            malicious: true,
            ..Advisory::default()
        });
        assert!(found.urgent(), "malicious code, whatever Debian holds");
        found.cvss = None;
        found.debian = None;
        found.rating = found.judged();
        assert!(found.urgent(), "malicious code, of no score");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn urgent_is_monotone_in_the_cvss_score(
            lower in 0u8..=100,
            raise in 0u8..=100,
            version in proptest::sample::select(vec!["2.0", "3.1", "4.0"]),
            kev in proptest::prelude::any::<bool>(),
            malicious in proptest::prelude::any::<bool>(),
            unimportant in proptest::prelude::any::<bool>(),
        ) {
            // Requirement: urgent is monotone in CVSS -- a higher score of
            // the same finding is never less urgent. Technique: property,
            // two scores of one finding over every other input. Oracle:
            // the order of scores.
            let higher = lower.saturating_add(raise).min(100);
            let mut found = vulnerability();
            found.exploited = kev.then(listed);
            found.advisory = Some(Advisory {
                malicious,
                ..Advisory::default()
            });
            found.debian = unimportant.then_some(Debian {
                urgency: Urgency::Unimportant,
                scope: None,
                no_advisory: None,
            });
            found.cvss = Cvss::of(&[assessment(version, lower, true)]);
            found.rating = found.judged();
            let at_lower = found.urgent();
            found.cvss = Cvss::of(&[assessment(version, higher, true)]);
            found.rating = found.judged();
            proptest::prop_assert!(!at_lower || found.urgent());
            proptest::prop_assert_eq!(
                found.urgent(),
                malicious || (!unimportant && (kev || higher >= URGENT_SCORE))
            );
            // A finding a listing or a score stands for and Debian's word
            // outweighs says why, and no other does.
            proptest::prop_assert_eq!(
                found.exception().is_some(),
                !malicious && unimportant && (kev || higher >= URGENT_SCORE)
            );
        }
    }

    #[test]
    fn a_finding_is_written_in_the_api_standards_names_and_values() {
        let mut found = vulnerability();
        found.rating = Rating::Critical;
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
        let written = atomos_json::to_value(&found).expect("JSON");
        assert_eq!(
            written,
            atomos_json::json!({
                "id": "CVE-2024-6387",
                "aliases": [],
                "package": {"ecosystem": "Debian:13", "name": "openssh", "version": "1:9.2p1-2",
                            "binaries": ["openssh-server"], "carried_by": []},
                "status": "fixable",
                "fixed": "1:9.7p1-7",
                "rating": "critical",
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
        let written = atomos_json::to_value(&found).expect("JSON");
        assert_eq!(
            written["debian"],
            atomos_json::json!({"urgency": "end_of_life"})
        );
        assert!(written.get("exploited").is_none() && written.get("epss").is_none());
        for (rating, word) in [
            (Rating::Critical, "critical"),
            (Rating::High, "high"),
            (Rating::Medium, "medium"),
            (Rating::Low, "low"),
            (Rating::Negligible, "negligible"),
            (Rating::Unknown, "unknown"),
        ] {
            assert_eq!(rating.word(), word);
            assert_eq!(atomos_json::to_value(rating).expect("JSON"), word);
            // A person reads the same word, but where nobody has rated it.
            let said = if rating == Rating::Unknown {
                "not rated"
            } else {
                word
            };
            assert_eq!(rating.to_string(), said);
            // Never a word of a machine's verdicts, which share a console
            // with it: one word, one sense (CLI-046).
            assert!(
                atomos_catalogue::status::Verdict::ALL
                    .iter()
                    .all(|verdict| verdict.word() != said),
                "{said}"
            );
        }
        for (status, word) in [
            (Status::Fixable, "fixable"),
            (Status::Unfixed, "unfixed"),
            (Status::Undetermined, "undetermined"),
        ] {
            assert_eq!(status.word(), word);
            assert_eq!(atomos_json::to_value(status).expect("JSON"), word);
        }
    }
}
