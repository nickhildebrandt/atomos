// SPDX-License-Identifier: Apache-2.0

//! What a scan finds, one model for every kind it reports.
//!
//! A finding has a [`Severity`] whatever its kind, so that a scan sorts and
//! judges every finding alike; and each kind is a type of its own, listed
//! in a report's member of its own -- `vulnerabilities` now, and beside it,
//! as the roadmap brings them, a container image's packages and atomos's
//! own crates (M4.4, the same [`Vulnerability`] of another ecosystem), the
//! configuration's findings (M4.5) and the attacker prober's (M4.7). No
//! member is one of several shapes told apart by a field (the API
//! standard's API-022 and API-305).

use std::collections::BTreeSet;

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
    /// Its base score, 0.0 to 10.0.
    #[serde(serialize_with = "tenths")]
    pub score: u8,
    /// Who made it, as NVD names its source: NVD itself, or the CVE's
    /// numbering authority.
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
    /// Its CVSS assessment, where NVD's feed has one.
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
    /// What it is.
    pub description: String,
    /// The feeds that said the package is affected.
    pub sources: BTreeSet<String>,
}

impl Vulnerability {
    /// Its severity, from what is known of it: Debian's `unimportant` makes
    /// it negligible whatever else is said; otherwise its CVSS assessment's
    /// rating, and where there is none, Debian's urgency.
    #[must_use]
    pub fn judged(&self) -> Severity {
        let urgency = self.debian.as_ref().map(|debian| debian.urgency);
        if urgency == Some(Urgency::Unimportant) {
            return Severity::Negligible;
        }
        if let Some(cvss) = &self.cvss {
            return cvss.severity();
        }
        match urgency {
            Some(Urgency::High) => Severity::High,
            Some(Urgency::Medium) => Severity::Medium,
            Some(Urgency::Low) => Severity::Low,
            _ => Severity::Unknown,
        }
    }

    /// Whether it holds a scan to failing (exit 4): critical, as round 16
    /// decided; or known to be exploited in the wild (CISA's KEV) and not
    /// negligible -- the strongest signal of risk there is, which the risk
    /// analysis weighs above any score (Q-338). Debian's `unimportant`
    /// stands even then: the code exploited is not in Debian's build.
    #[must_use]
    pub fn blocking(&self) -> bool {
        self.severity == Severity::Critical
            || (self.exploited.is_some() && self.severity != Severity::Negligible)
    }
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

    use super::{Affected, Cvss, Debian, Severity, Status, Vulnerability};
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
