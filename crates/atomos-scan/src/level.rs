// SPDX-License-Identifier: Apache-2.0

//! The level the software-advisory step says a finding at -- Q-479's three:
//! a hint never holds the image back, a warning holds it until the machine's
//! file acknowledges it with a reason, an error holds it whatever is written
//! ([decision 0162](../../../docs/decisions/0162-one-software-advisory-step.md))
//! -- and the severity it has on the machine the image is of, which the
//! risk analysis weighs (Q-338, Q-617), never the rating a source gives it
//! alone.
//!
//! One function levels every vulnerability ([`levelled`]), in this order:
//!
//! 1. **Malicious code is an error** (evening item 4.9, Q9): the component
//!    itself is the attack, and no reason makes it right.
//! 2. **Urgent is a warning**, on every machine: the owner's one definition
//!    of a severe vulnerability ([`Vulnerability::urgent`], 2026-12-23
//!    04:01), weighed as critical by its own impact.
//! 3. **What is rated `negligible` is a hint** -- what its distribution
//!    holds unimportant for its build, or what a CVSS score of 0.0 says
//!    harms nothing --, weighed low on every machine: there is no flaw for
//!    an exposure to raise, and the step has no false positives (Q-567).
//! 4. **What a released version mends is a warning**: the image holds a
//!    version older than the fix, which a newer build takes -- weaker than
//!    the standard (Q-479).
//! 5. **What the risk analysis weighs high or critical on this machine is a
//!    warning** -- its rating's severity raised by the machine's exposure and
//!    held against its project's scale ([`Weighing::weighed`]); **the rest is
//!    a hint**: the same unfixed flaw is a hint on a household's laptop and a
//!    warning on a large organisation's gateway (Q-338).

use atomos_catalogue::Severity;
use atomos_config::risk::{self, Tier};
use atomos_config::schema::Config;

use crate::finding::{Rating, Status, Vulnerability};

/// Q-479's three levels, the least first, written by their words
/// ([`Level::word`], the one spelling a report writes and serialises).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(into = "&'static str")]
pub enum Level {
    /// Said, and holding nothing back: Q-479's info.
    Hint,
    /// Holding the image back until the machine's file acknowledges it with
    /// a reason.
    Warning,
    /// Holding the image back whatever is written.
    Error,
}

impl Level {
    /// The word a report writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Hint => "hint",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

impl From<Level> for &'static str {
    fn from(level: Level) -> Self {
        level.word()
    }
}

/// What a finding of a machine's image is weighed against: how exposed the
/// machine is, by the risk analysis of its configuration
/// ([`risk::assess`]), and how many depend on its project ([`Tier`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Weighing {
    /// What is at stake on the machine, before its project's scale.
    pub exposure: Severity,
    /// Its project's scale.
    pub tier: Tier,
}

impl Weighing {
    /// The weighing of an image no machine's file is named for: the most
    /// exposed machine of the largest project -- a warning when in doubt
    /// (Q-479).
    pub const UNKNOWN: Self = Self {
        exposure: Severity::Critical,
        tier: Tier::Large,
    };

    /// The weighing of the machine `config` describes.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            exposure: risk::assess(config).level,
            tier: config.scale.tier(),
        }
    }

    /// The severity, on this machine, of a finding of the impact `impact`:
    /// the risk analysis's one matrix ([`risk::severity`]), the impact raised
    /// by the machine's exposure ([`risk::exposed`]).
    #[must_use]
    pub fn weighed(self, impact: Severity) -> Severity {
        risk::severity(risk::exposed(impact, self.exposure), self.tier)
    }
}

/// A vulnerability's level and its severity on a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Levelled {
    /// Its level.
    pub level: Level,
    /// Its severity on the machine: what orders what a person mends first.
    pub severity: Severity,
}

/// The level and the severity of `vulnerability` on the machine `weighing`
/// weighs: the one place both are decided (the module's rules, in their
/// order).
#[must_use]
pub fn levelled(vulnerability: &Vulnerability, weighing: Weighing) -> Levelled {
    let urgent = vulnerability.urgent();
    if !urgent && vulnerability.rating == Rating::Negligible {
        return Levelled {
            level: Level::Hint,
            severity: Severity::Low,
        };
    }
    let impact = if urgent {
        Severity::Critical
    } else {
        vulnerability.rating.mapped().severity
    };
    let severity = weighing.weighed(impact);
    let level = if vulnerability.malicious() {
        Level::Error
    } else if urgent || vulnerability.status == Status::Fixable || severity >= Severity::High {
        Level::Warning
    } else {
        Level::Hint
    };
    Levelled { level, severity }
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::Severity;
    use atomos_config::risk::Tier;

    use super::{Level, Levelled, Weighing, levelled};
    use crate::feeds::kev::Exploited;
    use crate::feeds::tracker::Urgency;
    use crate::finding::{Advisory, Cvss, Debian, Rating, Status, Vulnerability};

    /// A household's laptop: nothing reaches it, few depend on it.
    const HOUSEHOLD: Weighing = Weighing {
        exposure: Severity::Low,
        tier: Tier::Micro,
    };

    /// A large organisation's gateway: the internet reaches it, many depend
    /// on it.
    const GATEWAY: Weighing = Weighing {
        exposure: Severity::Critical,
        tier: Tier::Large,
    };

    fn rated(rating: Rating, status: Status) -> Vulnerability {
        Vulnerability {
            rating,
            status,
            fixed: (status == Status::Fixable).then(|| "1:9.7p1-7".to_owned()),
            ..crate::finding::tests::vulnerability()
        }
    }

    fn exploited(mut vulnerability: Vulnerability) -> Vulnerability {
        vulnerability.exploited = Some(Exploited {
            added: "2024-07-01".to_owned(),
            due: None,
            ransomware: false,
        });
        vulnerability
    }

    fn malicious() -> Vulnerability {
        Vulnerability {
            advisory: Some(Advisory {
                malicious: true,
                ..Advisory::default()
            }),
            ..rated(Rating::Critical, Status::Unfixed)
        }
    }

    #[test]
    fn a_level_is_said_in_q_479_s_words_the_least_first() {
        assert_eq!(
            [Level::Hint, Level::Warning, Level::Error].map(Level::word),
            ["hint", "warning", "error"]
        );
        assert!(Level::Hint < Level::Warning && Level::Warning < Level::Error);
    }

    #[test]
    fn each_rule_levels_its_partition_on_every_machine_it_holds_for() {
        // Requirement: Q-479's three levels from the risk analysis (Q-338),
        // never from the source's rating alone (decision 0162, roadmap
        // M4.82): malicious code an error (evening item 4.9), the urgent a
        // warning everywhere (the owner, 2026-12-23 04:01), the negligible
        // a hint (Q-567: no false positives), the mended a warning, and the
        // rest by its weight on the machine. Technique: equivalence
        // partitioning, one finding of each rule on two machines at the ends
        // of the risk analysis. Oracle: the module's rules.
        let level =
            |vulnerability: &Vulnerability, weighing| levelled(vulnerability, weighing).level;
        for weighing in [HOUSEHOLD, GATEWAY] {
            assert_eq!(level(&malicious(), weighing), Level::Error);
            assert_eq!(
                level(&exploited(rated(Rating::Low, Status::Unfixed)), weighing),
                Level::Warning,
                "listed in KEV, whatever its rating"
            );
            assert_eq!(
                level(&rated(Rating::Negligible, Status::Fixable), weighing),
                Level::Hint,
                "negligible, though a version mends it"
            );
            assert_eq!(
                level(&rated(Rating::Low, Status::Fixable), weighing),
                Level::Warning,
                "a released version mends it"
            );
        }
        // The same unfixed flaw, weighed by the machine.
        for (rating, household, gateway) in [
            (Rating::Critical, Level::Warning, Level::Warning),
            (Rating::High, Level::Hint, Level::Warning),
            (Rating::Medium, Level::Hint, Level::Warning),
            (Rating::Unknown, Level::Hint, Level::Warning),
            (Rating::Low, Level::Hint, Level::Warning),
        ] {
            for status in [Status::Unfixed, Status::Undetermined] {
                let unfixed = rated(rating, status);
                assert_eq!(
                    level(&unfixed, HOUSEHOLD),
                    household,
                    "{rating:?} {status:?}"
                );
                assert_eq!(level(&unfixed, GATEWAY), gateway, "{rating:?} {status:?}");
            }
        }
    }

    #[test]
    fn the_urgent_are_weighed_critical_and_the_distribution_s_word_outweighs_a_score() {
        // Requirement: "KEV-with-fix ranks first" (the owner's fleet part 4,
        // decision 0162): the urgent weigh as much as anything can on the
        // machine; and what Debian holds unimportant for its build is no
        // urgent finding though it scores 9.3 (CVE-2008-3844; the
        // coordinator's ruling of 2026-12-23 on findingsmodel). Technique:
        // boundary of the urgent score. Oracle: the risk matrix.
        let mut scored = rated(Rating::Critical, Status::Unfixed);
        scored.cvss = Some(Cvss {
            version: "2.0".to_owned(),
            vector: String::new(),
            score: 93,
            source: "nvd.nist.gov".to_owned(),
            primary: true,
        });
        assert_eq!(
            levelled(&scored, HOUSEHOLD),
            Levelled {
                level: Level::Warning,
                severity: Severity::High
            }
        );
        assert_eq!(levelled(&scored, GATEWAY).severity, Severity::Critical);
        scored.debian = Some(Debian {
            urgency: Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        scored.rating = scored.judged();
        assert_eq!(
            levelled(&scored, GATEWAY),
            Levelled {
                level: Level::Hint,
                severity: Severity::Low
            },
            "its build holds no flaw for the gateway's exposure to raise"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (Q-338: the risk analysis weighs, monotone): a machine
        /// more exposed, or of a larger project, never lowers a finding's
        /// level or its severity -- what holds a household's image back holds
        /// a gateway's.
        #[test]
        fn a_more_exposed_or_larger_machine_never_lowers_a_level(
            rating in 0..6_usize,
            status in 0..3_usize,
            exposure in 0..4_usize,
            tier in 0..4_usize,
            more_exposed in 0..4_usize,
            larger in 0..4_usize,
        ) {
            let ratings = [
                Rating::Critical, Rating::High, Rating::Medium, Rating::Low,
                Rating::Negligible, Rating::Unknown,
            ];
            let statuses = [Status::Fixable, Status::Unfixed, Status::Undetermined];
            let vulnerability = rated(ratings[rating], statuses[status]);
            let less = Weighing {
                exposure: Severity::ALL[exposure],
                tier: Tier::ALL[tier],
            };
            let more = Weighing {
                exposure: Severity::ALL[exposure.max(more_exposed)],
                tier: Tier::ALL[tier.max(larger)],
            };
            let (less, more) = (levelled(&vulnerability, less), levelled(&vulnerability, more));
            proptest::prop_assert!(less.level <= more.level);
            proptest::prop_assert!(less.severity <= more.severity);
            // No machine at all is weighed as the most a machine can be.
            let unknown = levelled(&vulnerability, Weighing::UNKNOWN);
            proptest::prop_assert!(more.level <= unknown.level);
        }
    }

    /// Verifies: REQ-SCAN-148. A level is serialised as the word a report
    /// writes it with, one spelling for both. Technique: exhaustive over the
    /// three levels. Oracle: specification, Q-479's words.
    #[test]
    fn a_level_is_written_as_its_word() {
        for (level, word) in [
            (Level::Hint, "hint"),
            (Level::Warning, "warning"),
            (Level::Error, "error"),
        ] {
            assert_eq!(level.word(), word);
            assert_eq!(
                atomos_json::to_value(level).expect("serialized"),
                atomos_json::json!(word)
            );
        }
    }
}
