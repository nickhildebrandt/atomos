// SPDX-License-Identifier: Apache-2.0

//! What a machine's status is said in ([decision
//! 0302](../../../docs/decisions/0302-what-a-machine-says-of-itself.md)):
//! the five [`Verdict`]s a runtime check gives and `atomos status` shows,
//! and the [`Category`]s its items are grouped in: the fifteen of a machine,
//! and `build`, which only the administrator's computer answers.
//!
//! Both live in this leaf, beneath the status model (`atomos-status`) and the
//! runtime checks of this catalogue alike, so that a check's "what to do"
//! for a verdict, the model's judgement and the word the Resource Monitor
//! says of a device are one type, never three. `status::Category` is the status's grouping
//! (decision 0302's word, `atomos status <category>`); the crate's root
//! [`Category`](crate::Category) is what a finding is about (decision
//! 0154): the module's path keeps the two apart.

use std::fmt;
use std::str::FromStr;

/// How a subject stands, judged: one scale for `atomos status`, the fleet's
/// Grafana and the Management Plane's mail, numbered as the metric
/// `atomos_check_state` says it (the research of the dashboards, §3.3:
/// ok 0, hint 1, warning 2, unknown 3, critical 4), so that the worst of
/// several is their `max()`. `Unknown` ranks above `Warning`: what cannot be
/// confirmed fine is never shown so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// As wanted: within every expectation.
    Fine,
    /// Worth knowing, no risk now: an update staged for the next start, a
    /// recommendation.
    Notice,
    /// A risk or a degradation, to be acted on within days: redundancy lost,
    /// a backup late, a certificate expiring.
    Warning,
    /// Not assessable: the source could not be read, or what was read is
    /// older than its bound.
    Unknown,
    /// What should hold does not: a service lost, data at risk, integrity
    /// broken; to be acted on now.
    Fault,
}

impl Verdict {
    /// Every verdict, in the order of its state, fine first.
    pub const ALL: [Self; 5] = [
        Self::Fine,
        Self::Notice,
        Self::Warning,
        Self::Unknown,
        Self::Fault,
    ];

    /// The word the command line, the JSON and the Resource Monitor say it
    /// with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Fine => "fine",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Unknown => "unknown",
            Self::Fault => "fault",
        }
    }

    /// What it means, in one sentence: the definition the command-line
    /// standard's table of words says beside the outcomes of checks
    /// (docs/cli/standard.md, "Outcomes"), a scale of its own.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Fine => "As wanted: within every expectation.",
            Self::Notice => {
                "Worth knowing, no risk now: an update staged for the next start, a \
                 recommendation."
            }
            Self::Warning => {
                "A risk or a degradation, to be acted on within days: redundancy lost, a backup \
                 late, a certificate expiring."
            }
            Self::Unknown => {
                "Not assessable: the source could not be read, or what was read is older than its \
                 bound."
            }
            Self::Fault => {
                "What should hold does not: a service lost, data at risk, integrity broken; to be \
                 acted on now."
            }
        }
    }

    /// Its value of the metric `atomos_check_state`, 0 to 4.
    #[must_use]
    pub fn state(self) -> u8 {
        match self {
            Self::Fine => 0,
            Self::Notice => 1,
            Self::Warning => 2,
            Self::Unknown => 3,
            Self::Fault => 4,
        }
    }

    /// Whether it is a problem a person is shown first: a warning, an
    /// unknown or a fault -- never a notice, which asks nothing of anyone.
    #[must_use]
    pub fn is_problem(self) -> bool {
        matches!(self, Self::Warning | Self::Unknown | Self::Fault)
    }
}

/// A group of a machine's status, in the order the first page of
/// `atomos status` says them (decision 0302): each item belongs to one, the
/// first segment of its dotted identifier. The first fifteen are a
/// machine's; [`Category::Build`] is the administrator's computer's alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    /// The machine's name, role and place.
    Machine,
    /// The image it runs: version, signature, slots, kernel.
    Image,
    /// The newest version it was given, and when it takes it.
    Update,
    /// The project's claims, wanted against is.
    Project,
    /// Failed units, crashes, pressure, power.
    Health,
    /// What it offers and what it draws on.
    Services,
    /// Its networks and its way out.
    Network,
    /// Its clock and the servers it follows.
    Time,
    /// Secure Boot, the vault, certificates and keys.
    Security,
    /// The pools and their boot side.
    Storage,
    /// Its backups' last good copies.
    Backup,
    /// Desktop apps, workloads and databases.
    Applications,
    /// Who is logged in.
    People,
    /// The hardware, in one line pointing to the Resource Monitor, which
    /// shows each part (D-20261228-0305-7).
    Hardware,
    /// What it said that matters.
    Messages,
    /// Whether the administrator's computer can build: its virtualisation,
    /// its sandbox, its cache and its room (the doctor's checks of the
    /// build host, decision 0302).
    Build,
}

impl Category {
    /// Every category, in the first page's order.
    pub const ALL: [Self; 16] = [
        Self::Machine,
        Self::Image,
        Self::Update,
        Self::Project,
        Self::Health,
        Self::Services,
        Self::Network,
        Self::Time,
        Self::Security,
        Self::Storage,
        Self::Backup,
        Self::Applications,
        Self::People,
        Self::Hardware,
        Self::Messages,
        Self::Build,
    ];

    /// The word of the command line, the JSON and an item's identifier.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Image => "image",
            Self::Update => "update",
            Self::Project => "project",
            Self::Health => "health",
            Self::Services => "services",
            Self::Network => "network",
            Self::Time => "time",
            Self::Security => "security",
            Self::Storage => "storage",
            Self::Backup => "backup",
            Self::Applications => "applications",
            Self::People => "people",
            Self::Hardware => "hardware",
            Self::Messages => "messages",
            Self::Build => "build",
        }
    }
}

/// A word that names no category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlisted {
    /// The word, as it was given.
    pub word: String,
}

impl fmt::Display for Unlisted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} is no category of a machine's status",
            self.word
        )
    }
}

impl FromStr for Category {
    type Err = Unlisted;

    /// The category a word names, exactly as [`Category::word`] writes it.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|category| category.word() == word)
            .ok_or_else(|| Unlisted {
                word: word.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{Category, Unlisted, Verdict};

    /// Verifies: REQ-STATUS-1. Technique: exhaustive. Oracle: specification.
    ///
    /// The scale of the dashboards' research, §3.3, row for row: its state
    /// numbers, its order and that `Unknown` ranks above `Warning`.
    #[test]
    fn a_verdict_is_the_state_of_the_dashboards_scale_and_worse_is_greater() {
        assert_eq!(
            Verdict::ALL.map(|verdict| (verdict.word(), verdict.state())),
            [
                ("fine", 0),
                ("notice", 1),
                ("warning", 2),
                ("unknown", 3),
                ("fault", 4)
            ]
        );
        for one in Verdict::ALL {
            for other in Verdict::ALL {
                assert_eq!(one.cmp(&other), one.state().cmp(&other.state()));
            }
        }
        assert_eq!(Verdict::ALL.into_iter().max(), Some(Verdict::Fault));
        assert!(Verdict::Unknown > Verdict::Warning);
    }

    /// Verifies: REQ-STATUS-1. Technique: exhaustive. Oracle: specification.
    ///
    /// Each verdict says what it means in one sentence of its own, as
    /// decision 0302 defines it: a fault is what should hold and does not,
    /// to be acted on now; an unknown is a source that could not be read or
    /// is older than its bound; a warning is acted on within days, a notice
    /// on nothing; a fine is within every expectation.
    #[test]
    fn each_verdict_says_what_it_means_as_the_decision_defines_it() {
        let held = [
            (Verdict::Fine, ["within every expectation"].as_slice()),
            (Verdict::Notice, &["no risk now"]),
            (Verdict::Warning, &["within days", "redundancy lost"]),
            (
                Verdict::Unknown,
                &["could not be read", "older than its bound"],
            ),
            (Verdict::Fault, &["should hold does not", "acted on now"]),
        ];
        assert_eq!(held.map(|(verdict, _)| verdict), Verdict::ALL);
        for (verdict, terms) in held {
            let meaning = verdict.meaning();
            assert!(meaning.ends_with('.'), "{meaning}");
            for term in terms {
                assert!(meaning.contains(term), "{verdict:?}: {meaning}");
            }
        }
        let mut meanings = Verdict::ALL.map(Verdict::meaning).to_vec();
        meanings.sort_unstable();
        meanings.dedup();
        assert_eq!(meanings.len(), Verdict::ALL.len());
    }

    /// Verifies: REQ-STATUS-1. Technique: partition. Oracle: specification.
    ///
    /// A notice asks nothing of anyone; a warning, an unknown and a fault
    /// are problems.
    #[test]
    fn only_a_warning_an_unknown_and_a_fault_are_problems() {
        assert_eq!(
            Verdict::ALL.map(Verdict::is_problem),
            [false, false, true, true, true]
        );
    }

    /// Verifies: REQ-STATUS-2. Technique: exhaustive, partition. Oracle: specification.
    ///
    /// Decision 0302's categories, a machine's fifteen in its order and then
    /// the administrator's computer's `build`, each read back from
    /// its word; a word of another case, another category's sense or none
    /// is refused, said with the word.
    #[test]
    fn the_categories_are_read_from_their_words_and_nothing_else() {
        assert_eq!(
            Category::ALL.map(Category::word),
            [
                "machine",
                "image",
                "update",
                "project",
                "health",
                "services",
                "network",
                "time",
                "security",
                "storage",
                "backup",
                "applications",
                "people",
                "hardware",
                "messages",
                "build"
            ]
        );
        for category in Category::ALL {
            assert_eq!(category.word().parse::<Category>(), Ok(category));
        }
        for word in ["Storage", "reliability", "", "storage.pool"] {
            let refused = word.parse::<Category>();
            assert_eq!(
                refused,
                Err(Unlisted {
                    word: word.to_owned()
                })
            );
        }
        assert_eq!(
            "pools"
                .parse::<Category>()
                .map_err(|refused| refused.to_string()),
            Err("\"pools\" is no category of a machine's status".to_owned())
        );
    }
}
