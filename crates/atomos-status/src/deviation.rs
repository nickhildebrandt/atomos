// SPDX-License-Identifier: Apache-2.0

//! A deviation: a machine's actual state apart from its plan (CONTRIBUTING
//! §11e; the owner's word, D-20261223-0423-3). One type for one machine and
//! for a fleet: every detector -- the claims answered on the machine, the
//! census of running changes, the pools, the units, the network's
//! reconciler -- says what it finds as a [`Deviation`], `atomos status`
//! shows it among its item's facts, and the fleet's metric family carries
//! the same fields. It is found and said, never repaired (D-20261223-0423-2).

use atomos_catalogue::Severity;
use jiff::Timestamp;

use crate::value::{Fact, Facts, Value};

/// What kind of thing departs from the plan: one closed set, so that every
/// detector says one kind one way and the fleet's label has these values
/// alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectKind {
    /// A systemd unit: a service, a timer, a mount.
    Unit,
    /// A file the plan writes, or wants absent.
    File,
    /// A pool.
    Pool,
    /// A disk of a pool, or its boot side.
    Disk,
    /// A network the plan configures: its links, addresses and routes.
    Network,
    /// A rule of the firewall's.
    Rule,
    /// A change the plan runs, as the census of running changes counts it.
    Change,
}

impl SubjectKind {
    /// Every kind, in this order.
    pub const ALL: [Self; 7] = [
        Self::Unit,
        Self::File,
        Self::Pool,
        Self::Disk,
        Self::Network,
        Self::Rule,
        Self::Change,
    ];

    /// The word a page, the JSON and the fleet's label say it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::File => "file",
            Self::Pool => "pool",
            Self::Disk => "disk",
            Self::Network => "network",
            Self::Rule => "rule",
            Self::Change => "change",
        }
    }
}

/// What departs from the plan: its kind and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// What kind of thing it is.
    pub kind: SubjectKind,
    /// Which one: a unit's name, a path.
    pub name: String,
}

/// Where in the project the plan was said: the configuration's line that
/// wanted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The project's file, relative to the project.
    pub file: String,
    /// Its line, counted from one.
    pub line: u32,
}

/// One deviation from the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation {
    /// What departs.
    pub subject: Subject,
    /// What the plan wants; none where it wants the subject not to be.
    pub wanted: Option<Value>,
    /// What is; none where the subject is not there.
    pub is: Option<Value>,
    /// Since when it is seen.
    pub since: Timestamp,
    /// The project's line that wanted it, where the plan was said in one.
    pub origin: Option<Origin>,
    /// How severe it is, by the risk analysis (Q-338): a disk without its
    /// boot side is grave.
    pub severity: Severity,
}

/// A deviation's facts: the subject, what is wanted and what is, since
/// when, where it was wanted and how severe it is.
impl Facts for Deviation {
    fn facts(&self) -> Vec<Fact> {
        let absent = Value::Word("none".into());
        let mut facts = vec![
            Fact {
                term: self.subject.kind.word().into(),
                value: Value::Name(self.subject.name.clone()),
            },
            Fact {
                term: "wanted".into(),
                value: self.wanted.clone().unwrap_or_else(|| absent.clone()),
            },
            Fact {
                term: "is".into(),
                value: self.is.clone().unwrap_or(absent),
            },
            Fact {
                term: "since".into(),
                value: Value::Moment(self.since),
            },
        ];
        if let Some(origin) = &self.origin {
            facts.push(Fact {
                term: "wanted by".into(),
                value: Value::Name(format!("{}:{}", origin.file, origin.line)),
            });
        }
        facts.push(Fact {
            term: "severity".into(),
            value: Value::Word(self.severity.word().into()),
        });
        facts
    }
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::Severity;
    use jiff::Timestamp;

    use super::{Deviation, Origin, Subject, SubjectKind};
    use crate::value::{Fact, Facts, Value};

    /// Verifies: REQ-STATUS-14. Technique: partition. Oracle: specification.
    ///
    /// A deviation with every field, and one whose plan wants the subject
    /// gone and that no line of the project said: each says its subject,
    /// wanted, is, since, origin where there is one, and severity.
    #[test]
    fn a_deviation_says_its_subject_wanted_is_since_origin_and_severity() {
        let since = Timestamp::from_second(1_796_133_720).expect("a moment");
        let full = Deviation {
            subject: Subject {
                kind: SubjectKind::Unit,
                name: "sshd.service".to_owned(),
            },
            wanted: Some(Value::Word("running".into())),
            is: Some(Value::Word("stopped".into())),
            since,
            origin: Some(Origin {
                file: "machines/gateway.yaml".to_owned(),
                line: 12,
            }),
            severity: Severity::High,
        };
        assert_eq!(
            full.facts().iter().map(Fact::text).collect::<Vec<_>>(),
            [
                "unit sshd.service",
                "wanted running",
                "is stopped",
                "since 2026-12-01 14:02 UTC",
                "wanted by machines/gateway.yaml:12",
                "severity high"
            ]
        );
        let unwanted = Deviation {
            subject: Subject {
                kind: SubjectKind::File,
                name: "/etc/samba/extra.conf".to_owned(),
            },
            wanted: None,
            is: Some(Value::Word("present".into())),
            since,
            origin: None,
            severity: Severity::Critical,
        };
        assert_eq!(
            unwanted.facts().iter().map(Fact::text).collect::<Vec<_>>(),
            [
                "file /etc/samba/extra.conf",
                "wanted none",
                "is present",
                "since 2026-12-01 14:02 UTC",
                "severity critical"
            ]
        );
    }

    /// Verifies: REQ-STATUS-14. Technique: exhaustive. Oracle: specification.
    ///
    /// A deviation's kind is one of a closed set, each said in one word of
    /// its own: two detectors cannot say one kind two ways.
    #[test]
    fn a_deviation_s_kind_is_one_of_a_closed_set_each_one_word() {
        let words = SubjectKind::ALL.map(SubjectKind::word);
        assert_eq!(
            words,
            ["unit", "file", "pool", "disk", "network", "rule", "change"]
        );
        let mut distinct = words.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), SubjectKind::ALL.len());
    }
}
