// SPDX-License-Identifier: Apache-2.0

//! A statement on a vulnerability -- whether it affects a product, and why
//! not -- in the one vocabulary atomos keeps every statement in (decision
//! 0281, R1): CISA's *Minimum Requirements for Vulnerability Exploitability
//! eXchange* (2023), four statuses and five justifications, which `OpenVEX`,
//! CSAF and SPDX 3 write verbatim and which favours none of the formats.
//!
//! CycloneDX says the same with words of its own: six states of an
//! analysis and nine justifications (`vulnerabilities[].analysis`). No
//! crosswalk between the two is normative, so the reading of each of
//! CycloneDX's words is atomos's choice, written here as data with its
//! reason ([`STATES`], [`JUSTIFICATIONS`]), and the word as written is kept
//! beside the reading ([`crate::cyclonedx::Vulnerability::analysis`]). Where CycloneDX
//! says more than CISA's words can, the reading loses it, and says so; where
//! it says less, nothing is made up: a `false_positive` is not affected for
//! no justification of CISA's.

use std::fmt;

use atomos_cyclonedx_form::{Justification as Written, State};

/// Whether a vulnerability affects a product, in CISA's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// It does not.
    NotAffected,
    /// It does.
    Affected,
    /// It did, and no longer does.
    Fixed,
    /// Whether it does is not known yet.
    UnderInvestigation,
}

impl Status {
    /// The word CISA writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::Affected => "affected",
            Self::Fixed => "fixed",
            Self::UnderInvestigation => "under_investigation",
        }
    }
}

/// Why a vulnerability does not affect a product, in CISA's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Justification {
    /// The component is not in the product.
    ComponentNotPresent,
    /// The component is, its vulnerable code is not.
    VulnerableCodeNotPresent,
    /// The vulnerable code cannot be controlled by an adversary.
    VulnerableCodeCannotBeControlledByAdversary,
    /// The vulnerable code is never executed.
    VulnerableCodeNotInExecutePath,
    /// Mitigations built in keep it from being exploited.
    InlineMitigationsAlreadyExist,
}

impl Justification {
    /// Every justification, in CISA's order.
    pub const ALL: [Self; 5] = [
        Self::ComponentNotPresent,
        Self::VulnerableCodeNotPresent,
        Self::VulnerableCodeCannotBeControlledByAdversary,
        Self::VulnerableCodeNotInExecutePath,
        Self::InlineMitigationsAlreadyExist,
    ];

    /// The word CISA writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ComponentNotPresent => "component_not_present",
            Self::VulnerableCodeNotPresent => "vulnerable_code_not_present",
            Self::VulnerableCodeCannotBeControlledByAdversary => {
                "vulnerable_code_cannot_be_controlled_by_adversary"
            }
            Self::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
            Self::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        }
    }
}

/// A justification by CISA's word for it.
impl std::str::FromStr for Justification {
    type Err = Unjustified;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|justification| justification.word() == word)
            .ok_or_else(|| Unjustified(word.to_owned()))
    }
}

atomos_error::error! {
    /// Why a word is no justification of CISA's.
    #[error("`{0}` is none of CISA's five justifications")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unjustified(pub String);
}

/// A statement on a vulnerability: CISA's status and justification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement {
    /// Whether it affects the product.
    pub status: Status,
    /// Why it does not, in CISA's words, where they can say it.
    pub justification: Option<Justification>,
}

/// How one of CycloneDX's words is read in CISA's, and why so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading<T, U> {
    /// CycloneDX's word.
    pub written: T,
    /// CISA's.
    pub read: U,
    /// Whether CycloneDX's word says more than CISA's, which the reading
    /// loses: kept only as written.
    pub lossy: bool,
    /// Why it is read so.
    pub reason: &'static str,
}

/// How each of CycloneDX's states of an analysis is read as CISA's status,
/// in the order of [`State::ALL`].
pub const STATES: [Reading<State, Status>; 6] = [
    Reading {
        written: State::NotAffected,
        read: Status::NotAffected,
        lossy: false,
        reason: "the same meaning",
    },
    Reading {
        written: State::FalsePositive,
        read: Status::NotAffected,
        lossy: true,
        reason: "a finding that never held: the vulnerability does not affect the product, \
                 for no reason CISA's five name, and none is made up",
    },
    Reading {
        written: State::Exploitable,
        read: Status::Affected,
        lossy: false,
        reason: "the same meaning",
    },
    Reading {
        written: State::Resolved,
        read: Status::Fixed,
        lossy: false,
        reason: "the same meaning",
    },
    Reading {
        written: State::ResolvedWithPedigree,
        read: Status::Fixed,
        lossy: true,
        reason: "fixed, with the component's pedigree showing how, which CISA's status \
                 does not say",
    },
    Reading {
        written: State::InTriage,
        read: Status::UnderInvestigation,
        lossy: false,
        reason: "the same meaning",
    },
];

/// How each of CycloneDX's justifications of a state `not_affected` is read
/// as CISA's, in the order of [`Written::ALL`].
pub const JUSTIFICATIONS: [Reading<Written, Justification>; 9] = [
    Reading {
        written: Written::CodeNotPresent,
        read: Justification::VulnerableCodeNotPresent,
        lossy: true,
        reason: "CycloneDX does not tell an absent component from absent code: the weaker \
                 claim is read",
    },
    Reading {
        written: Written::CodeNotReachable,
        read: Justification::VulnerableCodeNotInExecutePath,
        lossy: false,
        reason: "the same meaning",
    },
    Reading {
        written: Written::RequiresConfiguration,
        read: Justification::VulnerableCodeCannotBeControlledByAdversary,
        lossy: true,
        reason: "exploitable only under a condition absent here, which CISA does not tell \
                 apart",
    },
    Reading {
        written: Written::RequiresDependency,
        read: Justification::VulnerableCodeCannotBeControlledByAdversary,
        lossy: true,
        reason: "exploitable only under a condition absent here, which CISA does not tell \
                 apart",
    },
    Reading {
        written: Written::RequiresEnvironment,
        read: Justification::VulnerableCodeCannotBeControlledByAdversary,
        lossy: true,
        reason: "exploitable only under a condition absent here, which CISA does not tell \
                 apart",
    },
    Reading {
        written: Written::ProtectedByCompiler,
        read: Justification::InlineMitigationsAlreadyExist,
        lossy: true,
        reason: "CISA has one class of mitigation",
    },
    Reading {
        written: Written::ProtectedAtRuntime,
        read: Justification::InlineMitigationsAlreadyExist,
        lossy: true,
        reason: "CISA has one class of mitigation",
    },
    Reading {
        written: Written::ProtectedAtPerimeter,
        read: Justification::InlineMitigationsAlreadyExist,
        lossy: true,
        reason: "CISA has one class of mitigation",
    },
    Reading {
        written: Written::ProtectedByMitigatingControl,
        read: Justification::InlineMitigationsAlreadyExist,
        lossy: true,
        reason: "CISA has one class of mitigation",
    },
];

/// CISA's status of CycloneDX's `state` ([`STATES`], in the order of
/// [`State::ALL`]).
#[must_use]
pub fn status(state: State) -> Status {
    STATES[state as usize].read
}

/// CISA's justification of CycloneDX's `justification` of a statement of
/// `state` ([`JUSTIFICATIONS`]): none but for a state read as not
/// affected, and none for a `false_positive`, which CISA's words cannot
/// justify.
#[must_use]
pub fn justification(state: State, justification: Option<Written>) -> Option<Justification> {
    if state != State::NotAffected {
        return None;
    }
    justification.map(|written| JUSTIFICATIONS[written as usize].read)
}

/// The statement as a person is told it: CISA's status, and its
/// justification where it has one.
impl fmt::Display for Statement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.status.word())?;
        if let Some(justification) = self.justification {
            write!(formatter, " ({})", justification.word())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_cyclonedx_form::{Justification as Written, State};

    use super::{
        JUSTIFICATIONS, Justification, STATES, Statement, Status, Unjustified, justification,
        status,
    };

    #[test]
    fn every_word_of_cyclonedx_has_exactly_one_reading_with_its_reason() {
        // Requirement: the table is data, every CycloneDX word in it once,
        // each cell with its reason (decision 0281, R1). Technique:
        // exhaustive enumeration. Oracle: CycloneDX 1.7's enumerations.
        assert_eq!(STATES.map(|reading| reading.written), State::ALL);
        assert_eq!(JUSTIFICATIONS.map(|reading| reading.written), Written::ALL);
        for reason in STATES
            .iter()
            .map(|reading| reading.reason)
            .chain(JUSTIFICATIONS.iter().map(|reading| reading.reason))
        {
            assert!(reason.len() > 10, "{reason}");
        }
    }

    #[test]
    fn every_state_and_justification_of_cyclonedx_reads_as_the_table_says() {
        // Requirement: CycloneDX's six states times its nine justifications
        // and none are each read as report §4.1's table says (decision
        // 0281, R1). Technique: combinatorial, all sixty pairs. Oracle: the
        // report's table, written out here independently of the code.
        let expected_status = |state: State| match state {
            State::NotAffected | State::FalsePositive => Status::NotAffected,
            State::Exploitable => Status::Affected,
            State::Resolved | State::ResolvedWithPedigree => Status::Fixed,
            State::InTriage => Status::UnderInvestigation,
        };
        let expected = |written: Written| match written {
            Written::CodeNotPresent => Justification::VulnerableCodeNotPresent,
            Written::CodeNotReachable => Justification::VulnerableCodeNotInExecutePath,
            Written::RequiresConfiguration
            | Written::RequiresDependency
            | Written::RequiresEnvironment => {
                Justification::VulnerableCodeCannotBeControlledByAdversary
            }
            Written::ProtectedByCompiler
            | Written::ProtectedAtRuntime
            | Written::ProtectedAtPerimeter
            | Written::ProtectedByMitigatingControl => Justification::InlineMitigationsAlreadyExist,
        };
        let mut cells = 0;
        for state in State::ALL {
            for written in Written::ALL.map(Some).into_iter().chain([None]) {
                cells += 1;
                assert_eq!(status(state), expected_status(state), "{state:?}");
                let read = justification(state, written);
                if state == State::NotAffected {
                    assert_eq!(read, written.map(expected), "{state:?} {written:?}");
                } else {
                    // Only `not_affected` is justified in CISA's words; a
                    // `false_positive`'s justification is no CISA one.
                    assert_eq!(read, None, "{state:?} {written:?}");
                }
            }
        }
        assert_eq!(cells, 6 * 10);
    }

    #[test]
    fn a_cell_is_lossy_exactly_where_cyclonedx_s_word_says_what_cisa_s_cannot() {
        // Requirement: every lossy cell of the table says so, and no other
        // does (decision 0281, R1). Technique: exhaustive enumeration of the
        // fifteen cells, and the invariant that two words read alike cannot
        // both be read without loss. Oracle: report §4.1's table, written out
        // here independently of the code.
        let lossy_states = [State::FalsePositive, State::ResolvedWithPedigree];
        for reading in STATES {
            assert_eq!(
                reading.lossy,
                lossy_states.contains(&reading.written),
                "{:?}",
                reading.written
            );
        }
        for reading in JUSTIFICATIONS {
            assert_eq!(
                reading.lossy,
                reading.written != Written::CodeNotReachable,
                "{:?}",
                reading.written
            );
        }
        for reading in JUSTIFICATIONS {
            let alike = JUSTIFICATIONS
                .iter()
                .filter(|other| other.read == reading.read)
                .count();
            assert!(alike == 1 || reading.lossy, "{:?}", reading.written);
        }
        for reading in STATES {
            let alike = STATES
                .iter()
                .filter(|other| other.read == reading.read)
                .count();
            let plain = STATES
                .iter()
                .filter(|other| other.read == reading.read && !other.lossy)
                .count();
            assert!(alike == 1 || plain <= 1, "{:?}", reading.written);
        }
    }

    #[test]
    fn a_justification_is_read_by_cisa_s_word_alone() {
        // Requirement: CISA's five justifications and four statuses are read
        // and written by CISA's words alone (decision 0281, R1). Technique:
        // every value, and a partition of CycloneDX's word. Oracle: CISA's
        // minimum requirements for VEX (2023).
        for justification in Justification::ALL {
            assert_eq!(justification.word().parse(), Ok(justification));
        }
        assert_eq!(
            "code_not_present".parse::<Justification>(),
            Err(Unjustified("code_not_present".to_owned())),
            "CycloneDX's word is no CISA one"
        );
        let unjustified = Statement {
            status: Status::Affected,
            justification: None,
        };
        assert_eq!(unjustified.to_string(), "affected");
        assert_eq!(
            Unjustified("x".to_owned()).to_string(),
            "`x` is none of CISA's five justifications"
        );
        assert_eq!(
            [
                Status::NotAffected,
                Status::Affected,
                Status::Fixed,
                Status::UnderInvestigation
            ]
            .map(Status::word),
            ["not_affected", "affected", "fixed", "under_investigation"]
        );
    }
}
