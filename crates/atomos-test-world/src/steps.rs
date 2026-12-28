// SPDX-License-Identifier: Apache-2.0

//! A test's steps in the claims file (decision 0277 §3, roadmap M3.152,
//! `docs/boot/testd.md`): what the build writes of a test of steps, and
//! what `atomos test` reads to ask and do them -- one definition of the
//! words for both.
//!
//! A test of steps is a claim of kind [`STEPS`], `tests:<name>`, whose
//! fields are each step's [`Role`], in order; each step is a claim of its
//! own, `tests:<name>/<number>` counted from one. A check's line is the
//! claim the step reads as; an act's is of a kind of its own --
//! [`RESTART`] the unit, [`DISTURB`] the disturbance's word, and [`UPGRADE`]
//! the machine, inside an `unbuilt` claim until it is built (roadmap
//! M3.158). None of them is asked in a round: the run asks and does them,
//! one after the other, in the test's own world.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// The kind of a test of steps' own claim.
pub const STEPS: &str = "steps";

/// The kind of an act that restarts a unit, its field the unit.
pub const RESTART: &str = "restart";

/// The kind of an act that disturbs the machine once, its field the
/// disturbance's word.
pub const DISTURB: &str = "disturb";

/// The kind of an act that upgrades a machine, its field the machine.
pub const UPGRADE: &str = "upgrade";

/// How long a unit's restart is given, by the daemon that restarts it and
/// so by the run that waits for its answer: systemd's own limits of a stop
/// and of a start, `DefaultTimeoutStopSec=` and `DefaultTimeoutStartSec=`,
/// 90 s each (systemd-system.conf(5)), and 20 s for `systemctl` itself --
/// past them systemd has failed the job, and said so.
pub const RESTARTING: Duration = Duration::from_secs(200);

/// The kind a claim about what is not built is written inside, its first
/// field why (`docs/boot/testd.md`).
const UNBUILT: &str = "unbuilt";

/// What a step is, by which the run asks it or does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A check, asked once.
    Check,
    /// A check that changes the machine -- a command, a page asked with a
    /// method that is not safe -- asked once and to hold, the machine
    /// settled again after it.
    CheckedAct,
    /// An act, done by the run, the machine settled again after it.
    Act,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 3] = [Self::Check, Self::CheckedAct, Self::Act];

    /// Its word in a [`STEPS`] claim's fields.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::CheckedAct => "checked-act",
            Self::Act => "act",
        }
    }

    /// The role `word` names, where it names one.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.word() == word)
    }
}

/// What an act does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// The unit restarted.
    Restart(String),
    /// The disturbance of this word done once.
    Disturb(String),
    /// An act not built yet, and why.
    Unbuilt(String),
}

/// One step, by its claim's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A check, asked once.
    Check(String),
    /// A check that changes the machine, asked once and to hold, the
    /// machine settled after it.
    CheckedAct(String),
    /// An act, done, the machine settled after it.
    Act(String, Act),
}

impl Step {
    /// Its claim's id: `tests:<name>/<number>`.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Check(id) | Self::CheckedAct(id) | Self::Act(id, _) => id,
        }
    }
}

/// A test of steps: its claim's id, `tests:<name>`, and its steps in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Steps {
    /// Its claim's id.
    pub id: String,
    /// Its steps, the first first.
    pub steps: Vec<Step>,
}

/// Why a claims file's steps could not be read: the two halves disagree.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// A test of steps' field that names no role.
    #[error("{id}: {word:?} is no step's role; a step is check, checked-act or act")]
    Role {
        /// The test's claim.
        id: String,
        /// The field.
        word: String,
    },
    /// A test of steps that has none.
    #[error("{0}: a test of steps with no step")]
    Empty(String),
    /// A step the file has no line of.
    #[error("{0}: a step the claims file has no line of")]
    Missing(String),
    /// An act's line of another kind than an act's.
    #[error("{id}: an act's line of kind {kind:?}, or without its one field")]
    NoAct {
        /// The step's claim.
        id: String,
        /// The kind its line has.
        kind: String,
    },
    /// A step's line of no test of steps.
    #[error("{0}: a step of no test of steps")]
    Orphan(String),
}

/// One line of the claims file, its fields unescaped: id, level, origin,
/// kind and the kind's fields. None for a line of fewer than four fields,
/// or with a field whose escape is none of the one escape's four, which is
/// no claim (`docs/boot/testd.md`).
fn claim(line: &str) -> Option<(String, String, Vec<String>)> {
    let fields: Vec<String> = line
        .split('\t')
        .map(|field| atomos_tsv::unescape(field).map(Cow::into_owned))
        .collect::<Result<_, _>>()
        .ok()?;
    let [id, _level, _origin, kind, rest @ ..] = &fields[..] else {
        return None;
    };
    Some((id.clone(), kind.clone(), rest.to_vec()))
}

/// Whether `id` is a step's: an operator's test's, `tests:<name>/<number>`.
#[must_use]
pub fn a_step(id: &str) -> bool {
    id.strip_prefix("tests:")
        .is_some_and(|name| name.contains('/'))
}

/// Every test of steps `claims` holds, in the file's order, each step read
/// from its own line.
///
/// # Errors
///
/// [`Refused`], where the file's steps do not read as the build writes
/// them.
pub fn read(claims: &str) -> Result<Vec<Steps>, Refused> {
    let lines: Vec<(String, String, Vec<String>)> = claims.split('\n').filter_map(claim).collect();
    // Each line by its id, the first where one is written twice: a file of
    // many lines read once, never once a step.
    let mut by_id: BTreeMap<&str, (&String, &Vec<String>)> = BTreeMap::new();
    for (id, kind, fields) in &lines {
        by_id.entry(id.as_str()).or_insert((kind, fields));
    }
    let line_of = |id: &str| by_id.get(id).copied();
    let mut tests = Vec::new();
    for (id, _, roles) in lines.iter().filter(|(_, kind, _)| kind == STEPS) {
        if roles.is_empty() {
            return Err(Refused::Empty(id.clone()));
        }
        let mut steps = Vec::with_capacity(roles.len());
        for (index, word) in roles.iter().enumerate() {
            let step = format!("{id}/{}", index + 1);
            let role = Role::of_word(word).ok_or_else(|| Refused::Role {
                id: id.clone(),
                word: word.clone(),
            })?;
            let (kind, fields) = line_of(&step).ok_or_else(|| Refused::Missing(step.clone()))?;
            steps.push(match role {
                Role::Check => Step::Check(step),
                Role::CheckedAct => Step::CheckedAct(step),
                Role::Act => {
                    let act = act(kind, fields).ok_or_else(|| Refused::NoAct {
                        id: step.clone(),
                        kind: kind.clone(),
                    })?;
                    Step::Act(step, act)
                }
            });
        }
        tests.push(Steps {
            id: id.clone(),
            steps,
        });
    }
    let taken: BTreeSet<&str> = tests
        .iter()
        .flat_map(|test| test.steps.iter().map(Step::id))
        .collect();
    if let Some((orphan, _, _)) = lines
        .iter()
        .find(|(id, _, _)| a_step(id) && !taken.contains(id.as_str()))
    {
        return Err(Refused::Orphan(orphan.clone()));
    }
    Ok(tests)
}

/// The act a line of `kind` with `fields` says, where it is one: a unit, a
/// disturbance's word, and an upgrade not built, inside an `unbuilt` line.
fn act(kind: &str, fields: &[String]) -> Option<Act> {
    match (kind, fields) {
        (RESTART, [unit]) => Some(Act::Restart(unit.clone())),
        (DISTURB, [word]) => Some(Act::Disturb(word.clone())),
        (UNBUILT, [why, inner, rest @ ..]) if an_act(inner, rest) => {
            Some(Act::Unbuilt(why.clone()))
        }
        _ => None,
    }
}

/// Whether a claim of `kind` with `fields` is an act's: one field, of an
/// act's kind.
fn an_act(kind: &str, fields: &[String]) -> bool {
    matches!((kind, fields), (RESTART | DISTURB | UPGRADE, [_]))
}

#[cfg(test)]
mod tests {
    use super::{Act, Refused, Role, Step, Steps, read};

    /// Requirement decision 0277 §3, the oracle the claims file's format in
    /// docs/boot/testd.md: a test of steps reads as each step's role, each
    /// act by its own line, in the file's order.
    #[test]
    fn a_test_of_steps_reads_as_its_steps_each_act_by_its_own_line() {
        let claims = "tests:calibration\t3\ttests.steps:9:5\tsteps\tchecked-act\tact\tcheck\tact\tact\n\
                      tests:calibration/1\t4\ttests.steps.http:10:9\thttp\tplant\n\
                      tests:calibration/2\t3\ttests.steps.restart:15:18\trestart\treadings.service\n\
                      tests:calibration/3\t4\ttests.steps.http:16:9\thttp\tplant\n\
                      tests:calibration/4\t3\ttests.steps.upgrade:20:18\tunbuilt\tnot yet\tupgrade\tsensor01\n\
                      tests:calibration/5\t3\ttests.steps.disturb:21:18\tdisturb\tdhcp\n\
                      tests:plain\t3\ttests.unit:20:11\tcommand-succeeds\ttrue\n";
        assert_eq!(
            read(claims),
            Ok(vec![Steps {
                id: "tests:calibration".to_owned(),
                steps: vec![
                    Step::CheckedAct("tests:calibration/1".to_owned()),
                    Step::Act(
                        "tests:calibration/2".to_owned(),
                        Act::Restart("readings.service".to_owned())
                    ),
                    Step::Check("tests:calibration/3".to_owned()),
                    Step::Act(
                        "tests:calibration/4".to_owned(),
                        Act::Unbuilt("not yet".to_owned())
                    ),
                    Step::Act(
                        "tests:calibration/5".to_owned(),
                        Act::Disturb("dhcp".to_owned())
                    ),
                ],
            }])
        );
        assert_eq!(
            read("tests:plain\t3\ttests.unit:20:11\tcommand-succeeds\ttrue\n"),
            Ok(vec![])
        );
        // A line with an escape none of the one escape's four is no claim,
        // and so no step: its test is left without it.
        assert_eq!(
            read("tests:a\t3\tf:1\tsteps\tcheck\ntests:a/1\t3\tf:2\thttp\tpl\\qant\n"),
            Err(Refused::Missing("tests:a/1".to_owned()))
        );
    }

    /// Equivalence partitions of a file the build did not write, each
    /// refused by what is wrong with it: a role no step has, a test of no
    /// step, a step without its line, an act's line of another kind, and a
    /// step of no test. Requirement decision 0277 §3; oracle: the claims
    /// file's form (docs/boot/testd.md).
    #[test]
    fn steps_the_build_did_not_write_are_refused_by_what_is_wrong() {
        let refused = |claims: &str| read(claims).expect_err("refused");
        assert_eq!(
            refused("tests:a\t3\tf:1\tsteps\tlook\n"),
            Refused::Role {
                id: "tests:a".to_owned(),
                word: "look".to_owned()
            }
        );
        assert_eq!(
            refused("tests:a\t3\tf:1\tsteps\n"),
            Refused::Empty("tests:a".to_owned())
        );
        assert_eq!(
            refused("tests:a\t3\tf:1\tsteps\tcheck\n"),
            Refused::Missing("tests:a/1".to_owned())
        );
        assert_eq!(
            refused("tests:a\t3\tf:1\tsteps\tact\ntests:a/1\t3\tf:2\tcommand-succeeds\ttrue\n"),
            Refused::NoAct {
                id: "tests:a/1".to_owned(),
                kind: "command-succeeds".to_owned()
            }
        );
        assert_eq!(
            refused("tests:a/1\t3\tf:2\tcommand-succeeds\ttrue\n"),
            Refused::Orphan("tests:a/1".to_owned())
        );
        assert!(
            refused("tests:a\t3\tf:1\tsteps\tact\ntests:a/1\t3\tf:2\trestart\n")
                .to_string()
                .contains("without its one field")
        );
    }

    /// Every role is read back from its word, and no other word is one:
    /// partition, decision 0277 §3; oracle: docs/boot/testd.md's roles.
    #[test]
    fn each_role_is_read_back_from_its_word() {
        for role in Role::ALL {
            assert_eq!(Role::of_word(role.word()), Some(role));
        }
        assert_eq!(Role::of_word("Check"), None);
    }

    mod properties {
        use std::fmt::Write as _;

        use proptest::prelude::*;

        use super::super::{Role, Step, read};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Whatever a file holds, what is read of it is each test's
            /// steps numbered from one after its id, or a refusal; never a
            /// panic.
            #[test]
            fn every_step_read_is_its_test_s_numbered_from_one(claims in any::<String>()) {
                if let Ok(tests) = read(&claims) {
                    for test in tests {
                        for (index, step) in test.steps.iter().enumerate() {
                            prop_assert_eq!(step.id(), format!("{}/{}", test.id, index + 1));
                        }
                    }
                }
            }

            /// A test written with any roles reads back as those roles.
            #[test]
            fn roles_written_read_back(roles in proptest::collection::vec(0..3usize, 1..6)) {
                let roles: Vec<Role> = roles.into_iter().map(|index| Role::ALL[index]).collect();
                let mut claims = format!(
                    "tests:t\t3\tf:1\tsteps\t{}\n",
                    roles.iter().map(|role| role.word()).collect::<Vec<_>>().join("\t")
                );
                for (index, role) in roles.iter().enumerate() {
                    let kind = if *role == Role::Act { "restart\ta.service" } else { "file-exists\t/a" };
                    let _ = writeln!(claims, "tests:t/{}\t3\tf:2\t{kind}", index + 1);
                }
                let read = read(&claims).expect("written as the build writes");
                let back: Vec<Role> = read[0].steps.iter().map(|step| match step {
                    Step::Check(_) => Role::Check,
                    Step::CheckedAct(_) => Role::CheckedAct,
                    Step::Act(..) => Role::Act,
                }).collect();
                prop_assert_eq!(back, roles);
            }
        }
    }
}
