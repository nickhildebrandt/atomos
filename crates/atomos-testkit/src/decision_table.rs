// SPDX-License-Identifier: Apache-2.0

//! A verdict's decision table judged whole (CONTRIBUTING §7a rules 6, 11
//! and 12): every combination of the levels of its conditions -- each a
//! rule of the table -- decided once by the code under test and once by an
//! oracle written from the specification ([`judge`]); every rule on which
//! the two disagree a finding, counted and the first of them said by its
//! conditions' names. A verdict right on its examples and wrong on a
//! neighbouring input -- the class review found policy faults in -- has no
//! rule left where it could hide.
//!
//! Where a requirement leaves the code a choice -- which of two refusals
//! that both apply it says -- the oracle answers with every outcome it
//! allows, and the code's answer is held to be one of them ([`judge_by`]).
//!
//! The judged table then names, for every condition, the first pair of
//! rules that differ in that condition alone, in the specification's
//! outcome and in the code's answer ([`Judged::pairs`]): rule 12's pairs,
//! which a critical decision's test names. Both must differ: where the
//! specification allows a set of answers, two rules whose sets differ
//! while the code answers them alike show nothing the code decides. A condition no pair of rules turns on is refused by name
//! ([`Undecided`]): the table varies something the verdict never reads, or
//! the oracle and the code both ignore what the specification asks them to
//! read. Where the specification says a condition decides nothing -- a
//! label's mode beside its profile -- the table asks each condition's pair
//! by its name ([`Judged::pair`]) and holds that one to have none. These
//! pairs are not MC/DC, and are not called it (rule 12).
//!
//! The rules are enumerated in one order -- the first condition varies
//! slowest, the last fastest -- so that a caller whose verdict needs costly
//! work for some conditions (a table compiled, a file written) puts those
//! first and keeps that work while only the later ones change.

use std::fmt;

/// One condition of a verdict: its name, and its levels -- the
/// specification's partitions of the input, each by a name.
#[derive(Debug, Clone, Copy)]
pub struct Condition<'a> {
    /// What the condition is, as the table's findings name it.
    pub name: &'a str,
    /// Its levels, each by the name a finding says it with.
    pub levels: &'a [&'a str],
}

/// The most rules a table enumerates: past it, a verdict is judged by a
/// property over its partitions, not by every combination.
pub const MOST: usize = 1 << 24;

atomos_error::error! {
    /// Why a table could not be judged, or was judged wrong.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A condition with no level: a table of no rule.
        #[error("the condition {0} has no level")]
        Empty(String),
        /// More rules than [`MOST`].
        #[error("the conditions make more than {MOST} rules")]
        TooMany,
        /// Rules on which the verdict and the specification disagree.
        #[error(
            "the verdict disagrees with the specification on {count} of {rules} rules, the first: \
             {rule}: the verdict {verdict}, the specification {specification}"
        )]
        Disagrees {
            /// How many rules disagree.
            count: usize,
            /// How many rules the table has.
            rules: usize,
            /// The first that disagrees, by its conditions' levels.
            rule: String,
            /// What the verdict answered it.
            verdict: String,
            /// What the specification answers it.
            specification: String,
        },
    }
}

atomos_error::error! {
    /// A condition no pair of rules turns on.
    #[error("no pair of rules that differ in {0} alone differs in the outcome and the answer")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Undecided(pub String);
}

/// A pair of rules that differ in one condition alone, in the
/// specification's outcome and in the code's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// The condition.
    pub condition: String,
    /// The one rule, by its conditions' levels.
    pub one: String,
    /// The other.
    pub other: String,
}

/// A table judged: every rule's answer by the code under test, `A`, and
/// its outcome by the specification, `O`, the two agreeing.
#[derive(Debug)]
pub struct Judged<A, O> {
    names: Vec<String>,
    levels: Vec<Vec<String>>,
    answers: Vec<A>,
    outcomes: Vec<O>,
}

atomos_error::error! {
    /// A condition a table does not have, asked for by its name.
    #[error("the table has no condition {0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown(pub String);
}

/// Every rule of `conditions` decided by `verdict`, the code under test,
/// and by `specification`, the oracle written from the requirement, the
/// two held equal; each is handed the rule as the index of each
/// condition's level.
///
/// # Errors
///
/// [`Error::Empty`] for a condition of no level, [`Error::TooMany`] past
/// [`MOST`] rules, and [`Error::Disagrees`] where the two disagree on any
/// rule.
pub fn judge<O, V, S>(
    conditions: &[Condition<'_>],
    verdict: V,
    specification: S,
) -> Result<Judged<O, O>, Error>
where
    O: PartialEq + fmt::Debug,
    V: FnMut(&[usize]) -> O,
    S: FnMut(&[usize]) -> O,
{
    judge_by(conditions, verdict, specification, |answered, expected| {
        answered == expected
    })
}

/// [`judge`], where the requirement leaves the code a choice -- which of
/// two refusals that both apply it says --: the specification answers each
/// rule with every outcome it allows, and `agrees` says whether the code's
/// answer is one of them. The judged table holds both: the code's
/// answers and the specification's outcomes.
///
/// # Errors
///
/// As [`judge`].
pub fn judge_by<A, O, V, S, G>(
    conditions: &[Condition<'_>],
    mut verdict: V,
    mut specification: S,
    agrees: G,
) -> Result<Judged<A, O>, Error>
where
    A: PartialEq + fmt::Debug,
    O: PartialEq + fmt::Debug,
    V: FnMut(&[usize]) -> A,
    S: FnMut(&[usize]) -> O,
    G: Fn(&A, &O) -> bool,
{
    let mut rules: usize = 1;
    for condition in conditions {
        if condition.levels.is_empty() {
            return Err(Error::Empty(condition.name.to_owned()));
        }
        rules = rules.saturating_mul(condition.levels.len());
        if rules > MOST {
            return Err(Error::TooMany);
        }
    }
    let mut judged = Judged {
        names: conditions
            .iter()
            .map(|condition| condition.name.to_owned())
            .collect(),
        levels: conditions
            .iter()
            .map(|condition| {
                condition
                    .levels
                    .iter()
                    .map(|level| (*level).to_owned())
                    .collect()
            })
            .collect(),
        answers: Vec::with_capacity(rules),
        outcomes: Vec::with_capacity(rules),
    };
    let mut first: Option<(String, String, String)> = None;
    let mut count = 0;
    let mut rule = vec![0; conditions.len()];
    for index in 0..rules {
        judged.place(index, &mut rule);
        let answered = verdict(&rule);
        let expected = specification(&rule);
        if !agrees(&answered, &expected) {
            count += 1;
            first.get_or_insert_with(|| {
                (
                    judged.said(&rule),
                    format!("{answered:?}"),
                    format!("{expected:?}"),
                )
            });
        }
        judged.answers.push(answered);
        judged.outcomes.push(expected);
    }
    match first {
        Some((rule, verdict, specification)) => Err(Error::Disagrees {
            count,
            rules,
            rule,
            verdict,
            specification,
        }),
        None => Ok(judged),
    }
}

impl<A: PartialEq, O: PartialEq> Judged<A, O> {
    /// How many rules the table has: every combination of its conditions'
    /// levels.
    #[must_use]
    pub fn rules(&self) -> usize {
        self.outcomes.len()
    }

    /// The first pair of rules, in the enumeration's order, that differ in
    /// `condition` alone, in the specification's outcome and in the code's
    /// answer; none where no pair does: the specification says the
    /// condition decides nothing, or it should and both the verdict and the
    /// oracle miss it, or only the set of answers the specification allows
    /// turns on it.
    ///
    /// # Errors
    ///
    /// [`Unknown`] where the table has no condition of that name.
    pub fn pair(&self, condition: &str) -> Result<Option<Pair>, Unknown> {
        let at = self
            .names
            .iter()
            .position(|name| name == condition)
            .ok_or_else(|| Unknown(condition.to_owned()))?;
        Ok(self.pair_at(at))
    }

    /// For every condition, in their order, its first pair ([`Self::pair`]).
    ///
    /// # Errors
    ///
    /// [`Undecided`] for the first condition no such pair has.
    pub fn pairs(&self) -> Result<Vec<Pair>, Undecided> {
        (0..self.names.len())
            .map(|at| {
                self.pair_at(at)
                    .ok_or_else(|| Undecided(self.names[at].clone()))
            })
            .collect()
    }

    /// The first pair of the condition at `at`, by its index.
    fn pair_at(&self, at: usize) -> Option<Pair> {
        let count = self.levels[at].len();
        let stride: usize = self.levels[at + 1..].iter().map(Vec::len).product();
        let (one, other) = (0..self.outcomes.len()).find_map(|index| {
            let level = (index / stride) % count;
            (level + 1..count)
                .map(|other| index + (other - level) * stride)
                .find(|other| {
                    self.outcomes[index] != self.outcomes[*other]
                        && self.answers[index] != self.answers[*other]
                })
                .map(|other| (index, other))
        })?;
        let mut rule = vec![0; self.levels.len()];
        self.place(one, &mut rule);
        let one = self.said(&rule);
        self.place(other, &mut rule);
        Some(Pair {
            condition: self.names[at].clone(),
            one,
            other: self.said(&rule),
        })
    }
}

impl<A, O> Judged<A, O> {
    /// The rule at `index` of the enumeration, the last condition varying
    /// fastest, written into `rule`.
    fn place(&self, mut index: usize, rule: &mut [usize]) {
        for (level, levels) in rule.iter_mut().zip(&self.levels).rev() {
            *level = index % levels.len();
            index /= levels.len();
        }
    }

    /// `rule` said by its conditions' names and levels:
    /// `subject=person, action=yes`.
    fn said(&self, rule: &[usize]) -> String {
        self.names
            .iter()
            .zip(rule)
            .enumerate()
            .map(|(condition, (name, level))| format!("{name}={}", self.levels[condition][*level]))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Condition, Error, MOST, Pair, Undecided, Unknown, judge, judge_by};

    /// The conditions of a door: who knocks, and whether it is locked.
    const DOOR: [Condition<'static>; 2] = [
        Condition {
            name: "who",
            levels: &["owner", "guest", "stranger"],
        },
        Condition {
            name: "locked",
            levels: &["no", "yes"],
        },
    ];

    /// The door's verdict, as its specification says: the owner always
    /// enters, a guest where it is not locked, a stranger never.
    fn opens(rule: &[usize]) -> bool {
        match rule {
            [0, _] => true,
            [1, locked] => *locked == 0,
            _ => false,
        }
    }

    /// Verifies: REQ-TEST-883. Technique: exhaustive. Oracle: specification.
    /// A table agreeing with its specification is judged whole: every
    /// combination once, in the order the conditions were given, the last
    /// fastest -- over a table of three levels by two, its six rules
    /// written out by hand.
    #[test]
    fn every_rule_is_decided_once_in_order_the_last_condition_fastest() {
        let mut seen = Vec::new();
        let judged = judge(
            &DOOR,
            |rule| {
                seen.push(rule.to_vec());
                opens(rule)
            },
            opens,
        )
        .expect("agreeing");
        assert_eq!(judged.rules(), 6);
        assert_eq!(
            seen,
            [[0, 0], [0, 1], [1, 0], [1, 1], [2, 0], [2, 1]]
                .map(Vec::from)
                .to_vec()
        );
    }

    /// Verifies: REQ-TEST-883. Technique: partition. Oracle: specification.
    /// Where the verdict and the specification disagree on any rule, the
    /// table is refused, counting the rules that disagree and naming the
    /// first by its conditions' levels, with both answers: one rule wrong,
    /// three, every rule.
    #[test]
    fn a_rule_the_verdict_answers_otherwise_is_counted_and_the_first_named() {
        // A guest let in at a locked door: one rule wrong.
        let lenient = |rule: &[usize]| rule[0] != 2;
        assert_eq!(
            judge(&DOOR, lenient, opens).expect_err("refused"),
            Error::Disagrees {
                count: 1,
                rules: 6,
                rule: "who=guest, locked=yes".to_owned(),
                verdict: "true".to_owned(),
                specification: "false".to_owned(),
            }
        );
        // Every door open: the guest at a locked door and the stranger
        // twice, three.
        let open = |_: &[usize]| true;
        let Err(Error::Disagrees { count, rule, .. }) = judge(&DOOR, open, opens) else {
            panic!("refused");
        };
        assert_eq!((count, rule.as_str()), (3, "who=guest, locked=yes"));
        let negated = |rule: &[usize]| !opens(rule);
        let Err(Error::Disagrees { count, rule, .. }) = judge(&DOOR, negated, opens) else {
            panic!("refused");
        };
        assert_eq!((count, rule.as_str()), (6, "who=owner, locked=no"));
        assert_eq!(
            judge(&DOOR, lenient, opens)
                .expect_err("refused")
                .to_string(),
            "the verdict disagrees with the specification on 1 of 6 rules, the first: who=guest, \
             locked=yes: the verdict true, the specification false"
        );
    }

    /// Verifies: REQ-TEST-884. Technique: decision-table. Oracle: specification.
    /// Each condition is named with the first pair of rules that differ in
    /// it alone and in the outcome, the pairs found by hand.
    #[test]
    fn each_condition_has_the_first_pair_of_rules_it_alone_turns() {
        let judged = judge(&DOOR, opens, opens).expect("agreeing");
        assert_eq!(
            judged.pairs().expect("every condition turns a pair"),
            [
                Pair {
                    condition: "who".to_owned(),
                    one: "who=owner, locked=no".to_owned(),
                    other: "who=stranger, locked=no".to_owned(),
                },
                Pair {
                    condition: "locked".to_owned(),
                    one: "who=guest, locked=no".to_owned(),
                    other: "who=guest, locked=yes".to_owned(),
                },
            ]
        );
    }

    /// Verifies: REQ-TEST-884. Technique: partition. Oracle: specification.
    /// A condition no pair of rules turns on is refused by its name, the
    /// first in the conditions' order, and has no pair asked by its name:
    /// the first condition ignored, the last ignored, a condition of one
    /// level, a name the table does not have.
    #[test]
    fn a_condition_no_rule_turns_on_is_named() {
        let locked = |rule: &[usize]| rule[1] == 0;
        assert_eq!(
            judge(&DOOR, locked, locked)
                .expect("agreeing")
                .pairs()
                .expect_err("who decides nothing"),
            Undecided("who".to_owned())
        );
        let who = |rule: &[usize]| rule[0];
        assert_eq!(
            judge(&DOOR, who, who)
                .expect("agreeing")
                .pairs()
                .expect_err("the lock decides nothing")
                .to_string(),
            "no pair of rules that differ in locked alone differs in the outcome and the answer"
        );
        let alone = [Condition {
            name: "weather",
            levels: &["fine"],
        }];
        let judged = judge(&alone, |_| 1, |_| 1).expect("one rule");
        assert_eq!(judged.rules(), 1);
        assert_eq!(judged.pairs(), Err(Undecided("weather".to_owned())));
        // By its name: the lock turns a pair where who knocks does not,
        // and a condition the table does not have is refused by its name.
        let judged = judge(&DOOR, locked, locked).expect("agreeing");
        assert_eq!(judged.pair("who"), Ok(None));
        assert_eq!(
            judged.pair("locked"),
            Ok(Some(Pair {
                condition: "locked".to_owned(),
                one: "who=owner, locked=no".to_owned(),
                other: "who=owner, locked=yes".to_owned(),
            }))
        );
        assert_eq!(judged.pair("wind"), Err(Unknown("wind".to_owned())));
        assert_eq!(
            Unknown("wind".to_owned()).to_string(),
            "the table has no condition wind"
        );
    }

    /// Verifies: REQ-TEST-883. Technique: partition. Oracle: specification.
    /// Where the requirement leaves a choice, the code's answer agrees
    /// where it is one the specification allows and is refused, with both
    /// said, where it is none: the refusal a door says, where it may say
    /// either of two that both apply.
    #[test]
    fn an_answer_among_those_the_specification_allows_agrees_and_another_does_not() {
        // Why the door stays shut: a stranger, a locked door, or both.
        let allowed = |rule: &[usize]| -> BTreeSet<&str> {
            let mut why = BTreeSet::new();
            if rule[0] == 2 {
                why.insert("stranger");
            }
            if rule[0] != 0 && rule[1] == 1 {
                why.insert("locked");
            }
            why
        };
        let held = |answer: &Result<(), &str>, allowed: &BTreeSet<&str>| match answer {
            Ok(()) => allowed.is_empty(),
            Err(why) => allowed.contains(why),
        };
        // Saying the stranger first, or the lock first: both agree.
        for stranger_first in [true, false] {
            let said = |rule: &[usize]| match (rule[0], rule[1]) {
                (2, 1) if !stranger_first => Err("locked"),
                (2, _) => Err("stranger"),
                (1, 1) => Err("locked"),
                _ => Ok(()),
            };
            let judged = judge_by(&DOOR, said, allowed, held).expect("agreeing");
            assert_eq!(judged.rules(), 6);
        }
        // Saying the lock of a stranger at an open door: refused.
        let wrong = |rule: &[usize]| if rule[0] == 0 { Ok(()) } else { Err("locked") };
        assert_eq!(
            judge_by(&DOOR, wrong, allowed, held).expect_err("refused"),
            Error::Disagrees {
                count: 2,
                rules: 6,
                rule: "who=guest, locked=no".to_owned(),
                verdict: "Err(\"locked\")".to_owned(),
                specification: "{}".to_owned(),
            }
        );
    }

    /// Verifies: REQ-TEST-884. Technique: partition. Oracle: specification.
    /// Where the specification allows a set of answers, a condition that
    /// turns only the set while the code answers alike turns no pair: the
    /// lock of a stranger's door, which may be said or not, where the code
    /// always says the stranger; with the code saying the lock where it
    /// may, the lock turns its pair.
    #[test]
    fn a_condition_turning_only_the_allowed_answers_turns_no_pair() {
        let allowed = |rule: &[usize]| -> BTreeSet<&str> {
            match rule {
                [2, 1] => BTreeSet::from(["stranger", "locked"]),
                [2, _] => BTreeSet::from(["stranger"]),
                _ => BTreeSet::new(),
            }
        };
        let held = |answer: &Result<(), &str>, allowed: &BTreeSet<&str>| match answer {
            Ok(()) => allowed.is_empty(),
            Err(why) => allowed.contains(why),
        };
        let stranger = |rule: &[usize]| {
            if rule[0] == 2 {
                Err("stranger")
            } else {
                Ok(())
            }
        };
        let judged = judge_by(&DOOR, stranger, allowed, held).expect("agreeing");
        assert_eq!(judged.pair("locked"), Ok(None));
        assert_eq!(judged.pairs(), Err(Undecided("locked".to_owned())));
        let lock = |rule: &[usize]| match rule {
            [2, 1] => Err("locked"),
            [2, _] => Err("stranger"),
            _ => Ok(()),
        };
        let judged = judge_by(&DOOR, lock, allowed, held).expect("agreeing");
        assert_eq!(
            judged.pair("locked"),
            Ok(Some(Pair {
                condition: "locked".to_owned(),
                one: "who=stranger, locked=no".to_owned(),
                other: "who=stranger, locked=yes".to_owned(),
            }))
        );
    }

    /// Verifies: REQ-TEST-883. Technique: boundary. Oracle: specification.
    /// A table of a condition without levels, or of more rules than it
    /// enumerates, is refused before any rule is decided; one at the bound
    /// is judged: the most rules, one past them by three conditions whose
    /// product is it, and twice them.
    #[test]
    fn an_empty_condition_or_too_many_rules_is_refused_before_any_rule() {
        let never = |_: &[usize]| -> bool { panic!("no rule is decided") };
        let empty = [
            DOOR[0],
            Condition {
                name: "wind",
                levels: &[],
            },
        ];
        assert_eq!(
            judge(&empty, never, never).expect_err("refused"),
            Error::Empty("wind".to_owned())
        );
        assert_eq!(
            Error::Empty("wind".to_owned()).to_string(),
            "the condition wind has no level"
        );
        // One past the most: 97 x 257 x 673 = 2^24 + 1.
        let factors: Vec<Vec<&str>> = [97, 257, 673].map(|count| vec!["level"; count]).to_vec();
        assert_eq!(97 * 257 * 673, MOST + 1);
        let one_past: Vec<Condition<'_>> = factors
            .iter()
            .map(|levels| Condition {
                name: "factor",
                levels,
            })
            .collect();
        assert_eq!(
            judge(&one_past, never, never).expect_err("refused"),
            Error::TooMany
        );
        assert_eq!(
            Error::TooMany.to_string(),
            format!("the conditions make more than {MOST} rules")
        );
        let halves: Vec<&str> = vec!["level"; 2];
        let bits = 24;
        assert_eq!(1 << bits, MOST);
        let twice: Vec<Condition<'_>> = (0..=bits)
            .map(|_| Condition {
                name: "bit",
                levels: &halves,
            })
            .collect();
        assert_eq!(
            judge(&twice, never, never).expect_err("refused"),
            Error::TooMany
        );
        let at = judge(&twice[1..], |_| (), |_| ()).expect("at the bound");
        assert_eq!(at.rules(), MOST);
    }
}
