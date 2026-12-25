// SPDX-License-Identifier: Apache-2.0

//! Rules over a change: the tree a commit holds against its base, the
//! commit of `develop` the change starts from (decision 0279 §1).
//!
//! Some rules cannot be read off one tree: a list that may only shrink, a
//! figure that may only fall, a last day that only the owner moves later.
//! Such a rule is a [`ChangeRule`], handed a [`Change`] -- the base's tree
//! and the change's, both read by the driver from Git's objects, and the
//! day of the run -- and its cases are [`Pair`]s of trees, a breaker each
//! that it must find and a passer each that it must pass, held by the same
//! registry test as the rules over one tree.

use crate::{Class, Day, Finding, Tree};

/// A change: the tree the commit holds, its base's, and the day it is
/// judged on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The base's tree: what `develop` held where the change starts.
    pub base: Tree,
    /// The change's tree: the index, or the commit being gated.
    pub tree: Tree,
    /// The day of the run, UTC.
    pub today: Day,
}

/// A change a rule is asked about by its own test: the files of the base
/// and of the change written out in the rule's source, and the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    /// What the case is, as a sentence.
    pub name: &'static str,
    /// What a finding of a breaker says, in part: that it is found for the
    /// reason its name gives. Nothing for a passer.
    pub says: &'static str,
    /// The base's files: each path from the root, and its text.
    pub base: &'static [(&'static str, &'static str)],
    /// The change's files, likewise.
    pub tree: &'static [(&'static str, &'static str)],
    /// The day of the run, `YYYY-MM-DD`.
    pub today: &'static str,
}

impl Pair {
    /// The case as a change; none where its day is no day of the calendar.
    #[must_use]
    pub fn change(&self) -> Option<Change> {
        let tree = |files: &[(&str, &str)]| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, text.as_bytes());
            }
            tree
        };
        Some(Change {
            base: tree(self.base),
            tree: tree(self.tree),
            today: Day::written(self.today)?,
        })
    }
}

/// A rule of the repository over a change.
#[derive(Debug, Clone, Copy)]
pub struct ChangeRule {
    /// Its id (decision 0279, section 1), as [`crate::Rule::id`]: the key
    /// its findings name it by, `C-LISTS-1`; unique across both lists of
    /// rules, which the crate holds when it compiles.
    pub id: &'static str,
    /// The paragraph that states it, for the reader: `§10`. No key.
    pub paragraph: &'static str,
    /// What it holds, as a sentence.
    pub holds: &'static str,
    /// What kind of check it is.
    pub class: Class,
    /// The places it reads, in both trees, as [`Tree::under`] takes them.
    pub places: &'static [&'static str],
    /// The rule itself: every place in the change that breaks it.
    pub check: fn(&Change) -> Vec<Finding>,
    /// Changes that break it, each of which it must find.
    pub breakers: &'static [Pair],
    /// Changes that keep it, each of which it must pass.
    pub passers: &'static [Pair],
}

/// Every rule over a change.
pub const CHANGE_RULES: &[ChangeRule] = &[
    crate::lists::ROWS,
    crate::lists::BASE,
    crate::makeshift::RULE,
    crate::quarantine::PROOF,
    crate::quarantine::SECURITY,
];

/// Every place in `change` that breaks a rule of `rules`, in the order of
/// their paths and places.
#[must_use]
pub fn check_change(rules: &[ChangeRule], change: &Change) -> Vec<Finding> {
    let mut findings: Vec<Finding> = rules.iter().flat_map(|rule| (rule.check)(change)).collect();
    findings.sort();
    findings.dedup();
    findings
}

/// Every place `rules` read, once each, in order: what the driver reads
/// from the base and from the index for them.
#[must_use]
pub fn change_places(rules: &[ChangeRule]) -> Vec<&'static str> {
    let mut places: Vec<&'static str> = rules
        .iter()
        .flat_map(|rule| rule.places.iter().copied())
        .collect();
    places.sort_unstable();
    places.dedup();
    places
}

#[cfg(test)]
mod tests {
    use super::{CHANGE_RULES, Change, ChangeRule, Pair, change_places, check_change};
    use crate::{Class, Finding};

    /// Test registry (decision 0279 §1): every rule over a change has a
    /// breaker it finds, only with its own id, and a passer it passes; its
    /// cases write only what it reads. That its id is no other rule's the
    /// crate holds when it compiles (`registry`).
    /// Verifies: STD-TEST-03
    #[test]
    fn every_change_rule_has_a_breaker_it_finds_and_a_passer_it_passes() {
        for rule in CHANGE_RULES {
            assert!(!rule.breakers.is_empty(), "{}: no breaker", rule.id);
            assert!(!rule.passers.is_empty(), "{}: no passer", rule.id);
            assert!(!rule.places.is_empty(), "{}: reads nothing", rule.id);
            for breaker in rule.breakers {
                let change = breaker.change().expect("a breaker's day is a day");
                let found = (rule.check)(&change);
                assert!(
                    !breaker.says.is_empty()
                        && found
                            .iter()
                            .any(|finding| finding.message.contains(breaker.says))
                        && found.iter().all(|finding| finding.rule == rule.id),
                    "{}: the breaker '{}' is not found as '{}': {found:?}",
                    rule.id,
                    breaker.name,
                    breaker.says
                );
                for path in breaker
                    .base
                    .iter()
                    .chain(breaker.tree)
                    .map(|(path, _)| *path)
                {
                    assert!(
                        rule.places
                            .iter()
                            .any(|place| crate::pathspec::named(path, place)),
                        "{}: '{}' writes {path}, which the rule does not read",
                        rule.id,
                        breaker.name
                    );
                }
            }
            for passer in rule.passers {
                let change = passer.change().expect("a passer's day is a day");
                assert_eq!(
                    (rule.check)(&change),
                    [],
                    "{}: the passer '{}' is found",
                    rule.id,
                    passer.name
                );
            }
        }
    }

    /// A rule that finds every file of the change's tree the base has not.
    fn added(change: &Change) -> Vec<Finding> {
        change
            .tree
            .under(&["ours/"])
            .filter(|(path, _)| change.base.under(&[path]).next().is_none())
            .map(|(path, _)| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: "C-OURS-3",
                message: "added".to_owned(),
            })
            .collect()
    }

    const ADDED: ChangeRule = ChangeRule {
        id: "C-OURS-3",
        paragraph: "\u{a7}0",
        holds: "no file added under ours/",
        class: Class::Budget,
        places: &["ours/", "also/"],
        check: added,
        breakers: &[],
        passers: &[],
    };

    /// State transition: a file the base has is no finding, one it has not
    /// is, once, in order; a case whose day is none is no change.
    /// Verifies: STD-TEST-03
    #[test]
    fn the_findings_of_a_change_come_in_order_once_each() {
        let pair = Pair {
            name: "two added",
            says: "added",
            base: &[("ours/kept", "")],
            tree: &[("ours/kept", ""), ("ours/b", ""), ("ours/a", "")],
            today: "2026-12-22",
        };
        let change = pair.change().expect("a day");
        assert_eq!(change.today.to_string(), "2026-12-22");
        let said: Vec<String> = check_change(&[ADDED, ADDED], &change)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "ours/a:0:0: added (C-OURS-3)",
                "ours/b:0:0: added (C-OURS-3)"
            ]
        );
        assert_eq!(change_places(&[ADDED, ADDED]), ["also/", "ours/"]);
        assert_eq!(
            (ADDED.holds, ADDED.class),
            ("no file added under ours/", Class::Budget)
        );
        assert_eq!(
            Pair {
                today: "2026-02-30",
                ..pair
            }
            .change(),
            None
        );
    }

    /// Example over the registry: the places the driver reads are sorted
    /// and each once, `ci/` among them; the oracle is the rules' own places.
    /// Verifies: STD-TEST-03
    #[test]
    fn the_places_of_every_change_rule_are_read_once() {
        let places = change_places(CHANGE_RULES);
        assert!(places.contains(&"ci/"), "{places:?}");
        assert!(
            places.windows(2).all(|pair| pair[0] < pair[1]),
            "{places:?}"
        );
    }
}
