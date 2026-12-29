// SPDX-License-Identifier: Apache-2.0

//! Rules over a change: what each commit of the change did to the tree
//! before it, from the change's base -- the commit of `develop`, or of a
//! line QA pinned, it starts from (decision 0279 §1 and §5;
//! archreview-r47 R47-3).
//!
//! Some rules cannot be read off one tree: a list that may only shrink, a
//! figure that may only fall, a last day that only the owner moves later.
//! Such a rule is a [`ChangeRule`]. The driver reads the change as a
//! [`History`] -- its base's tree, the tree before its first commit, each
//! commit's tree in order and the index last, all from Git's objects --
//! and [`check_history`] judges it, one way for every rule:
//!
//! - **commit by commit:** each step against the tree just before it
//!   ([`Compared`]), so that a commit that grows a list is found even where
//!   a later one of the same change shrinks it back, and a line of many
//!   blocks is judged block by block, not by its sum;
//! - **grants from the base:** what a step stands by is read in the
//!   change's base, never in a step of the change itself, so that no commit
//!   grants the next one (§15);
//! - **each step on its own day:** a day a step writes is counted from the
//!   day the step was written ([`Change::written`]: its commit's author's,
//!   the index's the run's), never from the run's, so that a commit's
//!   verdict is the same whatever day it is judged on (decision 0412 point
//!   6: the calendar is judged where work lands);
//! - **no verdict without a base:** a step from a tree without what the
//!   rule compares to one with it is judged by nothing, and fails -- but
//!   for the one commit that introduced it, named in the rule;
//! - **the change as a whole:** beside its steps, the change's last tree
//!   is judged against its base as one step, so that no way through a
//!   weakened tree in between -- a list broken, emptied or moved by one
//!   commit and put back by another -- leaves more than the base held but
//!   by the owner's grant;
//! - **the last tree on the day:** what holds of the change's result on
//!   the day of the run ([`ChangeRule::held`]) is judged once, of the last
//!   step.
//!
//! A rule's cases are [`Pair`]s of trees, the base and one step, a breaker
//! each that it must find and a passer each that it must pass, held by the
//! same registry test as the rules over one tree.

use std::collections::BTreeSet;

use crate::{Class, Day, Finding, Tree};

/// One step of a change: the tree a commit holds, or the index, against
/// the tree just before it.
#[derive(Debug, Clone, Copy)]
pub struct Change<'a> {
    /// The tree before the step: its commit's parent's, or `HEAD`'s for the
    /// index -- what the change's base holds of the compared places where
    /// that tree lost it or holds it unread ([`check_history`]).
    pub before: &'a Tree,
    /// The tree before the step as Git holds it, nothing taken from the
    /// base: what a figure summed over files is bounded by besides, so that
    /// a file put back from the base raises no sum the tree before did not
    /// reach.
    pub parent: &'a Tree,
    /// The step's tree.
    pub tree: &'a Tree,
    /// The change's base, whose records hold the owner's grants: never a
    /// tree of the change itself.
    pub grants: &'a Tree,
    /// Every tree of the change before the step, the base first: what the
    /// change has cited so far, so that a grant spent by an earlier step,
    /// its citation taken out and written again, is spent still.
    pub earlier: &'a [&'a Tree],
    /// The day of the run, UTC, the same for every step: the latest a
    /// step's own day ([`Self::written`]) is taken for.
    pub today: Day,
    /// The day the step was written, UTC: its commit's author's day, no
    /// later than the run's ([`Step::day`]); none for the change as a
    /// whole, which no one day wrote. What a day the step writes is
    /// counted from where the tree alone must decide it, whatever day the
    /// run is (decision 0412 point 6).
    pub written: Option<Day>,
}

/// A tree of a change, with what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// What it is, as a verdict says it: a commit by its full hash, `the
    /// index`, or a case's word.
    pub name: String,
    /// Its tree, under the places the rules read.
    pub tree: Tree,
    /// The day the change wrote it, UTC: a commit's author's day, which a
    /// rebase or a pick keeps -- an amend too, but with `--reset-author`;
    /// the index's, and a case's, the day of the run. None for a tree the
    /// change did not write: the base, and the tree before its first step.
    pub day: Option<Day>,
}

/// A change as its commits made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    /// The change's base: where the change starts and where the owner's
    /// grants are read.
    pub base: Step,
    /// The tree before the first step: the first commit's parent's -- the
    /// base itself where the change is stacked on it. None at the history's
    /// start, before a repository's first commit, where nothing was.
    pub start: Option<Step>,
    /// Each step in order: every commit after the start that changes a
    /// place a rule compares ([`compared_places`]), and the index last. A
    /// commit's tree, like the start's, holds the compared places; the
    /// last step's every place the rules read, for what they hold of it on
    /// the day.
    pub steps: Vec<Step>,
    /// The day of the run, UTC.
    pub today: Day,
    /// Of the landed rows the change's last tree holds
    /// ([`crate::quarantine::cited`]), those the driver found the base's red,
    /// each by its test and the commit it was first seen on
    /// ([`crate::quarantine::based`]): the commit in the base's history --
    /// it, or one before it -- as Git says, and the run the row names read
    /// where the driver runs, by its directory's name beneath the runs'
    /// directory and no file of it tracked by the repository, its events
    /// opened and closed on that commit's tree and a verdict of its jobs
    /// naming the test failed. A row's word
    /// alone shows nothing. Empty where the driver asked nothing, or the
    /// change has no base.
    pub based: BTreeSet<(String, String)>,
}

impl History {
    /// The change's last tree: its last step's, else the start's, else the
    /// base's.
    #[must_use]
    pub fn last(&self) -> &Tree {
        self.steps
            .last()
            .or(self.start.as_ref())
            .map_or(&self.base.tree, |step| &step.tree)
    }
}

/// How a rule compares a step with the tree before it.
#[derive(Debug, Clone, Copy)]
pub struct Compared {
    /// What it compares, as a finding of no verdict names it: a path, or a
    /// place ending in `/`.
    pub subject: &'static str,
    /// The places it compares, as [`Tree::under`] takes them: a step that
    /// changes none is passed by, and of each commit the driver reads these
    /// alone. The owner's grants are read in the change's base, never here.
    pub places: &'static [&'static str],
    /// Whether a tree holds what it compares: a step from a tree without
    /// it has nothing to be compared with.
    pub present: fn(&Tree) -> bool,
    /// Whether the file at a path of a tree reads as the rule reads it,
    /// where the tree holds it: a compared file the tree before a step
    /// holds unread is compared as the change's base holds it, as one that
    /// tree lost is, so that a commit that breaks a list is no way past the
    /// rule for the next one that mends it wider.
    pub reads: fn(&Tree, &str) -> bool,
    /// The one commit that introduced what it compares, by its full hash:
    /// the only step from a tree without it to a tree with it that stands
    /// without a verdict.
    pub introduced: &'static str,
    /// Every place of the step that breaks the rule against the tree
    /// before it.
    pub grown: fn(&Change<'_>) -> Vec<Finding>,
}

/// Whether `tree` holds the file at `path`: [`Compared::reads`] of a rule
/// that reads whatever a file it compares holds, a text out of its form as
/// one of nothing to find.
pub(crate) fn holds_the_file(tree: &Tree, path: &str) -> bool {
    tree.file(path).is_some()
}

/// A change a rule is asked about by its own test: the files of the base
/// and of one step written out in the rule's source, and the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    /// What the case is, as a sentence.
    pub name: &'static str,
    /// What a finding of a breaker says, in part: that it is found for the
    /// reason its name gives. Nothing for a passer.
    pub says: &'static str,
    /// The base's files: each path from the root, and its text.
    pub base: &'static [(&'static str, &'static str)],
    /// The step's files, likewise.
    pub tree: &'static [(&'static str, &'static str)],
    /// The day of the run, `YYYY-MM-DD`.
    pub today: &'static str,
}

impl Pair {
    /// The case as a history of one step, `the change`, written on the
    /// case's day, on `the base`, which is where the change starts; none
    /// where its day is no day of the calendar.
    #[must_use]
    pub fn history(&self) -> Option<History> {
        let today = Day::written(self.today)?;
        let step = |name: &str, files: &[(&str, &str)], day: Option<Day>| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, text.as_bytes());
            }
            Step {
                name: name.to_owned(),
                tree,
                day,
            }
        };
        let base = step("the base", self.base, None);
        Some(History {
            start: Some(base.clone()),
            base,
            steps: vec![step("the change", self.tree, Some(today))],
            today,
            based: BTreeSet::new(),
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
    /// The places it reads, in every tree, as [`Tree::under`] takes them.
    pub places: &'static [&'static str],
    /// What it holds of each step against the tree before it, where it
    /// compares.
    pub compared: Option<Compared>,
    /// What it holds of the change's last tree on the day of the run, where
    /// it holds anything of it.
    pub held: Option<fn(&LastTree<'_>) -> Vec<Finding>>,
    /// Changes that break it, each of which it must find.
    pub breakers: &'static [Pair],
    /// Changes that keep it, each of which it must pass.
    pub passers: &'static [Pair],
}

/// The change's last tree as a rule holds it on the day of the run
/// ([`ChangeRule::held`]), with what it may stand by: the change's base and
/// which of the landed rows the tree holds the driver found the base's.
#[derive(Debug, Clone, Copy)]
pub struct LastTree<'a> {
    /// The change's last tree: every place the rules read.
    pub tree: &'a Tree,
    /// The change's base's tree: never a tree of the change itself.
    pub base: &'a Tree,
    /// Of the landed rows `tree` holds, those the driver found the base's
    /// red ([`History::based`]).
    pub based: &'a BTreeSet<(String, String)>,
    /// The day of the run, UTC.
    pub today: Day,
}

/// Every rule over a change.
pub const CHANGE_RULES: &[ChangeRule] = &[
    crate::lists::ROWS,
    crate::lists::BASE,
    crate::lists::doubles::HELD,
    crate::quarantine::PROOF,
    crate::quarantine::SECURITY,
    crate::documents::TECHNOLOGY_LOOKED,
    crate::budgets::BASE,
    crate::legacy::SHRINKS,
    crate::legacy::SCRIPTS,
    crate::specification::cited::RULE,
];

/// What [`check_history`] found, and the introductions it let stand.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Judged {
    /// Every place of the change that breaks a rule, in the order of their
    /// paths and places, each once.
    pub findings: Vec<Finding>,
    /// Each step that stood without a verdict as the named introduction
    /// of what a rule compares, said a line each.
    pub introduced: Vec<String>,
}

/// Every place in `history` that breaks a rule of `rules`: each step of the
/// change against the tree before it, the owner's grants read from its
/// base, and the change's last tree on its day.
#[must_use]
pub fn check_history(rules: &[ChangeRule], history: &History) -> Judged {
    let mut judged = Judged::default();
    // What the steps found, each by its place, rule and message without the
    // step's name: the change as a whole says only what they did not.
    let mut found = BTreeSet::new();
    let mut earlier: Vec<&Tree> = vec![&history.base.tree];
    let mut before = history.start.as_ref();
    if let Some(start) = before {
        earlier.push(&start.tree);
    }
    for step in &history.steps {
        if let Some(before) = before {
            for rule in rules {
                let Some(compared) = &rule.compared else {
                    continue;
                };
                judge_step(
                    rule,
                    compared,
                    Steps {
                        before,
                        step,
                        base: &history.base.tree,
                        earlier: &earlier,
                        today: history.today,
                    },
                    &mut judged,
                    &mut found,
                );
            }
        }
        earlier.push(&step.tree);
        before = Some(step);
    }
    let last = history.last();
    if !history.steps.is_empty() {
        for rule in rules {
            if let Some(compared) = &rule.compared {
                judge_whole(
                    compared,
                    (&history.base, history.today),
                    last,
                    &found,
                    &mut judged,
                );
            }
        }
    }
    let held_last = LastTree {
        tree: last,
        base: &history.base.tree,
        based: &history.based,
        today: history.today,
    };
    for rule in rules {
        if let Some(held) = rule.held {
            judged.findings.extend(held(&held_last));
        }
    }
    judged.findings.sort();
    judged.findings.dedup();
    judged
}

/// A step of a change as [`judge_step`] takes it: the step, the tree
/// before it, the change's base and every tree of the change before it.
#[derive(Clone, Copy)]
struct Steps<'a> {
    /// The tree before the step.
    before: &'a Step,
    /// The step.
    step: &'a Step,
    /// The change's base.
    base: &'a Tree,
    /// Every tree before the step, the base first.
    earlier: &'a [&'a Tree],
    /// The day of the run, UTC.
    today: Day,
}

/// A finding as the steps said it, without the step's name or line: what
/// the change as a whole need not say again.
type Said = (String, &'static str, String);

/// What the step of `steps` breaks of `rule` against the tree before it,
/// by `compared`, the owner's grants read from the change's base, put into
/// `judged`, and each finding's place, rule and message into `found`.
/// What the base holds of the compared places and the tree before lost or
/// holds unread -- a list taken out or broken by an earlier commit of the
/// change -- is compared as the base held it, so that taking a thing out,
/// or breaking it, and putting it back wider is no way past the rule.
fn judge_step(
    rule: &ChangeRule,
    compared: &Compared,
    steps: Steps<'_>,
    judged: &mut Judged,
    found: &mut BTreeSet<Said>,
) {
    let Steps {
        before,
        step,
        base,
        earlier,
        today,
    } = steps;
    let lost =
        |path: &str| before.tree.file(path).is_none() || !(compared.reads)(&before.tree, path);
    let restored;
    let before_tree = if base.under(compared.places).any(|(path, _)| lost(path)) {
        let mut tree = before.tree.clone();
        for (path, bytes) in base.under(compared.places) {
            if lost(path) {
                tree.insert(path, bytes);
            }
        }
        restored = tree;
        &restored
    } else {
        &before.tree
    };
    if !(compared.present)(before_tree) {
        if !(compared.present)(&step.tree) {
            return;
        }
        if step.name == compared.introduced {
            judged.introduced.push(format!(
                "{}: {} introduces {}, judged by nothing before it as its introduction",
                rule.id, step.name, compared.subject
            ));
        } else {
            judged.findings.push(Finding {
                path: compared.subject.to_owned(),
                line: 0,
                column: 0,
                rule: rule.id,
                message: format!(
                    "no verdict: {} holds {}, and {} before it holds none to compare it with -- \
                     only {} introduced it; judge the change from a base that holds it",
                    step.name, compared.subject, before.name, compared.introduced
                ),
            });
        }
        return;
    }
    // A step that changes none of the compared places of its parent
    // changes nothing; one that puts back what the base held is judged.
    if before
        .tree
        .under(compared.places)
        .eq(step.tree.under(compared.places))
    {
        return;
    }
    // A commit's day is its author's to write: one ahead of the run
    // stretches no day the step writes.
    let change = Change {
        before: before_tree,
        parent: &before.tree,
        tree: &step.tree,
        grants: base,
        earlier,
        today,
        written: step.day.map(|day| day.min(today)),
    };
    for finding in (compared.grown)(&change) {
        found.insert((finding.path.clone(), finding.rule, finding.message.clone()));
        judged.findings.push(Finding {
            message: format!(
                "{} -- by {}, against {}",
                finding.message, step.name, before.name
            ),
            ..finding
        });
    }
}

/// What the change's last tree, `last`, breaks against its base on the day
/// of the run (`based`), by `compared`, as one step, but what a step said
/// already (in `found`), put into `judged`: a change that goes through a weakened tree
/// -- a list broken, emptied or moved by one commit and put back by a
/// later one -- leaves no more than one commit with the same result could.
/// A base without what the rule compares is judged by its steps alone.
fn judge_whole(
    compared: &Compared,
    based: (&Step, Day),
    last: &Tree,
    found: &BTreeSet<Said>,
    judged: &mut Judged,
) {
    let (base, today) = based;
    if !(compared.present)(&base.tree)
        || base
            .tree
            .under(compared.places)
            .eq(last.under(compared.places))
    {
        return;
    }
    let change = Change {
        before: &base.tree,
        parent: &base.tree,
        tree: last,
        grants: &base.tree,
        earlier: &[&base.tree],
        today,
        written: None,
    };
    judged.findings.extend(
        (compared.grown)(&change)
            .into_iter()
            .filter(|finding| {
                !found.contains(&(finding.path.clone(), finding.rule, finding.message.clone()))
            })
            .map(|finding| Finding {
                message: format!(
                    "{} -- by the change as a whole, against {}",
                    finding.message, base.name
                ),
                ..finding
            }),
    );
}

/// The places the rules of `rules` compare step by step, once each, in
/// order: what the driver reads of each commit of a change and of the tree
/// before its first.
#[must_use]
pub fn compared_places(rules: &[ChangeRule]) -> Vec<&'static str> {
    let mut places: Vec<&'static str> = rules
        .iter()
        .filter_map(|rule| rule.compared.as_ref())
        .flat_map(|compared| compared.places.iter().copied())
        .collect();
    places.sort_unstable();
    places.dedup();
    places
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
    use std::collections::BTreeSet;

    use super::{
        CHANGE_RULES, Change, ChangeRule, Compared, History, LastTree, Pair, Step, change_places,
        check_history, compared_places,
    };
    use crate::{Class, Day, Finding, Tree};

    /// Test registry (decision 0279 §1): every rule over a change has a
    /// breaker it finds, only with its own id, and a passer it passes; its
    /// cases write only what it reads; it compares or holds something, and
    /// what it compares names its introduction by a full hash. That its id
    /// is no other rule's the crate holds when it compiles (`registry`).
    /// Verifies: STD-TEST-03
    #[test]
    fn every_change_rule_has_a_breaker_it_finds_and_a_passer_it_passes() {
        for rule in CHANGE_RULES {
            assert!(!rule.breakers.is_empty(), "{}: no breaker", rule.id);
            assert!(!rule.passers.is_empty(), "{}: no passer", rule.id);
            assert!(!rule.places.is_empty(), "{}: reads nothing", rule.id);
            assert!(
                rule.compared.is_some() || rule.held.is_some(),
                "{}: judges nothing",
                rule.id
            );
            if let Some(compared) = &rule.compared {
                assert!(
                    compared.introduced.len() == 40
                        && compared
                            .introduced
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
                    "{}: its introduction {} is no full hash",
                    rule.id,
                    compared.introduced
                );
            }
            for breaker in rule.breakers {
                let history = breaker.history().expect("a breaker's day is a day");
                let found = check_history(&[*rule], &history).findings;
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
                let history = passer.history().expect("a passer's day is a day");
                assert_eq!(
                    check_history(&[*rule], &history).findings,
                    [],
                    "{}: the passer '{}' is found",
                    rule.id,
                    passer.name
                );
            }
        }
    }

    /// The commit that introduced `ours/` in the cases below.
    const INTRODUCED: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Every file under `ours/` the step adds against the tree before it,
    /// but one the base grants, `grants/<name>`; nothing where a file of
    /// the tree before does not read.
    fn added(change: &Change<'_>) -> Vec<Finding> {
        if !change
            .before
            .under(&["ours/"])
            .all(|(path, _)| reads(change.before, path))
        {
            return Vec::new();
        }
        change
            .tree
            .under(&["ours/"])
            .filter(|(path, _)| change.before.file(path).is_none())
            .filter(|(path, _)| {
                change
                    .grants
                    .file(&path.replacen("ours/", "grants/", 1))
                    .is_none()
            })
            .map(|(path, _)| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: "C-0",
                message: "added".to_owned(),
            })
            .collect()
    }

    /// Whether `tree` holds anything under `ours/`.
    fn ours(tree: &Tree) -> bool {
        tree.holds_under("ours/")
    }

    /// Whether the file at `path` of `tree` reads: all but one that says
    /// `unread`.
    fn reads(tree: &Tree, path: &str) -> bool {
        tree.file(path).is_some_and(|text| text != b"unread")
    }

    /// `ours/bad` in the last tree, on any day after 2026-12-22.
    fn bad(last: &LastTree<'_>) -> Vec<Finding> {
        (last.tree.file("ours/bad").is_some() && Day::written("2026-12-22") < Some(last.today))
            .then(|| Finding {
                path: "ours/bad".to_owned(),
                line: 0,
                column: 0,
                rule: "C-0",
                message: "bad".to_owned(),
            })
            .into_iter()
            .collect()
    }

    const ADDED: ChangeRule = ChangeRule {
        id: "C-0",
        paragraph: "C-0",
        holds: "no file added under ours/ but by the base's grant, and no ours/bad",
        class: Class::Budget,
        places: &["ours/", "grants/"],
        compared: Some(Compared {
            subject: "ours/",
            places: &["ours/"],
            present: ours,
            reads,
            introduced: INTRODUCED,
            grown: added,
        }),
        held: Some(bad),
        breakers: &[],
        passers: &[],
    };

    /// A step named `name` whose tree holds `files`, each empty.
    fn step(name: &str, files: &[&str]) -> Step {
        let mut tree = Tree::new();
        for path in files {
            tree.insert(*path, "");
        }
        Step {
            name: name.to_owned(),
            tree,
            day: Some(Day::written("2026-12-23").expect("a day")),
        }
    }

    /// The history from `base`, its first commit's parent `start`, through
    /// `steps`, on 2026-12-23.
    fn history(base: Step, start: Option<Step>, steps: Vec<Step>) -> History {
        History {
            base,
            start,
            steps,
            today: Day::written("2026-12-23").expect("a day"),
            based: BTreeSet::new(),
        }
    }

    /// What [`check_history`] says of `history` by [`ADDED`], each finding
    /// written out.
    fn said(history: &History) -> Vec<String> {
        check_history(&[ADDED, ADDED], history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// State transition over a line of commits: a commit in the middle that
    /// adds a file and a later one that takes it out again -- the sum of
    /// the line grows nothing, and the commit that grew is found all the
    /// same, by its name and the tree it was judged against; the index
    /// after the last commit is judged against it, each finding once. The
    /// oracle is the rule's statement (archreview-r47 R47-3): a list only
    /// shrinks against each commit's parent.
    /// Verifies: STD-TEST-03
    #[test]
    fn a_commit_that_grows_is_found_though_a_later_one_shrinks_it_back() {
        let base = step("base", &["ours/kept"]);
        let found = said(&history(
            base.clone(),
            Some(base),
            vec![
                step("first", &["ours/kept", "ours/b", "ours/a"]),
                step("second", &["ours/kept", "ours/a"]),
                step("the index", &["ours/kept", "ours/a"]),
            ],
        ));
        assert_eq!(
            found,
            [
                "ours/a:0:0: added -- by first, against base (C-0)",
                "ours/b:0:0: added -- by first, against base (C-0)"
            ]
        );
        // A step that changes none of the rule's places is passed by.
        let base = step("base", &["ours/kept", "elsewhere"]);
        assert_eq!(
            said(&history(
                base.clone(),
                Some(base),
                vec![step("the index", &["ours/kept"])]
            )),
            Vec::<String>::new()
        );
    }

    /// State transition over a thing taken out and put back: a commit
    /// that takes out what the base holds, and a later one that puts it
    /// back wider, is judged against what the base held -- the part put
    /// back is no growth, the part added is, and taking everything out and
    /// putting it back is no step from nothing. The oracle is the rule's
    /// statement (archreview-r47 R47-3): the list only shrinks against the
    /// base and each commit.
    /// Verifies: STD-TEST-03
    #[test]
    fn what_a_commit_takes_out_and_a_later_puts_back_wider_is_judged_against_the_base() {
        let base = step("base", &["ours/kept", "ours/gone"]);
        assert_eq!(
            said(&history(
                base.clone(),
                Some(base.clone()),
                vec![
                    step("first", &["ours/kept"]),
                    step("second", &["ours/kept", "ours/gone", "ours/new"]),
                ]
            )),
            ["ours/new:0:0: added -- by second, against first (C-0)"]
        );
        assert_eq!(
            said(&history(
                base.clone(),
                Some(base),
                vec![
                    step("first", &["elsewhere"]),
                    step("second", &["ours/kept", "ours/gone", "ours/new"]),
                ]
            )),
            ["ours/new:0:0: added -- by second, against first (C-0)"]
        );
    }

    /// State transition over a thing broken and mended: a commit that
    /// leaves a file of the base unread, and a later one that mends it and
    /// adds beside it, is judged against what the base held -- the rule
    /// that reads nothing of an unread tree is not blinded by it. The
    /// oracle is the rule's statement (archreview-r47 R47-3): the list only
    /// shrinks against the base and each commit.
    /// Verifies: STD-TEST-03
    #[test]
    fn what_a_commit_leaves_unread_and_a_later_mends_wider_is_judged_against_the_base() {
        let base = step("base", &["ours/kept"]);
        let mut broken = step("first", &[]);
        broken.tree.insert("ours/kept", "unread");
        assert_eq!(
            said(&history(
                base.clone(),
                Some(base.clone()),
                vec![broken.clone(), step("second", &["ours/kept", "ours/new"])]
            )),
            ["ours/new:0:0: added -- by second, against first (C-0)"]
        );
        // Unread in the base as well: there is nothing to read it by.
        let mut unread = base.clone();
        unread.tree.insert("ours/kept", "unread");
        assert_eq!(
            said(&history(
                unread.clone(),
                Some(unread),
                vec![broken, step("second", &["ours/kept", "ours/new"])]
            )),
            Vec::<String>::new()
        );
        assert!(reads(&base.tree, "ours/kept"));
    }

    /// State transition over a change whose start is not its base: what
    /// lies between the base and the first step the rule compares is no
    /// step, and the change as a whole, judged against its base, finds it;
    /// what a step found already is said once, by the step. The oracle is
    /// the rule's statement (archreview-r47 R47-3): the list only shrinks
    /// against the base and each commit.
    /// Verifies: STD-TEST-03
    #[test]
    fn the_change_as_a_whole_is_judged_against_its_base_besides_its_steps() {
        let base = step("base", &["ours/kept"]);
        assert_eq!(
            said(&history(
                base,
                Some(step("start", &["ours/kept", "ours/early"])),
                vec![step("first", &["ours/kept", "ours/early", "ours/late"])],
            )),
            [
                "ours/early:0:0: added -- by the change as a whole, against base (C-0)",
                "ours/late:0:0: added -- by first, against start (C-0)"
            ]
        );
    }

    /// Equivalence partitioning over where a grant stands: in the change's
    /// base it lets the step stand; written by an earlier step of the change
    /// itself it grants nothing. The oracle is §15 and decision 0279 §5,
    /// that no block grants itself.
    /// Verifies: STD-TEST-03
    #[test]
    fn a_grant_stands_in_the_base_never_in_a_step_of_the_change() {
        let granted = step("base", &["ours/kept", "grants/new"]);
        assert_eq!(
            said(&history(
                granted.clone(),
                Some(granted),
                vec![step("first", &["ours/kept", "grants/new", "ours/new"])]
            )),
            Vec::<String>::new()
        );
        let base = step("base", &["ours/kept"]);
        assert_eq!(
            said(&history(
                base.clone(),
                Some(base),
                vec![
                    step("first", &["ours/kept", "grants/new"]),
                    step("second", &["ours/kept", "grants/new", "ours/new"]),
                ]
            )),
            ["ours/new:0:0: added -- by second, against first (C-0)"]
        );
    }

    /// State transition at the subject's introduction: a step from a tree
    /// without it to one with it is no verdict and fails, but for the
    /// commit the rule names, which is said; at the history's start --
    /// nothing before -- no step is compared, and a history of no step
    /// holds its start, else its base, to the day. The oracle is the rule's
    /// statement (archreview-r47 R47-3).
    /// Verifies: STD-TEST-03
    #[test]
    fn a_base_without_the_subject_gives_no_verdict_but_for_its_introduction() {
        let without = step("old", &["elsewhere"]);
        let found = said(&history(
            without.clone(),
            Some(without.clone()),
            vec![
                step("first", &["ours/a"]),
                step("second", &["ours/a", "ours/b"]),
            ],
        ));
        assert_eq!(
            found,
            [
                format!(
                    "ours/:0:0: no verdict: first holds ours/, and old before it holds none to \
                 compare it with -- only {INTRODUCED} introduced it; judge the change from a base \
                 that holds it (C-0)"
                ),
                "ours/b:0:0: added -- by second, against first (C-0)".to_owned()
            ]
        );
        let judged = check_history(
            &[ADDED],
            &history(
                without.clone(),
                Some(without.clone()),
                vec![
                    step(INTRODUCED, &["ours/a"]),
                    step("the index", &["ours/a"]),
                ],
            ),
        );
        assert_eq!(judged.findings, []);
        assert_eq!(
            judged.introduced,
            [format!(
                "C-0: {INTRODUCED} introduces ours/, judged by nothing before it as its \
                 introduction"
            )]
        );
        // Neither tree holds it: nothing to compare, nothing wrong.
        assert_eq!(
            said(&history(
                without.clone(),
                Some(without.clone()),
                vec![step("first", &["other"])]
            )),
            Vec::<String>::new()
        );
        // The history's start: nothing before the first commit.
        assert_eq!(
            said(&history(
                without.clone(),
                None,
                vec![step("first", &["ours/a"]), step("the index", &["ours/a"])]
            )),
            Vec::<String>::new()
        );
        // The last tree is held to the day: the last step's, else the
        // start's, else the base's.
        let bad = step("bad", &["ours/bad"]);
        for history in [
            history(without.clone(), None, vec![bad.clone()]),
            history(without.clone(), Some(bad.clone()), Vec::new()),
            history(bad.clone(), None, Vec::new()),
        ] {
            assert_eq!(said(&history), ["ours/bad:0:0: bad (C-0)"], "{history:?}");
        }
        assert_eq!(
            said(&history(bad.clone(), Some(bad), vec![without])),
            Vec::<String>::new()
        );
    }

    /// The day each judging of [`WRITTEN`] was handed, by the step's name.
    fn written_days(change: &Change<'_>) -> Vec<Finding> {
        vec![Finding {
            path: "ours/".to_owned(),
            line: 0,
            column: 0,
            rule: "C-0",
            message: change
                .written
                .map_or_else(|| "no day".to_owned(), |day| day.to_string()),
        }]
    }

    /// A rule that says the day each step it compares was written.
    const WRITTEN: ChangeRule = ChangeRule {
        compared: Some(Compared {
            subject: "ours/",
            places: &["ours/"],
            present: ours,
            reads,
            introduced: INTRODUCED,
            grown: written_days,
        }),
        held: None,
        ..ADDED
    };

    /// Boundary values over a step's day against the run's (2026-12-23): a
    /// commit written before the run is judged on its own day, one written
    /// on the run's day or after it on the run's -- an author's day ahead
    /// stretches nothing -- and the change as a whole on no one day. The
    /// oracle is decision 0412 point 6: a step's verdict is the tree's,
    /// whatever day it is judged on.
    /// Verifies: STD-TEST-03
    #[test]
    fn each_step_is_judged_on_the_day_it_was_written_never_after_the_run() {
        let dated = |name: &str, files: &[&str], day: &str| Step {
            day: Some(Day::written(day).expect("a day")),
            ..step(name, files)
        };
        let base = Step {
            day: None,
            ..step("base", &["ours/kept"])
        };
        let found: Vec<String> = check_history(
            &[WRITTEN],
            &history(
                base.clone(),
                Some(base),
                vec![
                    dated("first", &["ours/kept", "ours/a"], "2026-12-01"),
                    dated("second", &["ours/kept", "ours/b"], "2026-12-23"),
                    dated("the index", &["ours/kept", "ours/c"], "2027-02-01"),
                ],
            ),
        )
        .findings
        .iter()
        .map(|finding| finding.message.clone())
        .collect();
        assert_eq!(
            found,
            [
                "2026-12-01 -- by first, against base",
                "2026-12-23 -- by second, against first",
                "2026-12-23 -- by the index, against second",
                "no day -- by the change as a whole, against base",
            ]
        );
    }

    /// Example over a case: a pair is a history of one step on its base,
    /// which is where the change starts; a case whose day is none is no
    /// history.
    /// Verifies: STD-TEST-03
    #[test]
    fn a_case_is_a_history_of_one_step_on_its_base() {
        let pair = Pair {
            name: "two added",
            says: "added",
            base: &[("ours/kept", "")],
            tree: &[("ours/kept", ""), ("ours/b", ""), ("ours/a", "")],
            today: "2026-12-22",
        };
        let history = pair.history().expect("a day");
        assert_eq!(history.today.to_string(), "2026-12-22");
        assert_eq!(history.start.as_ref(), Some(&history.base));
        assert_eq!(history.base.name, "the base");
        assert_eq!(history.steps.len(), 1);
        assert_eq!(history.steps[0].name, "the change");
        assert_eq!(
            (history.base.day, history.steps[0].day),
            (None, Some(history.today)),
            "a case's change is written on its day, its base on none"
        );
        assert_eq!(history.last().len(), 3);
        assert_eq!(
            said(&history),
            [
                "ours/a:0:0: added -- by the change, against the base (C-0)",
                "ours/b:0:0: added -- by the change, against the base (C-0)"
            ]
        );
        assert_eq!(change_places(&[ADDED, ADDED]), ["grants/", "ours/"]);
        assert_eq!(compared_places(&[ADDED, ADDED]), ["ours/"]);
        assert_eq!(
            (ADDED.holds, ADDED.class),
            (
                "no file added under ours/ but by the base's grant, and no ours/bad",
                Class::Budget
            )
        );
        assert_eq!(
            Pair {
                today: "2026-02-30",
                ..pair
            }
            .history(),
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
