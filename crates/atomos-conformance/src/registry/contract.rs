// SPDX-License-Identifier: Apache-2.0

//! The registry's contract (decision 0279, section 1): every rule held by
//! a check or by review with its reason, every check naming rules that
//! exist, every recorded standard resting on a record -- over one tree,
//! C-RULES-2 -- and, over a change, every id kept and the rules held by
//! review no more than at the base, C-RULES-3.
//!
//! Over one tree, a finding is:
//!
//! 1. a rule a book defines that no check names and no review explains;
//! 2. a check that names a rule no book defines, or one withdrawn, or names
//!    an id that is no bare id of a book (`CONTRIBUTING:C-LISTS-1`); a
//!    setting whose reason names no rule;
//! 3. a recorded standard whose sources name no record, or name one the
//!    tree does not hold -- a decision, a settled question, a roadmap row,
//!    a section of CONTRIBUTING, a heading or former number of the
//!    configuration rulebook, a path, a rule; the coordinator's register
//!    and the owner's messages lie outside the tree and are held to their
//!    form -- a standard naming a rule no book defines, a standard whose
//!    state is none;
//! 4. a check of the shell's script its table names that the script does
//!    not define, and one the script defines or runs where it is handed
//!    that no row names -- a row leaves only with its check's code; a
//!    review of a rule no book defines, or of a rule a check holds but in
//!    part (`in part: <why>`, what review holds beside the check), and a
//!    review in part of a rule no check holds;
//!
//! and the books' own form -- an id defined twice, out of the grammar, by
//! two books -- is C-RULES-1's (`crate::rule_ids`), which reads the same
//! books. A debt class (0279's R and H) is no class a rule of this crate or
//! a job can declare ([`crate::Class`]); a check of the shell's script of
//! such a class stands only as a debt of its table, whose rows the lists'
//! rules hold to their last day and their roadmap row.
//!
//! Over a change, a finding is an id the base defines or withdrew that the
//! change defines nowhere and lists withdrawn nowhere -- an id is never
//! deleted, reused or renumbered -- an id the base withdrew defined again,
//! and more rules held by review -- alone, or beside a check that holds
//! them in part -- than at the base.

use std::collections::{BTreeMap, BTreeSet};

use super::books::{self, Defined, Place};
use super::holders::{self, Check, Holder};
use super::tables::{self, Holding, IN_PART, REVIEWS, Review, State, WITHDRAWN};
use super::{named, of_a_book};
use crate::{
    Breaker, Case, Cases, Change, ChangeRule, Class, Compared, Expected, Finding, Pair,
    PairBreaker, Reach, Rule, Set, Tree,
};

/// The id of the contract over one tree.
const ID: &str = "C-RULES-2";

/// The id of the contract over a change.
const GROWTH_ID: &str = "C-RULES-3";

/// The shell's script, whose checks the legacy checks' table names.
const SCRIPT: &str = "ci/legacy.sh";

/// What the contract reads: the books, the lists, the Rust and the
/// settings.
const PLACES: &[&str] = &[
    "CONTRIBUTING.md",
    "Cargo.toml",
    "ci/",
    "clippy.toml",
    "crates/",
    "deny.toml",
    "docs/",
    "fuzz/targets/",
];

/// A finding of `rule` at `path` and `line`.
fn finding(rule: &'static str, path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule,
        message,
    }
}

/// The rules each review of `reviews` covers in `defined`, by its id: a
/// rule, or every rule of one book from the run's first to its last in the
/// book's order. A review that covers none is said apart, by its line, with
/// why.
pub(crate) fn covered(
    reviews: &[Review],
    defined: &Defined,
) -> (BTreeMap<String, usize>, Vec<(usize, String)>) {
    let mut rules = BTreeMap::new();
    let mut wrong = Vec::new();
    for review in reviews {
        let first = defined.ids.get(&review.first);
        let ids: Vec<String> = match (&review.last, first) {
            (_, None) => {
                wrong.push((review.line, review.first.clone()));
                continue;
            }
            (None, Some(_)) => vec![review.first.clone()],
            (Some(last), Some(start)) => match defined.ids.get(last) {
                Some(end) if end.path == start.path && end.line >= start.line => defined
                    .of(start.path)
                    .filter(|(_, place)| place.line >= start.line && place.line <= end.line)
                    .map(|(id, _)| id.to_owned())
                    .collect(),
                _ => {
                    wrong.push((review.line, last.clone()));
                    continue;
                }
            },
        };
        rules.extend(ids.into_iter().map(|id| (id, review.line)));
    }
    (rules, wrong)
}

/// The ids `tree` withdrew: its withdrawn rules' and its withdrawn
/// standards'.
fn withdrawn(tree: &Tree) -> BTreeSet<String> {
    tables::withdrawn(tree)
        .into_iter()
        .map(|row| row.id)
        .chain(
            tables::standards(tree)
                .0
                .into_iter()
                .filter(|standard| matches!(standard.state, State::Withdrawn(_)))
                .map(|standard| standard.id),
        )
        .collect()
}

/// What a source is to a recorded standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A record the tree holds, or one outside it in its form.
    Record,
    /// No record, and no claim to one.
    Unrecorded,
    /// A claim to a record the tree does not hold: why it is none.
    Unheld(&'static str),
}

/// What a recorded standard's sources may rest on, as the tree holds it:
/// its decisions, its settled questions, its roadmap's rows, the sections
/// of CONTRIBUTING and the headings and former numbers of the
/// configuration rulebook.
struct Records {
    /// The numbers of the decisions of `docs/decisions/`.
    decisions: BTreeSet<String>,
    /// The ids of the settled questions of `docs/QUESTIONS.md`.
    questions: BTreeSet<String>,
    /// The ids of the roadmap's rows.
    rows: BTreeSet<String>,
    /// The sections of CONTRIBUTING by their sign and number, `\u{a7}12`;
    /// none where the tree holds no CONTRIBUTING.
    sections: Option<BTreeSet<String>>,
    /// The configuration rulebook's text, where the tree holds it.
    rulebook: Option<String>,
}

impl Records {
    /// The records `tree` holds.
    fn of(tree: &Tree) -> Self {
        let text = |path: &str| {
            tree.file(path)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        };
        let decisions = tree
            .under(&["docs/decisions/"])
            .filter_map(|(path, _)| {
                let name = path.strip_prefix("docs/decisions/")?;
                let (number, _) = name.split_once('-')?;
                (number.len() == 4 && number.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| number.to_owned())
            })
            .collect();
        let questions = text(crate::lists::QUESTIONS).map_or_else(BTreeSet::new, |text| {
            crate::lists::questions::questions(&text)
                .into_iter()
                .filter(|(_, question)| !question.open)
                .map(|(id, _)| id)
                .collect()
        });
        let rows = text(crate::lists::ROADMAP).map_or_else(BTreeSet::new, |text| {
            crate::roadmap::done(&text).into_keys().collect()
        });
        let sections = text("CONTRIBUTING.md").map(|text| {
            text.lines()
                .filter(|line| line.starts_with('#'))
                .filter_map(|line| line.trim_start_matches('#').split_whitespace().next())
                .filter(|word| word.starts_with('\u{a7}'))
                .map(str::to_owned)
                .collect()
        });
        Self {
            decisions,
            questions,
            rows,
            sections,
            rulebook: text("docs/schema/rules.md"),
        }
    }

    /// What `source` is to a recorded standard: a record the tree holds; no
    /// record and no claim to one -- the owner's words without their time,
    /// a round of the owner's; or a claim to a record the tree does not
    /// hold, with why. The coordinator's register of
    /// decisions (`D-<YYYYMMDD>-<HHMM>`) and the owner's messages lie
    /// outside the tree: each is held to its form alone.
    fn resolve(&self, tree: &Tree, source: &str, defined: &Defined) -> Source {
        let digits =
            |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let held = |yes: bool, why: &'static str| {
            if yes {
                Source::Record
            } else {
                Source::Unheld(why)
            }
        };
        if source.len() == 4 && digits(source) {
            return held(
                self.decisions.contains(source),
                "which is no decision of docs/decisions/",
            );
        }
        if source.starts_with("Q-") {
            return held(
                self.questions.contains(source),
                "which is no settled question of docs/QUESTIONS.md",
            );
        }
        if crate::roadmap::is_id(source) {
            return held(self.rows.contains(source), "which is no row of the roadmap");
        }
        if let Some(entry) = source.strip_prefix("D-") {
            let parts: Vec<&str> = entry.split('-').collect();
            let formed = matches!(
                parts.as_slice(),
                [day, time] | [day, time, _]
                    if day.len() == 8 && digits(day) && time.len() == 4 && digits(time)
            ) && parts.get(2).is_none_or(|count| digits(count));
            return held(
                formed,
                "which is no entry of the coordinator's register: `D-<YYYYMMDD>-<HHMM>`, and \
                 `-<n>` for its n-th",
            );
        }
        if let Some(said) = source.strip_prefix("owner ") {
            let checked = said.len() == 16
                && said.bytes().enumerate().all(|(at, byte)| match at {
                    4 | 7 => byte == b'-',
                    10 => byte == b' ',
                    13 => byte == b':',
                    _ => byte.is_ascii_digit(),
                });
            return if checked {
                Source::Record
            } else {
                Source::Unrecorded
            };
        }
        if let Some(rest) = source.strip_prefix("CONTRIBUTING") {
            let Some(sections) = &self.sections else {
                return Source::Unheld("which the tree does not hold");
            };
            return match rest.split_whitespace().next() {
                // A section, or a numbered item of one, `\u{a7}15.6`.
                Some(section) if section.starts_with('\u{a7}') => held(
                    sections.contains(section)
                        || section
                            .split_once('.')
                            .is_some_and(|(whole, _)| sections.contains(whole)),
                    "which is no section of CONTRIBUTING.md",
                ),
                _ => Source::Record,
            };
        }
        if let Some(name) = source.strip_prefix("rules.md ") {
            let Some(rulebook) = &self.rulebook else {
                return Source::Unheld("which the tree does not hold");
            };
            // A rule by its id or its former number, or a heading.
            let found = defined.ids.contains_key(name)
                || rulebook.contains(&format!("({name})"))
                || rulebook.contains(&format!("| {name} |"))
                || rulebook.lines().any(|line| {
                    line.starts_with('#') && line.trim_start_matches('#').trim() == name
                });
            return held(found, "which the configuration rulebook does not hold");
        }
        if source.starts_with("docs/") {
            let path = source.split_whitespace().next().unwrap_or(source);
            return held(tree.file(path).is_some(), "which the tree does not hold");
        }
        if source.starts_with("STD-") {
            return Source::Unheld("which is a standard: a standard rests on records");
        }
        // A rule of a book, or a run of one, `API-200..209`.
        let first = source.split_once("..").map_or(source, |(first, _)| first);
        if of_a_book(first) && named(first) == [first] {
            return held(defined.ids.contains_key(first), "which no book defines");
        }
        Source::Unrecorded
    }
}

/// Every place `tree` breaks the registry's contract.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let defined = books::defined(tree);
    let gone = withdrawn(tree);
    let mut unnamed = Vec::new();
    let holders = holders::read(tree, ID, &mut found, &mut unnamed);
    let held: BTreeMap<&str, &Holder> = holders
        .iter()
        .filter(|holder| defined.ids.contains_key(&holder.id))
        .map(|holder| (holder.id.as_str(), holder))
        .collect();
    let reviews = tables::reviews(tree);
    let (reviewed, unreviewable) = covered(&reviews, &defined);
    let partly = |line: usize| {
        reviews
            .iter()
            .any(|review| review.line == line && review.partly)
    };
    for (id, place) in &defined.ids {
        if place.path == books::STANDARDS {
            continue;
        }
        match (held.get(id.as_str()), reviewed.get(id)) {
            (None, None) => found.push(finding(
                ID,
                place.path,
                place.line,
                format!(
                    "{id} is a rule no check holds and no review explains: name it where its \
                     check is defined -- a rule's id or `verifies`, a job's `Held`, a test's \
                     `Verifies:`, a setting's reason, a legacy check's row -- or say why review \
                     holds it in {REVIEWS}"
                ),
            )),
            (Some(holder), Some(line)) if !partly(*line) => found.push(finding(
                ID,
                REVIEWS,
                *line,
                format!(
                    "reviews {id}, which {} holds: take the rule out of the review, or say what \
                     review holds beside the check, `{IN_PART}<why>`",
                    said(holder)
                ),
            )),
            (None, Some(line)) if partly(*line) => found.push(finding(
                ID,
                REVIEWS,
                *line,
                format!(
                    "reviews {id} in part, and no check holds the rest: name the rule where its \
                     check is defined, or review it whole"
                ),
            )),
            _ => {}
        }
    }
    for (line, id) in unreviewable {
        found.push(finding(
            ID,
            REVIEWS,
            line,
            format!(
                "reviews {id}, which no book defines -- or a run whose last rule is not after its \
                 first in one book: name rules a book defines"
            ),
        ));
    }
    for holder in &holders {
        if let Some(why) = unknown(holder, &defined, &gone) {
            found.push(finding(ID, &holder.path, holder.line, why));
        }
        if let Check::Legacy(name) = &holder.check
            && !defines(tree, name)
        {
            found.push(finding(
                ID,
                &holder.path,
                holder.line,
                format!("names the check {name}, which neither {SCRIPT} nor ci/ defines"),
            ));
        }
    }
    found.extend(unlisted(tree, &holders));
    found.extend(unnamed.into_iter().map(|(path, line)| {
        finding(
            ID,
            &path,
            line,
            "is a setting whose reason names no rule: end its reason with the id of the rule it \
             holds, `(C-PROCESS-4)`"
                .to_owned(),
        )
    }));
    found.extend(standards(tree, &defined));
    found.sort_by(|left, right| (&left.path, left.line).cmp(&(&right.path, right.line)));
    found.dedup();
    found
}

/// What is wrong with the standards of `tree`, whose books define
/// `defined`.
fn standards(tree: &Tree, defined: &Defined) -> Vec<Finding> {
    let (standards, wrong) = tables::standards(tree);
    let mut found: Vec<Finding> = wrong
        .into_iter()
        .map(|(line, said)| {
            finding(
                ID,
                books::STANDARDS,
                line,
                format!(
                    "says `{said}` where a standard's state stands: `recorded`, `to be \
                     replaced: <by what>`, `unconfirmed`, or `withdrawn: <its successor or why>`"
                ),
            )
        })
        .collect();
    let records = Records::of(tree);
    for standard in standards {
        let mut rests = false;
        // A standard to be replaced stands on its records until its
        // successor is built.
        let recorded = matches!(standard.state, State::Recorded | State::Replaced(_));
        if recorded {
            for source in standard.sources.split(", ").map(str::trim) {
                match records.resolve(tree, source, defined) {
                    Source::Record => rests = true,
                    Source::Unrecorded => {}
                    Source::Unheld(why) => found.push(finding(
                        ID,
                        books::STANDARDS,
                        standard.line,
                        format!(
                            "{} rests on {source}, {why}: name a record the tree holds",
                            standard.id
                        ),
                    )),
                }
            }
        }
        if recorded && !rests {
            found.push(finding(
                ID,
                books::STANDARDS,
                standard.line,
                format!(
                    "{} is recorded, and its sources name no record: a decision, a settled \
                     question, a rule, a roadmap row, a book's paragraph, or the owner's message \
                     checked by its day and time (`owner YYYY-MM-DD HH:MM`) -- else it is \
                     unconfirmed",
                    standard.id
                ),
            ));
        }
        if let Holding::Rules(rules) = &standard.holding {
            for rule in rules {
                let why = if rule.starts_with("STD-") && defined.ids.contains_key(rule) {
                    "which is a standard: a standard is held by rules"
                } else if defined.ids.contains_key(rule) {
                    continue;
                } else {
                    "which no book defines"
                };
                found.push(finding(
                    ID,
                    books::STANDARDS,
                    standard.line,
                    format!(
                        "{} names {rule} as a rule that holds it, {why}: name a rule by its id, \
                         or say `review: <why>`",
                        standard.id
                    ),
                ));
            }
        }
    }
    found
}

/// How a finding names the check `holder` is of.
fn said(holder: &Holder) -> String {
    match &holder.check {
        Check::Rule(id) => format!("the rule {id} of atomos-conformance"),
        Check::Declared => format!("the check declared at {}:{}", holder.path, holder.line),
        Check::Test(name) => format!("the test {name} of {}", holder.path),
        Check::Setting => format!("the setting at {}:{}", holder.path, holder.line),
        Check::Legacy(name) => format!("the legacy check {name}"),
    }
}

/// Why the id `holder` names is no rule a check may hold, where it is
/// none: an id of a book that its books do not define, or withdrew; for a
/// check that names only rules -- a job's, a setting's, a legacy check's --
/// any id that is no bare id of a book. A test names requirements and
/// other ids beside rules, which the trace's own check judges (roadmap
/// M0.131).
fn unknown(holder: &Holder, defined: &Defined, gone: &BTreeSet<String>) -> Option<String> {
    let id = &holder.id;
    let only_rules = matches!(
        holder.check,
        Check::Declared | Check::Setting | Check::Legacy(_)
    );
    // A rule of this crate names rules a book defines too; a crate's own
    // test holds that on the repository ([`super::unknown_verified`]),
    // since a case's tree holds no book of every rule.
    if defined.ids.contains_key(id) || matches!(holder.check, Check::Rule(_)) {
        None
    } else if gone.contains(id) {
        Some(format!(
            "{} names {id}, which is withdrawn: name the rule that took its place",
            said(holder)
        ))
    } else if of_a_book(id) {
        Some(format!(
            "{} names {id}, which no book of the registry defines: name the rule by its id, or \
             define it beside its rule in its book",
            said(holder)
        ))
    } else if only_rules {
        Some(format!(
            "{} names `{id}`, which is no bare id of a book of the registry: an id is written \
             bare, `C-LISTS-1`, never with its book's name",
            said(holder)
        ))
    } else {
        None
    }
}

/// Whether `tree` defines the check `name`: a function of the shell's
/// script, or a program of `ci/` by its path.
fn defines(tree: &Tree, name: &str) -> bool {
    if name.starts_with("ci/") {
        return tree.file(name).is_some();
    }
    let opening = format!("{name}() {{");
    tree.file(SCRIPT).is_some_and(|bytes| {
        String::from_utf8_lossy(bytes)
            .lines()
            .any(|line| line == opening)
    })
}

/// Every check of the shell's script that no row of its table names: a
/// function the script defines, `check_<name>() {` at a line's start, and
/// a check a stage runs where it is handed, `listed <name>` opening a
/// command. A row then leaves the table only with its check's code: a
/// stage asks `listed` and runs nothing where no row hands it the check,
/// and would pass in silence (decision 0279, section 5: a row leaves with
/// its check).
fn unlisted(tree: &Tree, holders: &[Holder]) -> Vec<Finding> {
    let Some(bytes) = tree.file(SCRIPT) else {
        return Vec::new();
    };
    let rows: BTreeSet<&str> = holders
        .iter()
        .filter_map(|holder| match &holder.check {
            Check::Legacy(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let table = super::legacy::TABLE;
    let mut found = Vec::new();
    for (index, line) in String::from_utf8_lossy(bytes).lines().enumerate() {
        if let Some(name) = line
            .strip_suffix("() {")
            .filter(|name| name.starts_with("check_") && !name.contains(char::is_whitespace))
            && !rows.contains(name)
        {
            found.push(finding(
                ID,
                SCRIPT,
                index + 1,
                format!(
                    "defines the check {name}, which no row of {table} names: a check leaves \
                     with its row -- take its code out with the row, or give it its row back"
                ),
            ));
        }
        for name in asked(line) {
            if !rows.contains(name) {
                found.push(finding(
                    ID,
                    SCRIPT,
                    index + 1,
                    format!(
                        "runs {name} where it is handed, and no row of {table} names it: a check \
                         leaves with its row -- take its code out with the row, or give it its \
                         row back"
                    ),
                ));
            }
        }
    }
    found
}

/// The checks `line` of the shell's script asks whether it was handed:
/// each name after `listed` where `listed` opens a command -- at the line's
/// start, or after `!`, `&&`, `||`, `;`, `(`, `if`, `then` or `elif` -- and
/// none in a comment.
fn asked(line: &str) -> Vec<&str> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return Vec::new();
    }
    let word = |before: &str, opener: &str| {
        before.strip_suffix(opener).is_some_and(|rest| {
            rest.is_empty()
                || !opener.starts_with(char::is_alphabetic)
                || rest.ends_with(|character: char| character.is_whitespace() || character == ';')
        })
    };
    let mut names = Vec::new();
    let mut from = 0;
    while let Some(at) = trimmed[from..].find("listed ") {
        let start = from + at;
        from = start + "listed ".len();
        let before = trimmed[..start].trim_end();
        let opens = before.is_empty()
            || ["!", "&&", "||", ";", "(", "if", "then", "elif"]
                .iter()
                .any(|opener| word(before, opener));
        let name = trimmed[from..]
            .split(|character: char| {
                !(character.is_ascii_alphanumeric() || "_./-".contains(character))
            })
            .next()
            .unwrap_or_default();
        if opens && !name.is_empty() {
            names.push(name);
        }
    }
    names
}

/// How many rules `tree` holds by review, where it keeps its reviews; none
/// where it keeps none. The rules its reviews cover, whole or in part: the
/// tree's own contract (C-RULES-2) fails a whole review of a rule a check
/// holds, so that the count is the rules held by review alone and those
/// held by review beside a check, and the change is held without reading
/// the base's checks.
fn reviewed(tree: &Tree) -> Option<usize> {
    tree.file(REVIEWS)?;
    Some(
        covered(&tables::reviews(tree), &books::defined(tree))
            .0
            .len(),
    )
}

/// Every id a step of the change drops or reuses, and more rules held by
/// review alone than in the tree before it.
fn growth(change: &Change<'_>) -> Vec<Finding> {
    let mut found = Vec::new();
    let base = books::defined(change.before);
    let tree = books::defined(change.tree);
    let base_gone = withdrawn(change.before);
    let tree_gone = withdrawn(change.tree);
    for (id, Place { path, line }) in &base.ids {
        if !tree.ids.contains_key(id) && !tree_gone.contains(id) {
            found.push(finding(
                GROWTH_ID,
                path,
                0,
                format!(
                    "{id}, defined at the base ({path}:{line}), is defined nowhere: an id is \
                     never deleted, reused or renumbered -- keep its rule, or list it in \
                     {WITHDRAWN} with its successor or why"
                ),
            ));
        }
    }
    for id in &base_gone {
        match tree.ids.get(id) {
            Some(place) if !id.starts_with("STD-") => found.push(finding(
                GROWTH_ID,
                place.path,
                place.line,
                format!(
                    "defines {id}, which the base withdrew: an id is never reused -- give the \
                     rule the next free id of its topic"
                ),
            )),
            None if !tree_gone.contains(id) => found.push(finding(
                GROWTH_ID,
                WITHDRAWN,
                0,
                format!(
                    "drops {id}, which the base withdrew: a withdrawn id keeps its row, with its \
                     successor or why"
                ),
            )),
            _ => {}
        }
    }
    if let (Some(before), Some(now)) = (reviewed(change.before), reviewed(change.tree))
        && now > before
    {
        found.push(finding(
            GROWTH_ID,
            REVIEWS,
            0,
            format!(
                "holds {now} rules by review, alone or beside a check, {before} at the base: the \
                 count only falls -- hold a new rule by a check, or end a review where a check \
                 holds its rule"
            ),
        ));
    }
    found
}

/// The registry's contract over one tree.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every rule a book defines is held by a check that names it or by review with its \
                reason; every check names rules a book defines, by their bare ids; every recorded \
                standard rests on a record and names rules that exist; every check a table names \
                exists in its home",
    verifies: &["REQ-CI-592"],
    // Positive (decision 0279, section 2): the registry's levels matched to
    // one another and to the homes of the checks.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: a rule in one book is judged by the checks of every home.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a rule no check holds and no review explains",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "A rule (C-OURS-1). Another (C-OURS-2).\n",
                ),
                (
                    "crates/a/tests/a.rs",
                    "/// Verifies: C-OURS-1.\n#[test]\nfn holds() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 1,
                says: "C-OURS-2 is a rule no check holds and no review explains",
            }]),
        },
        Breaker {
            name: "a check that names a rule no book defines, and one withdrawn",
            files: &[
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-OURS-9\tC-OURS-1 took its place\n",
                ),
                ("CONTRIBUTING.md", "A rule (C-OURS-1).\n"),
                (
                    "crates/a/src/lib.rs",
                    "const A: Held = Held { id: \"C-OURS-1\", class: Class::Positive };\n\
                     const B: Held = Held { id: \"C-OURS-8\", class: Class::Positive };\n\
                     const C: Held = Held { id: \"C-OURS-9\", class: Class::Positive };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 2,
                    says: "names C-OURS-8, which no book of the registry defines",
                },
                Expected {
                    path: "crates/a/src/lib.rs",
                    line: 3,
                    says: "names C-OURS-9, which is withdrawn",
                },
            ]),
        },
        Breaker {
            name: "a check that names an id with its book's name",
            files: &[
                ("CONTRIBUTING.md", "A rule (C-OURS-1).\n"),
                (
                    "crates/a/src/lib.rs",
                    "const A: Held = Held { id: \"C-OURS-1\", class: Class::Positive };\n\
                     const B: Held = Held { id: \"CONTRIBUTING:C-OURS-1\", class: Class::Positive };\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 2,
                says: "which is no bare id of a book of the registry",
            }]),
        },
        Breaker {
            name: "a setting whose reason names no rule",
            files: &[
                ("CONTRIBUTING.md", "A rule (C-OURS-1).\n"),
                (
                    "clippy.toml",
                    "disallowed-methods = [\n    { path = \"a::b\", reason = \"held (C-OURS-1)\" },\n    { path = \"a::c\", reason = \"no id\" },\n]\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "clippy.toml",
                line: 3,
                says: "is a setting whose reason names no rule",
            }]),
        },
        Breaker {
            name: "a recorded standard on no record, one naming no rule a book defines, a state \
                   that is none, one resting on records the tree does not hold",
            files: &[
                ("CONTRIBUTING.md", "A rule (C-OURS-1).\n"),
                ("docs/QUESTIONS.md", "| Q-30 | **Settled.** Yes. |\n"),
                (
                    "crates/a/tests/a.rs",
                    "/// Verifies: C-OURS-1.\n#[test]\nfn holds() {}\n",
                ),
                (
                    "ci/rules/standards.tsv",
                    "# kind: data\n# columns:\tid\tarea\tstate\trules\tstatement\twhy\n\
                     STD-SEC-01\tSEC\trecorded\tC-OURS-1\tSaid.\towner 2026-12-01\n\
                     STD-SEC-02\tSEC\trecorded\tC-OURS-1, S-WORD-9, STD-SEC-01\tSaid.\tQ-30\n\
                     STD-SEC-03\tSEC\tsaid once\treview: x\tSaid.\tQ-30\n\
                     STD-SEC-04\tSEC\trecorded\tC-OURS-1\tSaid.\tC-FAKE-9, 0280, STD-SEC-01, \
                     owner 2026-12-01 07:40\nSTD-SEC-05\tSEC\tto be replaced: a library\tC-OURS-1\t\
                     Said.\towner 2026-12-01\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 3,
                    says: "STD-SEC-01 is recorded, and its sources name no record",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 4,
                    says: "STD-SEC-02 names S-WORD-9 as a rule that holds it, which no book \
                           defines",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 4,
                    says: "STD-SEC-02 names STD-SEC-01 as a rule that holds it, which is a \
                           standard",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 5,
                    says: "says `said once` where a standard's state stands",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 6,
                    says: "STD-SEC-04 rests on C-FAKE-9, which no book defines",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 6,
                    says: "STD-SEC-04 rests on 0280, which is no decision of docs/decisions/",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 6,
                    says: "STD-SEC-04 rests on STD-SEC-01, which is a standard",
                },
                Expected {
                    path: "ci/rules/standards.tsv",
                    line: 7,
                    says: "STD-SEC-05 is recorded, and its sources name no record",
                },
            ]),
        },
        Breaker {
            name: "a legacy check the script does not define, a review of no rule and of a held \
                   one",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "A rule (C-OURS-1). Another (C-OURS-2).\n",
                ),
                (
                    "ci/rules/legacy-checks.tsv",
                    "# kind: exceptions\n# columns:\tcheck\tstage\trules\tclass\twhy\n\
                     check_gone\tcontract\tC-OURS-1\tP\tuntil: 2027-01-31\trow: M0.89\tported \
                     at CI-8\n",
                ),
                ("ci/legacy.sh", "other() {\n    :\n}\n"),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1\tjudgement\nC-OURS-2\t\
                     judgement\nC-OURS-7\tjudgement\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/rules/legacy-checks.tsv",
                    line: 3,
                    says: "names the check check_gone, which neither ci/legacy.sh nor ci/ \
                           defines",
                },
                Expected {
                    path: "ci/rules/reviews.tsv",
                    line: 3,
                    says: "reviews C-OURS-1, which the legacy check check_gone holds",
                },
                Expected {
                    path: "ci/rules/reviews.tsv",
                    line: 5,
                    says: "reviews C-OURS-7, which no book defines",
                },
            ]),
        },
        Breaker {
            name: "a check of the shell's script no row of its table names: a function it \
                   defines, and checks a stage runs where it is handed",
            files: &[
                ("CONTRIBUTING.md", "A rule (C-OURS-1).\n"),
                (
                    "ci/rules/legacy-checks.tsv",
                    "# kind: exceptions\n# columns:\tcheck\tstage\trules\tclass\twhy\n\
                     check_one\tdeps\tC-OURS-1\tP\tuntil: 2027-01-31\trow: M0.89\tported \
                     at CI-8\n",
                ),
                (
                    "ci/legacy.sh",
                    "check_one() {\n    :\n}\ncheck_two() {\n    :\n}\nstage_deps() {\n    \
                     listed check_one && check_one\n    listed check_three && check_three\n    \
                     if listed ci/gone.py; then :; fi\n    # listed check_four\n    \
                     note \"each listed in a list\"\n    crates_listed x\n    \
                     [ -n \"$x\" ] && if listed check_five; then :; fi\n    \
                     motif listed check_six\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/legacy.sh",
                    line: 4,
                    says: "defines the check check_two, which no row of \
                           ci/rules/legacy-checks.tsv names",
                },
                Expected {
                    path: "ci/legacy.sh",
                    line: 9,
                    says: "runs check_three where it is handed, and no row of \
                           ci/rules/legacy-checks.tsv names it",
                },
                Expected {
                    path: "ci/legacy.sh",
                    line: 10,
                    says: "runs ci/gone.py where it is handed, and no row of \
                           ci/rules/legacy-checks.tsv names it",
                },
                Expected {
                    path: "ci/legacy.sh",
                    line: 14,
                    says: "runs check_five where it is handed, and no row of \
                           ci/rules/legacy-checks.tsv names it",
                },
            ]),
        },
        Breaker {
            name: "a review of a held rule that is no review in part, and one in part of a rule \
                   no check holds",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "A (C-OURS-1). B (C-OURS-2). C (C-OURS-3).\n",
                ),
                (
                    "crates/a/tests/a.rs",
                    "/// Verifies: C-OURS-1, C-OURS-2.\n#[test]\nfn holds() {}\n",
                ),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1\tin part: the rest is prose\n\
                     C-OURS-2\tjudgement\nC-OURS-3\tin part: nothing holds it\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/rules/reviews.tsv",
                    line: 4,
                    says: "reviews C-OURS-2, which the test holds of crates/a/tests/a.rs holds",
                },
                Expected {
                    path: "ci/rules/reviews.tsv",
                    line: 5,
                    says: "reviews C-OURS-3 in part, and no check holds the rest",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every rule held by a check of each home or by review, every standard on its \
                   record",
            files: &[
                (
                    "CONTRIBUTING.md",
                    "Rules (C-OURS-1, C-OURS-2). (C-OURS-3) (C-OURS-4) (C-OURS-5) (C-OURS-6).\n",
                ),
                (
                    "docs/api/standard.md",
                    "| API-100 | MUST | a |\n| API-101 | MUST | b |\n| API-102 | MUST | c |\n",
                ),
                (
                    "crates/a/tests/a.rs",
                    "/// Verifies: C-OURS-1, REQ-CI-1, M5.191.\n#[test]\nfn holds() {}\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "const A: Held = Held { id: \"C-OURS-2\", class: Class::Positive };\n",
                ),
                (
                    "deny.toml",
                    "skip = [\n    { crate = \"a\", reason = \"one version (C-OURS-3)\" },\n]\n",
                ),
                (
                    "Cargo.toml",
                    "[workspace.lints.clippy]\npartial_pub_fields = \"deny\" # C-OURS-6\n",
                ),
                (
                    "fuzz/targets/read_a.rs",
                    "//! Fuzzes the reader.\n//!\n//! Verifies: C-OURS-4.\n",
                ),
                (
                    "ci/rules/legacy-checks.tsv",
                    "# kind: exceptions\n# columns:\tcheck\tstage\trules\tclass\twhy\n\
                     check_one\tcontract\tC-OURS-5\tR\tuntil: 2027-01-31\trow: M0.89\tported \
                     at CI-8\n",
                ),
                (
                    "ci/legacy.sh",
                    "check_one() {\n    :\n}\nstage_contract() {\n    listed check_one && \
                     check_one\n}\n",
                ),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nAPI-100..API-102\tuntil M3.38\n\
                     C-OURS-1\tin part: what the test leaves\n",
                ),
                ("docs/decisions/0279-the-rules.md", "# 0279\n"),
                (
                    "ci/rules/standards.tsv",
                    "# kind: data\n# columns:\tid\tarea\tstate\trules\tstatement\twhy\n\
                     STD-SEC-01\tSEC\trecorded\tC-OURS-1, API-101\tSaid.\t0279, owner \
                     2026-12-01\nSTD-SEC-02\tSEC\trecorded\treview: judgement\tSaid.\towner \
                     2026-12-01 07:40\nSTD-SEC-03\tSEC\tunconfirmed\treview: x\tSaid.\towner \
                     2026-12-01\nSTD-SEC-04\tSEC\twithdrawn: STD-SEC-01\treview: x\tSaid.\tQ-1\n\
                     STD-SEC-05\tSEC\tto be replaced: a library\tC-OURS-1\tSaid.\t0279\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a tree of no books and no checks",
            files: &[("crates/a/src/lib.rs", "pub fn a() {}\n")],
            links: &[],
        },
    ]),
};

/// What the registry's contract over a change compares: the books, the
/// registry's tables beside them.
const GROWN: &[&str] = &["CONTRIBUTING.md", "ci/rules/", "docs/"];

/// The commit that brought in CONTRIBUTING.md, the first book: every tree
/// after it holds rules to compare, the ids its books define.
const BOOKS_INTRODUCED: &str = "e3f11e25af01133a68fa798f4a96a2d8fa465a7e";

/// Whether `tree` holds the first book, and so rules to compare.
fn has_books(tree: &Tree) -> bool {
    tree.file("CONTRIBUTING.md").is_some()
}

/// Whether a book or a table of `tree` reads as the contract reads it:
/// always, as a book is text and a table's row it cannot read is the
/// tree's own contract's finding (C-RULES-2), never the change's.
fn always_read(_tree: &Tree, _path: &str) -> bool {
    true
}

/// The registry's contract over a change.
pub(crate) const GROWTH: ChangeRule = ChangeRule {
    id: GROWTH_ID,
    statement: "every id the base defines or withdrew stays defined or withdrawn, a withdrawn id is \
                never defined again, and the rules held by review, alone or beside a check, are no \
                more than at the base",
    verifies: &["REQ-CI-592"],
    // Budget (decision 0279, section 2), as C-LISTS-2's: the count of the
    // rules held by review is a figure that only falls, and the ids
    // a quantity that only grows, each against the base's.
    class: Class::Budget,
    places: PLACES,
    compared: Some(Compared {
        subject: "CONTRIBUTING.md",
        places: GROWN,
        present: has_books,
        reads: always_read,
        introduced: BOOKS_INTRODUCED,
        grown: growth,
    }),
    held: None,
    breakers: Cases::of(&[
        PairBreaker {
            name: "an id deleted, and one renumbered",
            base: &[("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-2).\n")],
            tree: &[("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-3).\n")],
            today: "2026-12-26",
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 0,
                says: "C-OURS-2, defined at the base (CONTRIBUTING.md:1), is defined nowhere",
            }]),
        },
        PairBreaker {
            name: "a withdrawn id reused, and one dropped from the withdrawn",
            base: &[
                ("CONTRIBUTING.md", "A (C-OURS-1).\n"),
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-OURS-2\tgone\nC-OURS-3\tgone\n",
                ),
            ],
            tree: &[
                ("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-2).\n"),
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-OURS-4\tgone\n",
                ),
            ],
            today: "2026-12-26",
            expects: Cases::of(&[
                Expected {
                    path: "CONTRIBUTING.md",
                    line: 1,
                    says: "defines C-OURS-2, which the base withdrew",
                },
                Expected {
                    path: "ci/rules/withdrawn.tsv",
                    line: 0,
                    says: "drops C-OURS-3, which the base withdrew",
                },
            ]),
        },
        PairBreaker {
            name: "more rules held by review than at the base",
            base: &[
                ("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-2).\n"),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1\tjudgement\n",
                ),
            ],
            tree: &[
                ("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-2).\n"),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1..C-OURS-2\tjudgement\n",
                ),
            ],
            today: "2026-12-26",
            expects: Cases::of(&[Expected {
                path: "ci/rules/reviews.tsv",
                line: 0,
                says: "holds 2 rules by review, alone or beside a check, 1 at the base",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Pair {
            name: "ids kept, one withdrawn with why, a standard withdrawn in its row, fewer \
                   reviews",
            base: &[
                ("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-2).\n"),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1..C-OURS-2\tjudgement\n",
                ),
                (
                    "ci/rules/standards.tsv",
                    "# kind: data\n# columns:\tid\tarea\tstate\trules\tstatement\twhy\n\
                     STD-SEC-01\tSEC\trecorded\tC-OURS-1\tSaid.\tQ-1\n",
                ),
            ],
            tree: &[
                ("CONTRIBUTING.md", "A (C-OURS-1). C (C-OURS-3).\n"),
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-OURS-2\tC-OURS-3 took its place\n",
                ),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1\tjudgement\n",
                ),
                (
                    "ci/rules/standards.tsv",
                    "# kind: data\n# columns:\tid\tarea\tstate\trules\tstatement\twhy\n\
                     STD-SEC-01\tSEC\twithdrawn: STD-SEC-02\treview: x\tSaid.\tQ-1\n\
                     STD-SEC-02\tSEC\trecorded\tC-OURS-1\tSaid.\tQ-1\n",
                ),
            ],
            today: "2026-12-26",
        },
        Pair {
            name: "an id the base withdrew kept withdrawn, its row as it was",
            base: &[
                ("CONTRIBUTING.md", "A (C-OURS-1).\n"),
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-OURS-2\tgone\n",
                ),
            ],
            tree: &[
                ("CONTRIBUTING.md", "A (C-OURS-1). B (C-OURS-3).\n"),
                (
                    "ci/rules/withdrawn.tsv",
                    "# kind: data\n# columns:\tid\twhy\nC-OURS-2\tgone\n",
                ),
            ],
            today: "2026-12-26",
        },
        Pair {
            name: "a base that keeps no reviews",
            base: &[("CONTRIBUTING.md", "A (C-OURS-1).\n")],
            tree: &[
                ("CONTRIBUTING.md", "A (C-OURS-1).\n"),
                (
                    "ci/rules/reviews.tsv",
                    "# kind: data\n# columns:\trule\twhy\nC-OURS-1\tjudgement\n",
                ),
            ],
            today: "2026-12-26",
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{Records, Source, covered, said};
    use crate::Tree;
    use crate::registry::books;
    use crate::registry::holders::{Check, Holder};
    use crate::registry::tables::Review;

    /// Verifies: C-RULES-2.
    ///
    /// Technique: partition of a review's run -- one rule, a run in one
    /// book, a run backwards, a run across two books, a run to an id no
    /// book defines, and a first id no book defines. Oracle: decision 0279,
    /// section 1: a review names a rule, or a run of one book's rules in
    /// its order.
    #[test]
    fn a_run_covers_one_book_s_rules_from_its_first_to_its_last_and_a_wrong_one_none() {
        let mut tree = Tree::new();
        tree.insert(
            "CONTRIBUTING.md",
            "A (C-OURS-1).\nB (C-OURS-2).\nC (C-OURS-3).\n",
        );
        tree.insert("docs/schema/rules.md", "- **S-WORD-1. One.** Text.\n");
        let defined = books::defined(&tree);
        let review = |line, first: &str, last: Option<&str>| Review {
            line,
            first: first.to_owned(),
            last: last.map(str::to_owned),
            partly: false,
            why: "why".to_owned(),
        };
        let (rules, wrong) = covered(
            &[
                review(1, "C-OURS-1", Some("C-OURS-2")),
                review(2, "C-OURS-3", None),
                review(3, "C-OURS-2", Some("C-OURS-1")),
                review(4, "C-OURS-1", Some("S-WORD-1")),
                review(5, "C-OURS-1", Some("C-NONE-1")),
                review(6, "C-NONE-2", None),
            ],
            &defined,
        );
        assert_eq!(
            rules.into_iter().collect::<Vec<_>>(),
            [
                ("C-OURS-1".to_owned(), 1),
                ("C-OURS-2".to_owned(), 1),
                ("C-OURS-3".to_owned(), 2),
            ]
        );
        assert_eq!(
            wrong,
            [
                (3, "C-OURS-1".to_owned()),
                (4, "S-WORD-1".to_owned()),
                (5, "C-NONE-1".to_owned()),
                (6, "C-NONE-2".to_owned()),
            ]
        );
    }

    /// Verifies: C-RULES-2.
    ///
    /// Technique: exhaustive over the kinds of check. Oracle: decision
    /// 0279, section 1: a finding names the check where it is defined.
    #[test]
    fn a_finding_names_each_kind_of_check_where_it_is_defined() {
        let holder = |check| Holder {
            id: "C-OURS-1".to_owned(),
            check,
            class: None,
            path: "crates/a/src/lib.rs".to_owned(),
            line: 2,
        };
        let said: Vec<String> = [
            Check::Rule("C-OURS-2"),
            Check::Declared,
            Check::Test("held".to_owned()),
            Check::Setting,
            Check::Legacy("check_held".to_owned()),
        ]
        .into_iter()
        .map(|check| said(&holder(check)))
        .collect();
        assert_eq!(
            said,
            [
                "the rule C-OURS-2 of atomos-conformance",
                "the check declared at crates/a/src/lib.rs:2",
                "the test held of crates/a/src/lib.rs",
                "the setting at crates/a/src/lib.rs:2",
                "the legacy check check_held",
            ]
        );
    }

    /// A tree that holds each kind of record a standard may rest on.
    fn records() -> Tree {
        let mut tree = Tree::new();
        for (path, text) in [
            ("docs/decisions/0279-the-rules.md", "# 0279\n"),
            ("docs/decisions/README.md", "# The decisions\n"),
            (
                "docs/QUESTIONS.md",
                "| Q-030 | **Settled.** Yes. |\n| Q-031 | **Open** -- asked. |\n\
                 | Q-032 | **OpenAPI** 3.2. |\n",
            ),
            (
                "docs/planning/roadmap.md",
                "| Id | Item | Weight | Done | Source |\n| --- | --- | --- | --- | --- |\n\
                 | M0.2 | The registry | 1 | 90 | round 16 |\n",
            ),
            (
                "CONTRIBUTING.md",
                "# Contributing\n\n## \u{a7}12 Hardening\n\nA rule (C-OURS-1).\n",
            ),
            (
                "docs/schema/rules.md",
                "## Values\n\n- **S-WORD-1 (D6). A word.** Text.\n| N3 | S-WORD-3 |\n",
            ),
            ("docs/api/standard.md", "| API-012 | MUST | a |\n"),
        ] {
            tree.insert(path, text.as_bytes());
        }
        tree
    }

    /// Verifies: REQ-CI-592. Technique: partition -- each kind of record
    /// the tree holds, and the records outside it held to their form.
    /// Oracle: specification (decision 0279, section 1: a standard on a
    /// decision, a settled question, a rule or a roadmap row is recorded;
    /// review of the block, finding 3: a source is the record it names, as
    /// the tree holds it).
    #[test]
    fn a_source_is_a_record_where_the_tree_holds_what_it_names() {
        let tree = records();
        let defined = books::defined(&tree);
        let held = Records::of(&tree);
        let resolved = |source: &str| held.resolve(&tree, source, &defined);
        for source in [
            "0279",
            "Q-030",
            "Q-032",
            "M0.2",
            "D-20261223-0720",
            "D-20261223-0720-2",
            "CONTRIBUTING \u{a7}12",
            "CONTRIBUTING \u{a7}12.6",
            "CONTRIBUTING preamble",
            "rules.md D6",
            "rules.md N3",
            "rules.md Values",
            "rules.md S-WORD-1",
            "docs/schema/rules.md",
            "docs/schema/rules.md \u{a7}Values",
            "owner 2026-12-22 07:40",
            "C-OURS-1",
            "API-012",
            "API-012..019",
        ] {
            assert_eq!(resolved(source), Source::Record, "{source}");
        }
    }

    /// Verifies: REQ-CI-592. Technique: partition -- each kind of record
    /// the tree does not hold, a record outside it out of its form, and
    /// sources that are no record and claim none. Oracle: specification
    /// (review of the block, finding 3: a recorded standard resting on a
    /// source the tree does not hold is refused; the owner's words without
    /// their time are no record, and claim none).
    #[test]
    fn a_claim_to_a_record_the_tree_does_not_hold_is_refused_and_no_claim_is_no_record() {
        let tree = records();
        let defined = books::defined(&tree);
        let held = Records::of(&tree);
        let resolved = |source: &str| held.resolve(&tree, source, &defined);
        for (source, why) in [
            ("0280", "which is no decision of docs/decisions/"),
            ("Q-031", "which is no settled question"),
            ("Q-999", "which is no settled question"),
            ("Q-x", "which is no settled question"),
            ("M9.9", "which is no row of the roadmap"),
            ("D-2026", "which is no entry of the coordinator's register"),
            (
                "D-20261223-07a0",
                "which is no entry of the coordinator's register",
            ),
            (
                "D-20261223-0720-x",
                "which is no entry of the coordinator's register",
            ),
            (
                "CONTRIBUTING \u{a7}99",
                "which is no section of CONTRIBUTING.md",
            ),
            (
                "CONTRIBUTING \u{a7}99.1",
                "which is no section of CONTRIBUTING.md",
            ),
            (
                "rules.md Z9",
                "which the configuration rulebook does not hold",
            ),
            ("docs/none.md", "which the tree does not hold"),
            ("STD-SEC-01", "which is a standard"),
            ("C-FAKE-9", "which no book defines"),
            ("API-099..100", "which no book defines"),
        ] {
            let said = resolved(source);
            assert!(
                matches!(said, Source::Unheld(unheld) if unheld.starts_with(why)),
                "{source}: {said:?}"
            );
        }
        for source in [
            "owner 2026-12-22",
            "owner (undated)",
            "owner 2026-12-22 07-40",
            "owner 2026-12-22 0a:40",
            "M0",
            "M.1",
            "279",
            "R23",
            "round 16",
            "the owner, once",
        ] {
            assert_eq!(resolved(source), Source::Unrecorded, "{source}");
        }
        // Without CONTRIBUTING or the rulebook, a claim to either is refused.
        let bare = Tree::new();
        let none = Records::of(&bare);
        let empty = books::defined(&bare);
        for source in ["CONTRIBUTING \u{a7}12", "rules.md D6"] {
            assert_eq!(
                none.resolve(&bare, source, &empty),
                Source::Unheld("which the tree does not hold"),
                "{source}"
            );
        }
    }
}
