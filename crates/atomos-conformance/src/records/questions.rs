// SPDX-License-Identifier: Apache-2.0

//! The questions' relations are said by both their rows.
//!
//! An answer of `docs/QUESTIONS.md` is overtaken by a later one as a
//! decision is by a later record: superseded, in part or whole, amended or
//! withdrawn. The conformance audit of 2026-12-22 found the later answer
//! built while the earlier row still read as in force, and lanes building
//! on it; so a relation between two rows is said by both. A row says one in
//! either voice:
//!
//! - **the earlier's**, passive: `superseded`, `replaced`, `overtaken`,
//!   `reversed`, `amended`, `changed`, `refined`, `extended` or
//!   `withdrawn`, then what
//!   may stand before its agent -- `in part`, `again`, a date or a time,
//!   bold's asterisks -- and `by Q-<n>`, a list of rows joined by commas
//!   and `and` naming each later row;
//! - **the later's**, active: `supersedes`, `replaces`, `reverses`,
//!   `amends`, `changes`, `refines`, `extends` or `withdraws` (or their
//!   `-ing` forms), `in part` or not, and the list of the earlier rows --
//!   each passive word's active form, so that a relation is read whichever
//!   row says it.
//!
//! A relation is said of the row it stands in, or of the row named just
//! before its word, apart by white space alone (`as Q-511 replaces
//! Q-474`). Each relation holds three things: both rows are there, the
//! later the one with the higher id, as ids are given in order; the earlier
//! row is **marked** -- one of its markers names the later, a marker being
//! a bold run that holds a passive word (`**Superseded 2026-12-13 by
//! Q-403**`, `**Amended 2026-12-20**`, `**The display name superseded by
//! Q-380**`) and running on to the next bold run or the row's end, as the
//! rows' dated amendments are written; and the later row **names** the
//! earlier. A row that names itself so quotes another's words and says no
//! relation. Two rows under one id are the `ids` rule's; the first is the
//! one read here.
//!
//! An earlier row whose mark another lane writes stands in
//! `ci/questions-unmarked.tsv` until then, a debt as every list of
//! exceptions keeps one (its last day and roadmap row, held by C-LISTS-1):
//! the earlier question and the later, which excuse that pair's mark
//! alone. A row whose pair is marked, or which no row says, is paid and is
//! found, so that the list only shrinks; a list that is not there holds no
//! debt.

use std::collections::{BTreeMap, BTreeSet};

use super::{document, finding};
use crate::{Finding, Tree};

/// The questions.
pub(super) const QUESTIONS: &str = "docs/QUESTIONS.md";

/// The questions' rows not yet marked, each a debt.
const UNMARKED: &str = "ci/questions-unmarked.tsv";

/// The words the earlier row's voice says a relation by, and a marker
/// holds.
const PASSIVE: [&str; 9] = [
    "superseded",
    "replaced",
    "overtaken",
    "reversed",
    "amended",
    "changed",
    "refined",
    "extended",
    "withdrawn",
];

/// The words the later row's voice says a relation by.
const ACTIVE: [&str; 16] = [
    "supersedes",
    "superseding",
    "replaces",
    "replacing",
    "reverses",
    "reversing",
    "amends",
    "amending",
    "changes",
    "changing",
    "refines",
    "refining",
    "extends",
    "extending",
    "withdraws",
    "withdrawing",
];

/// The voice a relation is said in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Voice {
    /// The earlier row's: it is superseded, amended or withdrawn by the later.
    Passive,
    /// The later row's: it supersedes, amends or withdraws the earlier.
    Active,
}

/// A relation a row says: `later` overtakes `earlier`, by `verb`, in part
/// where the row says so.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Relation {
    later: u32,
    earlier: u32,
    voice: Voice,
    verb: &'static str,
    in_part: bool,
}

/// A row: the line it is on, and its text after its id's cell.
struct Row<'a> {
    line: usize,
    text: &'a str,
}

/// A question's id as written: three digits at least, as the index numbers
/// them.
pub(super) fn id(number: u32) -> String {
    format!("Q-{number:03}")
}

/// Whether the byte before `at` in `text` joins a word.
fn joined_before(text: &str, at: usize) -> bool {
    at.checked_sub(1).is_some_and(|before| {
        text.as_bytes()[before].is_ascii_alphanumeric() || text.as_bytes()[before] == b'_'
    })
}

/// Whether the byte at `at` in `text` joins a word.
fn joined_at(text: &str, at: usize) -> bool {
    text.as_bytes()
        .get(at)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// The question `text` names at `at` -- `Q-` and its digits, a word of its
/// own, never `DQ-8` or `Q-C2` -- and where the name ends.
fn question_at(text: &str, at: usize) -> Option<(u32, usize)> {
    if !text[at..].starts_with("Q-") || joined_before(text, at) {
        return None;
    }
    let start = at + "Q-".len();
    let digits = super::leading_digits(&text[start..]);
    let end = start + digits.len();
    if digits.is_empty() || joined_at(text, end) {
        return None;
    }
    Some((digits.parse().ok()?, end))
}

/// Every question `text` names.
pub(super) fn named(text: &str) -> BTreeSet<u32> {
    text.match_indices("Q-")
        .filter_map(|(at, _)| question_at(text, at).map(|(number, _)| number))
        .collect()
}

/// The questions of the list `text` begins with at `at`: one, then each
/// after `, and `, `, ` or ` and `.
fn listed(text: &str, at: usize) -> Vec<u32> {
    let Some((first, mut end)) = question_at(text, at) else {
        return Vec::new();
    };
    let mut numbers = vec![first];
    loop {
        let next = [", and ", ", ", " and "]
            .into_iter()
            .filter(|separator| text[end..].starts_with(separator))
            .find_map(|separator| question_at(text, end + separator.len()));
        let Some((number, after)) = next else {
            return numbers;
        };
        numbers.push(number);
        end = after;
    }
}

/// Where the agent of a passive word ending at `at` in `lower` begins: past
/// what may stand between -- white space, bold's asterisks, a date or a
/// time, `in part`, `again` -- and `by `; none where no `by ` follows.
fn agent(lower: &str, mut at: usize) -> Option<usize> {
    loop {
        at += lower[at..]
            .find(|character: char| !" *~".contains(character))
            .unwrap_or(lower.len() - at);
        let rest = &lower[at..];
        if rest.starts_with(|character: char| character.is_ascii_digit()) {
            at += rest
                .find(|character: char| !(character.is_ascii_digit() || "-:".contains(character)))
                .unwrap_or(rest.len());
        } else if let Some(word) = ["in part", "again"]
            .into_iter()
            .find(|word| rest.starts_with(word))
        {
            at += word.len();
        } else {
            return rest.starts_with("by ").then_some(at + "by ".len());
        }
    }
}

/// The words of `words` that stand at `at` in `lower` as a word of its own.
fn word_at(lower: &str, at: usize, words: &[&'static str]) -> Option<&'static str> {
    words.iter().copied().find(|word| {
        lower[at..].starts_with(word)
            && !joined_before(lower, at)
            && !joined_at(lower, at + word.len())
    })
}

/// The row a relation's word at `at` in `text` is said of: the question
/// named just before it, apart by white space alone, or the row `row`
/// whose text it is.
fn subject(text: &str, at: usize, row: u32) -> u32 {
    let before = text[..at].trim_end_matches(' ');
    if before.len() == at {
        return row;
    }
    before
        .rfind("Q-")
        .and_then(|start| question_at(text, start))
        .filter(|(_, end)| *end == before.len())
        .map_or(row, |(number, _)| number)
}

/// Every relation the row `row` says, in `text`, of two rows.
fn relations(row: u32, text: &str) -> Vec<Relation> {
    let lower = text.to_ascii_lowercase();
    let mut said = Vec::new();
    for (at, _) in lower.char_indices() {
        if let Some(verb) = word_at(&lower, at, &PASSIVE)
            && let Some(start) = agent(&lower, at + verb.len())
        {
            let earlier = subject(text, at, row);
            let in_part = lower[at + verb.len()..start].contains("in part");
            said.extend(listed(text, start).into_iter().map(|later| Relation {
                later,
                earlier,
                voice: Voice::Passive,
                verb,
                in_part,
            }));
        }
        if let Some(verb) = word_at(&lower, at, &ACTIVE) {
            let mut start = at + verb.len();
            let in_part = lower[start..].starts_with(" in part");
            if in_part {
                start += " in part".len();
            }
            if lower[start..].starts_with(' ') {
                let later = subject(text, at, row);
                said.extend(listed(text, start + 1).into_iter().map(|earlier| Relation {
                    later,
                    earlier,
                    voice: Voice::Active,
                    verb,
                    in_part,
                }));
            }
        }
    }
    said.retain(|relation| relation.later != relation.earlier);
    said
}

/// The markers of `text`: each a bold run that holds a passive word, from
/// its opening to the next bold run's or the text's end. Bold runs are the
/// text's `**` taken in pairs.
fn markers(text: &str) -> Vec<&str> {
    let lower = text.to_ascii_lowercase();
    let asterisks: Vec<usize> = lower.match_indices("**").map(|(at, _)| at).collect();
    let runs: Vec<(usize, usize)> = asterisks
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[open, close]| (*open, *close))
        .collect();
    runs.iter()
        .enumerate()
        .filter(|(_, (open, close))| {
            (open + 2..*close)
                .any(|at| lower.is_char_boundary(at) && word_at(&lower, at, &PASSIVE).is_some())
        })
        .map(|(index, (open, _))| {
            &text[*open..runs.get(index + 1).map_or(text.len(), |next| next.0)]
        })
        .collect()
}

/// Whether the row whose text is `text` is marked as overtaken by `later`.
fn marked(text: &str, later: u32) -> bool {
    markers(text)
        .into_iter()
        .any(|marker| named(marker).contains(&later))
}

/// The rows of `text`: each id's first, by its number.
fn rows(text: &str) -> BTreeMap<u32, Row<'_>> {
    let mut rows = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let Some(rest) = line.strip_prefix("| ") else {
            continue;
        };
        let Some((number, end)) = question_at(rest, 0) else {
            continue;
        };
        let Some(after) = rest[end..].strip_prefix(" |") else {
            continue;
        };
        rows.entry(number).or_insert(Row {
            line: index + 1,
            text: after,
        });
    }
    rows
}

/// What a relation says, in its row's words.
fn saying(relation: &Relation) -> String {
    match relation.voice {
        Voice::Passive => format!(
            "{} says it is {} by {}",
            id(relation.earlier),
            relation.verb,
            id(relation.later)
        ),
        Voice::Active => format!(
            "{} says it {} {}",
            id(relation.later),
            relation.verb,
            id(relation.earlier)
        ),
    }
}

/// A finding of this rule: its file, its line and what it says.
type Said = BTreeSet<(&'static str, usize, String)>;

/// The debts of `ci/questions-unmarked.tsv`, each pair of rows -- the
/// earlier and the later -- by the line it stands on; each line that is no
/// such row, a finding in `said`. A list that is not there holds no debt.
fn debts(tree: &Tree, said: &mut Said) -> BTreeMap<(u32, u32), usize> {
    let mut debts = BTreeMap::new();
    let Some(bytes) = tree.file(UNMARKED) else {
        return debts;
    };
    let whole = |cell: &str| {
        question_at(cell, 0)
            .filter(|(_, end)| *end == cell.len())
            .map(|(number, _)| number)
    };
    for (index, written) in String::from_utf8_lossy(bytes).lines().enumerate() {
        if written.is_empty() || written.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = written.split('\t').collect();
        let pair = match columns.as_slice() {
            [earlier, later, _, _, _] => whole(earlier).zip(whole(later)),
            _ => None,
        };
        let Some(pair) = pair else {
            said.insert((
                UNMARKED,
                index + 1,
                "is no row of the list: a row is the earlier question, the later, `until: \
                 <YYYY-MM-DD>`, `row: M<milestone>.<item>` and why, by tabs"
                    .to_owned(),
            ));
            continue;
        };
        debts.insert(pair, index + 1);
    }
    debts
}

/// What overtakes a row, by what it makes of it and whether in part: each
/// as the inventory of sources writes it, keyed so that decisions come
/// first and rows by number.
type Overtakers = BTreeMap<(Overtaken, bool), BTreeSet<(bool, u32, String)>>;

/// What a relation's verb makes of the earlier row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Overtaken {
    /// Superseded, in part or whole: `superseded`, `replaced`, `overtaken`,
    /// `reversed` and their active forms.
    Superseded,
    /// Amended: `amended`, `changed`, `refined`, `extended` and theirs.
    Amended,
    /// Withdrawn: `withdrawn` and its.
    Withdrawn,
}

impl Overtaken {
    /// What `verb`, a word of [`PASSIVE`] or [`ACTIVE`], makes of the
    /// earlier row.
    fn of(verb: &str) -> Self {
        if verb.starts_with("withdr") {
            Self::Withdrawn
        } else if ["amend", "chang", "refin", "extend"]
            .iter()
            .any(|stem| verb.starts_with(stem))
        {
            Self::Amended
        } else {
            Self::Superseded
        }
    }
}

/// The days a row's `marker` says it was amended on: the day after each
/// word of the passive voice that amends -- `amended`, `changed`,
/// `refined`, `extended` -- past spaces, brackets and asterisks.
fn amended_on(marker: &str) -> Vec<&str> {
    let lower = marker.to_ascii_lowercase();
    lower
        .char_indices()
        .filter_map(|(at, _)| {
            let verb = word_at(&lower, at, &PASSIVE)?;
            (Overtaken::of(verb) == Overtaken::Amended).then_some(at + verb.len())
        })
        .filter_map(|after| {
            super::decisions::day_at(marker[after..].trim_start_matches([' ', '(', '*', ':', '~']))
        })
        .collect()
}

/// Every settled question's state as the inventory of sources says it, by
/// its id, read from the relations its rows say and the decisions'
/// headers say of it (`overtaken`: each decision, the question it names in
/// its field `Supersedes`, `Supersedes in part` or `Amends`, and which):
/// its status -- `withdrawn`; `superseded by` the rows and decisions that
/// supersede it whole; `in force in part; superseded in part by` those
/// that supersede a part of it; or `in force` -- and its newest amendment,
/// `amended by` the rows and decisions that amend it and `amended <day>`
/// of the newest day its markers say it was amended on, `; ` between them,
/// or `-`. Each list names the decisions first, linked to their records
/// (`linked`: a decision's number to its link), then the rows. A relation
/// the rows do not both say right -- of a row that is not there, or of a
/// later row with the lower id -- is C-RECORDS-1's finding, and none here.
pub(super) fn stated(
    text: &str,
    overtaken: &[(String, u32, super::decisions::Relation)],
    linked: &dyn Fn(&str) -> Option<String>,
) -> BTreeMap<String, super::Stated> {
    use super::decisions::Relation as Decided;
    let rows = rows(text);
    // Of each row, by its number: what overtakes it, each as the inventory
    // writes it, keyed so that decisions come first and rows by number.
    let mut by: BTreeMap<u32, Overtakers> = BTreeMap::new();
    for (number, row) in &rows {
        for relation in relations(*number, row.text) {
            if !rows.contains_key(&relation.earlier) || relation.later < relation.earlier {
                continue;
            }
            by.entry(relation.earlier)
                .or_default()
                .entry((Overtaken::of(relation.verb), relation.in_part))
                .or_default()
                .insert((true, relation.later, id(relation.later)));
        }
    }
    for (decision, question, relation) in overtaken {
        let (Some(link), true) = (linked(decision), rows.contains_key(question)) else {
            continue;
        };
        let kind = match relation {
            Decided::Amends => (Overtaken::Amended, false),
            Decided::SupersedesInPart => (Overtaken::Superseded, true),
            Decided::Supersedes | Decided::Absorbs => (Overtaken::Superseded, false),
        };
        by.entry(*question)
            .or_default()
            .entry(kind)
            .or_default()
            .insert((false, 0, link));
    }
    let mut stated = BTreeMap::new();
    for (number, row) in &rows {
        let relations = by.remove(number).unwrap_or_default();
        let named = |kinds: &[(Overtaken, bool)]| -> String {
            let mut all: BTreeSet<&(bool, u32, String)> = BTreeSet::new();
            for kind in kinds {
                all.extend(relations.get(kind).into_iter().flatten());
            }
            all.into_iter()
                .map(|(_, _, said)| said.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let whole = named(&[(Overtaken::Superseded, false)]);
        let part = named(&[(Overtaken::Superseded, true)]);
        let status =
            if !named(&[(Overtaken::Withdrawn, false), (Overtaken::Withdrawn, true)]).is_empty() {
                "withdrawn".to_owned()
            } else if !whole.is_empty() {
                format!("superseded by {whole}")
            } else if !part.is_empty() {
                format!("in force in part; superseded in part by {part}")
            } else {
                "in force".to_owned()
            };
        let amending = named(&[(Overtaken::Amended, false), (Overtaken::Amended, true)]);
        let day = markers(row.text).into_iter().flat_map(amended_on).max();
        let amendment = [
            (!amending.is_empty()).then(|| format!("amended by {amending}")),
            day.map(|day| format!("amended {day}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ");
        stated.insert(
            id(*number),
            super::Stated {
                amendment: if amendment.is_empty() {
                    "-".to_owned()
                } else {
                    amendment
                },
                status,
            },
        );
    }
    stated
}

/// Every finding of a relation between two rows not said by both.
pub(super) fn check(tree: &Tree, findings: &mut Vec<Finding>) {
    // A questions file that is not there, or no UTF-8, is the `ids` rule's
    // finding already.
    let Ok(text) = document(tree, QUESTIONS) else {
        return;
    };
    let rows = rows(text);
    let mut said = Said::new();
    let debts = debts(tree, &mut said);
    let mut owed = BTreeSet::new();
    for (number, row) in &rows {
        for relation in relations(*number, row.text) {
            let (Some(earlier), Some(later)) =
                (rows.get(&relation.earlier), rows.get(&relation.later))
            else {
                let missing = if rows.contains_key(&relation.earlier) {
                    relation.later
                } else {
                    relation.earlier
                };
                said.insert((
                    QUESTIONS,
                    row.line,
                    format!(
                        "{}, and {} is no row of {QUESTIONS}: name the row that is meant",
                        saying(&relation),
                        id(missing)
                    ),
                ));
                continue;
            };
            if relation.later < relation.earlier {
                said.insert((
                    QUESTIONS,
                    row.line,
                    format!(
                        "{}, but {} is the earlier row: ids are given in order, so the row that \
                         overtakes another has the higher; name the row that is meant",
                        saying(&relation),
                        id(relation.later)
                    ),
                ));
                continue;
            }
            let pair = (relation.earlier, relation.later);
            if marked(earlier.text, relation.later) {
                // Marked: a debt of the pair is paid.
            } else if debts.contains_key(&pair) {
                owed.insert(pair);
            } else {
                said.insert((
                    QUESTIONS,
                    earlier.line,
                    format!(
                        "{}, and {}'s row is not marked: mark it where it is overtaken, in bold, \
                         naming {} (`**Superseded <date> by {}**`, or in part, amended, \
                         withdrawn)",
                        saying(&relation),
                        id(relation.earlier),
                        id(relation.later),
                        id(relation.later)
                    ),
                ));
            }
            if !named(later.text).contains(&relation.earlier) {
                said.insert((
                    QUESTIONS,
                    later.line,
                    format!(
                        "{}, and {}'s row does not name {}: a relation is said by both its rows, \
                         the later saying what it supersedes, amends or withdraws",
                        saying(&relation),
                        id(relation.later),
                        id(relation.earlier)
                    ),
                ));
            }
        }
    }
    for ((earlier, later), line) in &debts {
        if !owed.contains(&(*earlier, *later)) {
            said.insert((
                UNMARKED,
                *line,
                format!(
                    "{} is marked as overtaken by {}, or no row of {QUESTIONS} says that \
                     relation: the debt is paid, so its row goes (the list only shrinks)",
                    id(*earlier),
                    id(*later)
                ),
            ));
        }
    }
    findings.extend(
        said.into_iter()
            .map(|(path, line, message)| finding(path, line, message)),
    );
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{
        ACTIVE, PASSIVE, QUESTIONS, Relation, UNMARKED, Voice, agent, check, listed, marked,
        markers, named, question_at, relations, rows,
    };
    use crate::Tree;

    /// Verifies: REQ-CI-679. Technique: partition over the marks of a
    /// settled question's row -- amended, changed, refined and extended
    /// with their day; superseded and withdrawn, which amend nothing;
    /// another question's row overtaking it, and a decision; a relation to
    /// a question the file holds no row of. Oracle:
    /// specification -- the inventory of sources' Status and Newest
    /// amendment of a settled question, as the questions' reader reads its
    /// row.
    #[test]
    fn a_question_s_state_and_newest_amendment_are_read_from_its_marks() {
        let text = "| Q-1 | a **Changed 2026-12-16:** b; **Superseded in part 2026-12-18 by \
                    Q-2** |\n| Q-2 | c, superseding in part Q-1; **refined 2026-12-20** |\n\
                    | Q-3 | d **Withdrawn 2026-12-21 by Q-4** |\n\
                    | Q-4 | e, superseding in part Q-9 |\n";
        let linked = |number: &str| Some(format!("[{number}](../decisions/{number}-x.md)"));
        // A decision that amends Q-4, and one that amends Q-7, of which the
        // file holds no row.
        let overtaken = [
            (
                "0009".to_owned(),
                4,
                super::super::decisions::Relation::Amends,
            ),
            (
                "0010".to_owned(),
                7,
                super::super::decisions::Relation::Amends,
            ),
        ];
        let stated = super::stated(text, &overtaken, &linked);
        let said = |id: &str| {
            stated
                .get(id)
                .map(|stated| (stated.status.as_str(), stated.amendment.as_str()))
        };
        assert_eq!(
            said("Q-001"),
            Some((
                "in force in part; superseded in part by Q-002",
                "amended 2026-12-16"
            ))
        );
        assert_eq!(said("Q-002"), Some(("in force", "amended 2026-12-20")));
        assert_eq!(said("Q-003"), Some(("withdrawn", "-")));
        assert_eq!(
            said("Q-004"),
            Some(("in force", "amended by [0009](../decisions/0009-x.md)"))
        );
        // A relation to a question of no row states nothing of it.
        assert_eq!(said("Q-007"), None);
        assert_eq!(said("Q-009"), None);
        assert_eq!(stated.len(), 4);
    }

    /// A questions file of one row a text, numbered from one.
    fn table(texts: &[String]) -> String {
        texts
            .iter()
            .enumerate()
            .fold(String::new(), |mut file, (index, text)| {
                writeln!(file, "| Q-{} | {text} |", index + 1).expect("a String takes any text");
                file
            })
    }

    /// The findings of `check` over `text` as the questions, each as
    /// `line: message`.
    fn said(text: &str) -> Vec<String> {
        said_owing(text, None)
    }

    /// The findings of `check` over `text` as the questions and `list`, if
    /// any, as the unmarked rows' debts, each as `path:line: message`
    /// where the path is the list's, else `line: message`.
    fn said_owing(text: &str, list: Option<&str>) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert(QUESTIONS, text);
        if let Some(list) = list {
            tree.insert(UNMARKED, list);
        }
        let mut findings = Vec::new();
        check(&tree, &mut findings);
        findings
            .iter()
            .map(|finding| {
                if finding.path == UNMARKED {
                    format!("{UNMARKED}:{}: {}", finding.line, finding.message)
                } else {
                    format!("{}: {}", finding.line, finding.message)
                }
            })
            .collect()
    }

    /// Technique: partition of what names a question -- the id, a list of
    /// ids, and the near misses that only contain `Q-`. Oracle: the
    /// questions' ids, `Q-` and digits, a word of their own.
    #[test]
    fn a_question_is_named_by_its_id_as_a_word_of_its_own() {
        assert_eq!(question_at("Q-041 x", 0), Some((41, 5)));
        assert_eq!(question_at("Q-7", 0), Some((7, 3)));
        for near in ["DQ-8", "Q-C2", "Q-12a", "Q-", "Q-x", "Q-_1"] {
            let at = near.find("Q-").unwrap_or(0);
            assert_eq!(question_at(near, at), None, "{near}");
        }
        assert_eq!(question_at("Q-99999999999", 0), None);
        assert_eq!(
            named("Q-1, DQ-2, (Q-3) Q-C4 Q-05")
                .into_iter()
                .collect::<Vec<_>>(),
            [1, 3, 5]
        );
        assert_eq!(listed("Q-1, Q-2, and Q-3 and Q-4; Q-5", 0), [1, 2, 3, 4]);
        assert_eq!(listed("Q-1 or Q-2", 0), [1]);
        assert_eq!(listed("Q-1, and the rest", 0), [1]);
        assert_eq!(listed("x", 0), Vec::<u32>::new());
    }

    /// Technique: partition of what stands between a passive word and its
    /// agent -- nothing, a date, a time, `in part`, `again`, bold, each
    /// alone and together -- and the near misses that give no agent.
    /// Oracle: the forms the rows write, `Superseded in part by Q-350`,
    /// `Changed 2026-12-20 ~21:43 by Q-480`, `**Superseded again by Q-405**`.
    #[test]
    fn a_passive_word_reaches_its_agent_past_dates_and_bold() {
        fn reaches(text: &str) -> Option<&str> {
            agent(text, 0).map(|at| &text[at..])
        }
        assert_eq!(reaches(" by Q-1"), Some("Q-1"));
        assert_eq!(reaches(" in part by Q-1"), Some("Q-1"));
        assert_eq!(reaches(" 2026-12-20 ~21:43 by Q-1"), Some("Q-1"));
        assert_eq!(reaches(" again by Q-1"), Some("Q-1"));
        assert_eq!(reaches("** by Q-1"), Some("Q-1"));
        assert_eq!(reaches(" 2026-12-12** by Q-1"), Some("Q-1"));
        assert_eq!(reaches(" (owner) by Q-1"), None);
        assert_eq!(reaches(" bypass"), None);
        assert_eq!(reaches(" "), None);
        assert_eq!(reaches(""), None);
        assert_eq!(reaches("by Q-1"), Some("Q-1"));
    }

    /// Technique: partition of a row's relations -- each voice, each verb
    /// family, a list, `in part`, a row naming itself, a word inside
    /// another word, a relation said of two other rows. Oracle: the
    /// module's grammar; a relation is said of the row, or of the row named
    /// just before its word.
    #[test]
    fn a_row_says_relations_in_either_voice() {
        let found = |row: u32, text: &str| -> Vec<(u32, u32, Voice)> {
            relations(row, text)
                .into_iter()
                .map(|relation| (relation.later, relation.earlier, relation.voice))
                .collect()
        };
        assert_eq!(
            found(
                1,
                "**Superseded in part by Q-2** (2026-12-12); withdrawn 2026-12-06 by Q-3 and Q-4"
            ),
            [
                (2, 1, Voice::Passive),
                (3, 1, Voice::Passive),
                (4, 1, Voice::Passive)
            ]
        );
        assert_eq!(
            found(
                9,
                "Supersedes Q-1 and Q-2, amends Q-3; replaces in part Q-4, Q-5"
            ),
            [
                (9, 1, Voice::Active),
                (9, 2, Voice::Active),
                (9, 3, Voice::Active),
                (9, 4, Voice::Active),
                (9, 5, Voice::Active)
            ]
        );
        assert_eq!(
            relations(5, "amending Q-4")[0],
            Relation {
                later: 5,
                earlier: 4,
                voice: Voice::Active,
                verb: "amending",
                in_part: false,
            }
        );
        assert_eq!(
            found(
                9,
                "as Q-511 replaces Q-474; Q-3 superseded by Q-4; Q-5, amends Q-6"
            ),
            [
                (511, 474, Voice::Active),
                (4, 3, Voice::Passive),
                (9, 6, Voice::Active)
            ]
        );
        for none in [
            "\"This amends Q-7\"",
            "unchanged by Q-1",
            "amendsQ-1",
            "Q-064 amended, Q-519",
            "supersedes decision 0029",
            "amended (owner) by Q-1",
            "supersedes",
            "amended by",
        ] {
            assert_eq!(found(7, none), Vec::<(u32, u32, Voice)>::new(), "{none}");
        }
    }

    /// Technique: each verb family, both voices, every form. Oracle: the
    /// module's grammar -- each passive word has its active forms, so that
    /// a relation is read whichever row says it (the review of 2026-12-24
    /// found Q-372's "Refines Q-328" and Q-483's "changes Q-392" unread).
    #[test]
    fn every_passive_word_has_its_active_forms() {
        let actives = |stem: &str| ACTIVE.iter().filter(|word| word.starts_with(stem)).count();
        for (passive, stem) in [
            ("superseded", "supersed"),
            ("replaced", "replac"),
            ("reversed", "revers"),
            ("amended", "amend"),
            ("changed", "chang"),
            ("refined", "refin"),
            ("extended", "extend"),
            ("withdrawn", "withdr"),
        ] {
            assert!(PASSIVE.contains(&passive), "{passive}");
            assert_eq!(actives(stem), 2, "{stem}");
        }
        for (text, verb) in [
            ("Reverses Q-1", "reverses"),
            ("refines Q-1", "refines"),
            ("explicitly changes Q-1", "changes"),
            ("extending Q-1", "extending"),
            ("reversing Q-1", "reversing"),
            ("changing Q-1", "changing"),
            ("refining Q-1", "refining"),
            ("extends Q-1", "extends"),
        ] {
            assert_eq!(
                relations(5, text),
                [Relation {
                    later: 5,
                    earlier: 1,
                    voice: Voice::Active,
                    verb,
                    in_part: false,
                }],
                "{text}"
            );
        }
        assert_eq!(
            relations(1, "**Reversed 2026-12-11 by Q-5**")[0].verb,
            "reversed"
        );
    }

    /// Technique: partition of a row's bold runs -- none, a run of other
    /// words, a run opening with a passive word, one holding it later, one
    /// left open -- and of where the later row is named: in a marker's run,
    /// after it, after the next run, in plain text. Oracle: a marker is a
    /// bold run holding a passive word and runs to the next bold run.
    #[test]
    fn a_marker_is_a_bold_run_with_a_passive_word_to_the_next_run() {
        assert_eq!(
            markers("a **Built** b **Amended 2026-12-20** (R-1): Q-2 **Changed** c"),
            ["**Amended 2026-12-20** (R-1): Q-2 ", "**Changed** c"]
        );
        assert_eq!(
            markers("**The display name superseded by Q-3** (2026-12-12) **Built** x **open"),
            ["**The display name superseded by Q-3** (2026-12-12) "]
        );
        assert_eq!(markers("no marker **at all**"), Vec::<&str>::new());
        assert_eq!(
            markers("**amended** \u{e9} **unchanged**"),
            ["**amended** \u{e9} "]
        );
        assert!(marked("a **Amended 2026-12-20** (R-1): see Q-2", 2));
        assert!(marked("**Superseded by Q-2**", 2));
        assert!(!marked("its shim superseded by Q-2", 2));
        assert!(!marked("a **Amended** b **Built** Q-2", 2));
        assert!(!marked("a Q-2 b **Built** Q-2", 2));
        assert!(!marked("it **supersedes Q-2**", 2));
    }

    /// Technique: the rows of a file -- a row, a row with no text, a
    /// second row under one id, lines that are no row, an id whose cell
    /// does not end at it. Oracle: a row is a
    /// table line whose first cell is a question's id; the first of an id
    /// is read.
    #[test]
    fn the_rows_are_each_id_s_first_table_line() {
        let text = "| | head |\n| Q-1 | a |\n| Q-1 | b |\nQ-2 prose\n| Q-3 |\n| Q-4x | c |\n\
                    | Q-5 |x|\n| Q-6| d |";
        let read = rows(text);
        let lines: Vec<(u32, usize, &str)> = read
            .iter()
            .map(|(number, row)| (*number, row.line, row.text))
            .collect();
        assert_eq!(lines, [(1, 2, " a |"), (3, 5, ""), (5, 7, "x|")]);
    }

    /// Technique: state of a pair of rows over the relation's obligations
    /// -- both met, the earlier unmarked or marked in plain text only, the
    /// later silent, a row missing, the two in the wrong order -- in each
    /// voice. Oracle: §8, a relation is said by both its rows: the earlier
    /// marked in bold, the later naming it, the later the higher id.
    #[test]
    fn a_relation_is_said_by_both_its_rows() {
        assert_eq!(
            said(
                "| Q-1 | a **Superseded 2026-12-01 by Q-2** |\n| Q-2 | b; supersedes Q-1 |\n\
                 | Q-3 | c **Amended 2026-12-02** (owner): Q-4 says more |\n| Q-4 | amends Q-3 |\n"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            said("| Q-1 | a |\n| Q-2 | b; supersedes Q-1 |\n"),
            [
                "1: Q-002 says it supersedes Q-001, and Q-001's row is not marked: mark it where \
                 it is overtaken, in bold, naming Q-002 (`**Superseded <date> by Q-002**`, or \
                 in part, amended, withdrawn)"
            ]
        );
        assert_eq!(
            said("| Q-1 | a **Withdrawn 2026-12-01 by Q-2** |\n| Q-2 | b |\n"),
            [
                "2: Q-001 says it is withdrawn by Q-002, and Q-002's row does not name Q-001: a \
                 relation is said by both its rows, the later saying what it supersedes, amends \
                 or withdraws"
            ]
        );
        assert_eq!(
            said("| Q-1 | a, superseded by Q-2 |\n| Q-2 | b, supersedes Q-1 |\n"),
            [
                "1: Q-001 says it is superseded by Q-002, and Q-001's row is not marked: mark it \
                 where it is overtaken, in bold, naming Q-002 (`**Superseded <date> by \
                 Q-002**`, or in part, amended, withdrawn)",
                "1: Q-002 says it supersedes Q-001, and Q-001's row is not marked: mark it where \
                 it is overtaken, in bold, naming Q-002 (`**Superseded <date> by Q-002**`, or \
                 in part, amended, withdrawn)",
            ]
        );
        assert_eq!(
            said("| Q-1 | supersedes Q-2 |\n| Q-2 | b **Superseded by Q-1** |\n"),
            [
                "1: Q-001 says it supersedes Q-002, but Q-001 is the earlier row: ids are given \
                 in order, so the row that overtakes another has the higher; name the row that \
                 is meant",
                "2: Q-002 says it is superseded by Q-001, but Q-001 is the earlier row: ids are \
                 given in order, so the row that overtakes another has the higher; name the row \
                 that is meant",
            ]
        );
        assert_eq!(
            said("| Q-1 | a, amended by Q-9 |\n| Q-2 | amends Q-8 |\n"),
            [
                "1: Q-001 says it is amended by Q-009, and Q-009 is no row of docs/QUESTIONS.md: \
                 name the row that is meant",
                "2: Q-002 says it amends Q-008, and Q-008 is no row of docs/QUESTIONS.md: name \
                 the row that is meant",
            ]
        );
    }

    /// Technique: state of a debt of `ci/questions-unmarked.tsv` against
    /// the questions -- owed (the pair said and unmarked), paid (marked),
    /// said by no row, and lines that are no row (too few columns, a cell
    /// that is no id) -- and an unmarked pair with no debt beside one with
    /// it. Oracle: the module's debts; a listed pair excuses its mark
    /// alone, and a paid debt is found, so the list only shrinks.
    #[test]
    fn an_unmarked_row_is_excused_only_while_its_debt_is_owed() {
        let rows = "| Q-1 | a |\n| Q-2 | b; reverses Q-1 |\n| Q-3 | c |\n| Q-4 | refines Q-3 |\n";
        let head = "# kind: exceptions\n# columns:\tearlier\tlater\twhy\n";
        let debt = |earlier: &str, later: &str| {
            format!("{earlier}\t{later}\tuntil: 2027-01-31\trow: M3.1\tits lane marks it\n")
        };
        assert_eq!(
            said_owing(rows, Some(&format!("{head}{}", debt("Q-1", "Q-2")))),
            [
                "3: Q-004 says it refines Q-003, and Q-003's row is not marked: mark it where it \
                 is overtaken, in bold, naming Q-004 (`**Superseded <date> by Q-004**`, or in \
                 part, amended, withdrawn)"
            ]
        );
        let marked_rows = "| Q-1 | a **Reversed 2026-12-11 by Q-2** |\n| Q-2 | reverses Q-1 |\n\
                           | Q-3 | c |\n";
        assert_eq!(
            said_owing(
                marked_rows,
                Some(&format!(
                    "{head}{}{}Q-1\tQ-2\n\nQ-x\tQ-2\ta\tb\tc\n",
                    debt("Q-001", "Q-002"),
                    debt("Q-3", "Q-4")
                ))
            ),
            [
                "ci/questions-unmarked.tsv:3: Q-001 is marked as overtaken by Q-002, or no row \
                 of docs/QUESTIONS.md says that relation: the debt is paid, so its row goes \
                 (the list only shrinks)",
                "ci/questions-unmarked.tsv:4: Q-003 is marked as overtaken by Q-004, or no row \
                 of docs/QUESTIONS.md says that relation: the debt is paid, so its row goes \
                 (the list only shrinks)",
                "ci/questions-unmarked.tsv:5: is no row of the list: a row is the earlier \
                 question, the later, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and \
                 why, by tabs",
                "ci/questions-unmarked.tsv:7: is no row of the list: a row is the earlier \
                 question, the later, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and \
                 why, by tabs",
            ]
        );
    }

    /// Technique: a file that is not there. Oracle: the `ids` rule reads
    /// the questions first and finds it; this one adds nothing.
    #[test]
    fn questions_not_there_are_the_ids_rule_s_finding() {
        let mut findings = Vec::new();
        check(&Tree::new(), &mut findings);
        assert_eq!(findings, Vec::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property-based, over rows of arbitrary text built of
        /// the grammar's words. Oracle: the rule reads any row without a
        /// panic; each finding is at a row's line; a file whose every
        /// relation between two rows in order is said by both -- each
        /// earlier row marked, each later naming it -- has none of the two
        /// rows' findings (metamorphic: adding both ends of every relation
        /// levels the file; the texts' own asterisks are left out of this
        /// half, as an odd one would pair the added marker's with another).
        #[test]
        fn any_rows_are_read_and_both_ends_said_level_them(
            texts in proptest::collection::vec(
                "[ *QSsAaWwdbyipnrt0-9,.:~-]{0,40}( (superseded|amended|withdrawn|changed) (in part )?(2026-12-0[1-9] )?by Q-[1-6]| (supersedes|amends|replaces) Q-[1-6]|\u{e9})*",
                1..6,
            ),
        ) {
            let file = table(&texts);
            let lines = file.lines().count();
            for line in said(&file) {
                let number: usize = line
                    .split(':')
                    .next()
                    .and_then(|line| line.parse().ok())
                    .unwrap_or(0);
                prop_assert!((1..=lines).contains(&number), "{}", line);
            }
            let plain: Vec<String> = texts.iter().map(|text| text.replace('*', "")).collect();
            let mut ends: Vec<String> = plain.clone();
            for (index, text) in plain.iter().enumerate() {
                let row = u32::try_from(index + 1).unwrap_or(u32::MAX);
                for relation in relations(row, text) {
                    let (Ok(later), Ok(earlier)) = (
                        usize::try_from(relation.later),
                        usize::try_from(relation.earlier),
                    ) else {
                        continue;
                    };
                    if !(1..=plain.len()).contains(&later) || !(1..=plain.len()).contains(&earlier) {
                        continue;
                    }
                    let mark = format!(" **Superseded by Q-{later}**");
                    let name = format!(" (Q-{earlier})");
                    ends[earlier - 1].push_str(&mark);
                    ends[later - 1].push_str(&name);
                }
            }
            let level = table(&ends);
            let unlevel: Vec<String> = said(&level)
                .into_iter()
                .filter(|line| !line.contains("is no row") && !line.contains("is the earlier row"))
                .collect();
            prop_assert_eq!(unlevel, Vec::<String>::new());
        }
    }
}
