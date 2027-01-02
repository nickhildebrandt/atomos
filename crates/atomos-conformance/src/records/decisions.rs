// SPDX-License-Identifier: Apache-2.0

//! The decisions agree with their index and with one another.
//!
//! A record is `docs/decisions/NNNN-slug.md`, its title `# NNNN ...`, and
//! its first paragraph after the title its header: fields `**Name:** value`,
//! each after the first following a ` · `. Its `Status` begins with its
//! state, one of [`State`]'s,
//! as the index's Shape lists them. Four relations join two records, each
//! said by both: the newer's field (`Supersedes`, `Supersedes in part`,
//! `Amends`, `Absorbs`) names the older by a link to its file, and the
//! older's inverse field (`Superseded by`, `Superseded in part by`,
//! `Amended by`, `Absorbed by`) names the newer -- or, for an inverse
//! field, the owner's answer that did it where no record did. The inverse
//! fields a record has make its state: superseded, absorbed, superseded in
//! part or amended, the first that applies, and accepted where there is
//! none. A newer record that is itself proposed makes no state until it is
//! accepted, and a proposed or a withdrawn record stays so whatever names
//! it: what awaits the owner is said first.
//!
//! The index, `docs/decisions/README.md`, has one row a record under its
//! `## Index`, in the order of their numbers: `| [NNNN](NNNN-slug.md) |
//! summary |`, the summary beginning `*(<state>` where the record is not
//! accepted, and not so where it is.

use std::collections::{BTreeMap, BTreeSet};

use super::{DECISIONS, INDEX, document, finding, leading_digits};
use crate::{Finding, Tree};

/// A record's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum State {
    /// Put to the owner, or decided while the rulebook was silent; not yet
    /// confirmed.
    Proposed,
    /// In force as written.
    Accepted,
    /// In force, changed in part by a later record or answer.
    Amended,
    /// A part of it replaced by a later record or answer; the rest in force.
    SupersededInPart,
    /// Replaced whole.
    Superseded,
    /// Taken into a later record, which now says it.
    Absorbed,
    /// Taken back; nothing of it is in force.
    Withdrawn,
}

impl State {
    /// Every state, in the order the index's Shape lists them.
    const ALL: [Self; 7] = [
        Self::Proposed,
        Self::Accepted,
        Self::Amended,
        Self::SupersededInPart,
        Self::Superseded,
        Self::Absorbed,
        Self::Withdrawn,
    ];

    /// The words a state is written with.
    fn word(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::Amended => "amended",
            Self::SupersededInPart => "superseded in part",
            Self::Superseded => "superseded",
            Self::Absorbed => "absorbed",
            Self::Withdrawn => "withdrawn",
        }
    }

    /// The state `text` begins with, its words followed by no letter: the
    /// longest that fits, so that `superseded in part` is not `superseded`.
    fn starting(text: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .filter(|state| {
                text.strip_prefix(state.word())
                    .is_some_and(|rest| !rest.starts_with(|next: char| next.is_alphabetic()))
            })
            .max_by_key(|state| state.word().len())
            .copied()
    }
}

/// A relation between two records, said by both of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Relation {
    /// The newer replaces the older whole.
    Supersedes,
    /// The newer replaces a part of the older.
    SupersedesInPart,
    /// The newer changes the older in part.
    Amends,
    /// The newer takes the older into itself.
    Absorbs,
}

impl Relation {
    /// Every relation.
    const ALL: [Self; 4] = [
        Self::Supersedes,
        Self::SupersedesInPart,
        Self::Amends,
        Self::Absorbs,
    ];

    /// The newer record's field.
    fn forward(self) -> &'static str {
        match self {
            Self::Supersedes => "Supersedes",
            Self::SupersedesInPart => "Supersedes in part",
            Self::Amends => "Amends",
            Self::Absorbs => "Absorbs",
        }
    }

    /// The older record's field.
    fn inverse(self) -> &'static str {
        match self {
            Self::Supersedes => "Superseded by",
            Self::SupersedesInPart => "Superseded in part by",
            Self::Amends => "Amended by",
            Self::Absorbs => "Absorbed by",
        }
    }

    /// The state the older record is in, by this relation.
    fn state(self) -> State {
        match self {
            Self::Supersedes => State::Superseded,
            Self::SupersedesInPart => State::SupersededInPart,
            Self::Amends => State::Amended,
            Self::Absorbs => State::Absorbed,
        }
    }
}

/// The names of fields that mean a relation but are none of its two, and
/// the field to write instead.
const NEAR: &[(&str, &str)] = &[
    ("Amended", "Amended by"),
    ("Superseded", "Superseded by"),
    ("Replaces", "Supersedes"),
    ("Replaced by", "Superseded by"),
    ("Absorbed", "Absorbed by"),
    ("Absorbed into", "Absorbed by"),
    ("Corrects", "Amends"),
    ("Corrected by", "Amended by"),
];

/// The words that begin a relation said in words rather than as a field,
/// as a segment of a header of its own.
const WORDS: &[&str] = &[
    "supersedes ",
    "superseded by ",
    "superseded in part by ",
    "amends ",
    "amended by ",
    "absorbs ",
    "absorbed by ",
    "replaces ",
    "replaced by ",
];

/// A decision's record, as its header says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    /// Its file's name, in `docs/decisions/`.
    pub(super) file: String,
    /// Its state, where its Status says one.
    pub(super) state: Option<State>,
    /// The line its Status is on.
    status_line: usize,
    /// The records each relation names, by the field of each direction:
    /// `(relation, inverse)`, `inverse` false for the newer's field.
    related: BTreeMap<(Relation, bool), BTreeSet<String>>,
    /// The relations whose inverse field names an owner's answer, or
    /// something that is no record's file.
    answered: BTreeSet<Relation>,
    /// Each relation's field as the header writes it, by the field of each
    /// direction as [`Record::related`] keys it.
    values: BTreeMap<(Relation, bool), String>,
    /// The day of its newest amendment, `YYYY-MM-DD`, as its header, a
    /// heading or a line's mark says one (`amended 2026-12-20`, `##
    /// Amended 2026-12-22: ...`, `*Amended (2026-12-20):*`).
    amended: Option<String>,
}

impl Record {
    /// The field `name` of the header read into the relations, where it is
    /// one of a relation's: the records `value` links to, and whether it
    /// names an owner's answer.
    fn relate(&mut self, name: &str, value: &str) {
        // A relation's value ends at the next ` · `: what follows it is the
        // header's, not the relation's.
        let value = value.split(" · ").next().unwrap_or(value);
        for relation in Relation::ALL {
            for (field, inverse) in [(relation.forward(), false), (relation.inverse(), true)] {
                if name == field {
                    let named = linked(value);
                    if inverse && (named.is_empty() || value.contains("Q-")) {
                        self.answered.insert(relation);
                    }
                    self.related
                        .entry((relation, inverse))
                        .or_default()
                        .extend(named);
                    let said = self.values.entry((relation, inverse)).or_default();
                    if !said.is_empty() {
                        said.push_str(", ");
                    }
                    said.push_str(value);
                }
            }
        }
    }
}

/// Every record, by its number.
pub(super) type Records = BTreeMap<String, Record>;

/// The number a file name `name` of `docs/decisions/` gives a record, if it
/// is a record's: four digits, a dash, a slug of lower-case letters, digits
/// and dashes, and `.md`.
pub(crate) fn number_of(name: &str) -> Option<&str> {
    let number = leading_digits(name);
    let slug = name.get(5..)?.strip_suffix(".md")?;
    (number.len() == 4
        && name[4..].starts_with('-')
        && !slug.is_empty()
        && slug.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        }))
    .then_some(number)
}

/// Every record in `tree`, read; what is wrong with one is added to
/// `findings`.
pub(super) fn read(tree: &Tree, findings: &mut Vec<Finding>) -> Records {
    let mut records = Records::new();
    for (path, _) in tree.under(&[DECISIONS]) {
        let name = &path[DECISIONS.len()..];
        if path == INDEX {
            continue;
        }
        let Some(number) = number_of(name) else {
            findings.push(finding(
                path,
                0,
                "is no record's name: a decision is docs/decisions/NNNN-slug.md, its slug \
                 lower-case letters, digits and dashes"
                    .to_owned(),
            ));
            continue;
        };
        let text = match document(tree, path) {
            Ok(text) => text,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let record = header(path, number, text, findings);
        if let Some(before) = records.get(number) {
            findings.push(finding(
                path,
                0,
                format!(
                    "is decision {number}, as {} is: every record has a number of its own",
                    before.file
                ),
            ));
            continue;
        }
        records.insert(number.to_owned(), record);
    }
    records
}

/// Each field of a header `paragraph`, by its name: its value, trimmed of
/// the separator after it, and whether it is the first or follows a ` · `.
fn fields(paragraph: &str) -> Vec<(&str, &str, bool)> {
    let mut starts = Vec::new();
    let mut from = 0;
    while let Some(found) = paragraph[from..].find("**") {
        let at = from + found;
        let rest = &paragraph[at + 2..];
        let name_end = rest
            .find(|character: char| !(character.is_ascii_alphabetic() || character == ' '))
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        if name.starts_with(|first: char| first.is_ascii_uppercase())
            && rest[name_end..].starts_with(":**")
        {
            starts.push((at, name, at + 2 + name_end + 3));
            from = at + 2 + name_end + 3;
        } else {
            from = at + 2;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(index, &(at, name, value))| {
            let end = starts.get(index + 1).map_or(paragraph.len(), |next| next.0);
            (
                name,
                paragraph[value..end].trim().trim_end_matches('·').trim(),
                at == 0 || paragraph[..at].trim_end().ends_with('·'),
            )
        })
        .collect()
}

/// The records a field's `value` links to, by their numbers: each link to
/// a record's file, `](NNNN-` or `decisions/NNNN-`.
fn linked(value: &str) -> BTreeSet<String> {
    let mut numbers = BTreeSet::new();
    for opening in ["](", "decisions/"] {
        for (at, _) in value.match_indices(opening) {
            let rest = &value[at + opening.len()..];
            let digits = leading_digits(rest);
            if digits.len() == 4 && rest[4..].starts_with('-') {
                numbers.insert(digits.to_owned());
            }
        }
    }
    numbers
}

/// The lines of a record's header among its `lines`: the first paragraph
/// after its title.
fn header_lines(lines: &[&str]) -> std::ops::Range<usize> {
    let start = lines
        .iter()
        .skip(1)
        .position(|line| !line.trim().is_empty())
        .map_or(lines.len(), |offset| offset + 1);
    let end = lines[start..]
        .iter()
        .position(|line| line.trim().is_empty())
        .map_or(lines.len(), |offset| start + offset);
    start..end
}

/// The state a decision `text` says in its header's Status where nothing of
/// it is in force any more -- superseded whole, absorbed or withdrawn --
/// by its words; none where it is in force, in whole or in part, or says
/// no state: a page that names what chose names a record in force (the
/// register of technology choices, C-TECHNOLOGY-1).
pub(crate) fn out_of_force(text: &str) -> Option<&'static str> {
    let lines: Vec<&str> = text.lines().collect();
    let paragraph = lines[header_lines(&lines)]
        .iter()
        .map(|line| line.trim())
        .collect::<Vec<_>>()
        .join(" ");
    fields(&paragraph)
        .into_iter()
        .find(|(name, _, _)| *name == "Status")
        .and_then(|(_, value, _)| State::starting(value))
        .filter(|state| {
            matches!(
                state,
                State::Superseded | State::Absorbed | State::Withdrawn
            )
        })
        .map(State::word)
}

/// Whether the record `text` is in force by the state its header's Status
/// begins with -- accepted, amended, or superseded in part, the rest of it
/// in force -- and so decides what it says; a proposed, superseded,
/// absorbed or withdrawn record, or one whose Status reads as no state,
/// decides nothing (C-DEPS-1).
pub(crate) fn in_force(text: &str) -> bool {
    let record = header(DECISIONS, "", text, &mut Vec::new());
    matches!(
        record.state,
        Some(State::Accepted | State::Amended | State::SupersededInPart)
    )
}

/// The record `text` at `path`, decision `number`, read from its title and
/// its header; what is wrong with them is added to `findings`.
fn header(path: &str, number: &str, text: &str, findings: &mut Vec<Finding>) -> Record {
    let lines: Vec<&str> = text.lines().collect();
    let title = lines.first().copied().unwrap_or("");
    if title
        .strip_prefix("# ")
        .is_none_or(|rest| leading_digits(rest) != number)
    {
        findings.push(finding(
            path,
            1,
            format!("is decision {number}, and its title does not begin # {number}"),
        ));
    }
    let std::ops::Range { start, end } = header_lines(&lines);
    let paragraph = lines[start..end]
        .iter()
        .map(|line| line.trim())
        .collect::<Vec<_>>()
        .join(" ");
    let status_line = lines[start..end]
        .iter()
        .position(|line| line.contains("**Status:**"))
        .map_or(start + 1, |offset| start + offset + 1);
    let mut record = Record {
        file: path[DECISIONS.len()..].to_owned(),
        state: None,
        status_line,
        related: BTreeMap::new(),
        answered: BTreeSet::new(),
        values: BTreeMap::new(),
        amended: None,
    };
    for segment in paragraph.split(" · ") {
        if let Some(words) = WORDS
            .iter()
            .find(|words| segment.trim_start().starts_with(**words))
        {
            findings.push(finding(
                path,
                status_line,
                format!(
                    "says a relation in words, \"{}\": a relation is a field of the header, \
                     **Supersedes:**, **Supersedes in part:**, **Amends:** or **Absorbs:** and \
                     their inverses",
                    words.trim_end()
                ),
            ));
        }
    }
    let mut status = None;
    for (name, value, apart) in fields(&paragraph) {
        if !apart {
            findings.push(finding(
                path,
                status_line,
                format!(
                    "has its field {name} after no ` · `: a header's fields are apart by ` · `"
                ),
            ));
        }
        if name == "Status" {
            status = Some(value);
        }
        if let Some((_, instead)) = NEAR.iter().find(|(near, _)| *near == name) {
            findings.push(finding(
                path,
                status_line,
                format!("names a field {name}: a relation is said as {instead}"),
            ));
        }
        record.relate(name, value);
    }
    record.amended = newest_amendment(
        &paragraph,
        record
            .values
            .get(&(Relation::Amends, true))
            .map(String::as_str),
        &lines[end..],
    );
    match status {
        None => findings.push(finding(
            path,
            status_line,
            "has no Status in its header, the paragraph after its title".to_owned(),
        )),
        Some(said) => {
            record.state = State::starting(said);
            if record.state.is_none() {
                findings.push(finding(
                    path,
                    status_line,
                    format!(
                        "has a Status that begins with no state: it begins with one of {}",
                        states()
                    ),
                ));
            }
        }
    }
    record
}

/// The day `text` begins with, `YYYY-MM-DD`, if it does.
pub(super) fn day_at(text: &str) -> Option<&str> {
    let day = text.get(..10)?;
    let shape = day.bytes().enumerate().all(|(at, byte)| {
        if at == 4 || at == 7 {
            byte == b'-'
        } else {
            byte.is_ascii_digit()
        }
    });
    shape.then_some(day)
}

/// The days `text` says a word `amended` of, the word whole in any case
/// and the day after it, past a space, an opening bracket or bold's and
/// emphasis's asterisks.
fn amendment_days(text: &str) -> Vec<&str> {
    let lower = text.to_ascii_lowercase();
    lower
        .match_indices("amended")
        .filter(|(at, _)| {
            at.checked_sub(1)
                .is_none_or(|before| !lower.as_bytes()[before].is_ascii_alphanumeric())
        })
        .filter_map(|(at, word)| {
            let rest = &text[at + word.len()..];
            day_at(rest.trim_start_matches([' ', '(', '*', ':']))
        })
        .collect()
}

/// Every day `text` holds, `YYYY-MM-DD`, that no digit stands before.
fn days_in(text: &str) -> Vec<&str> {
    text.char_indices()
        .filter(|(at, _)| {
            at.checked_sub(1)
                .is_none_or(|before| !text.as_bytes()[before].is_ascii_digit())
        })
        .filter_map(|(at, _)| day_at(&text[at..]))
        .collect()
}

/// The days `line` marks as an amendment's: an `amended <day>` whose word
/// bold's or emphasis's asterisk opens, a bracket between them or not --
/// `**Amended 2026-12-24**`, `*(Amended 2026-12-25: ...)*` -- as a record
/// marks its own amendment inside its text.
fn marked_days(line: &str) -> Vec<&str> {
    let lower = line.to_ascii_lowercase();
    lower
        .match_indices("amended")
        .filter(|(at, _)| lower[..*at].trim_end_matches('(').ends_with('*'))
        .filter_map(|(at, word)| {
            let rest = &line[at + word.len()..];
            day_at(rest.trim_start_matches([' ', '(', '*', ':']))
        })
        .collect()
}

/// The day of a record's newest amendment: of every `amended <day>` its
/// header `paragraph` says, every day its field `Amended by` (`amended_by`)
/// gives the answer that amended it, every day a heading of its `body`
/// that names an amendment gives, and every `amended <day>` a line of it
/// marks with an asterisk, `**Amended <day>**` -- a quoted line's too --
/// the places a record writes its amendments, never its prose about
/// another's.
fn newest_amendment(paragraph: &str, amended_by: Option<&str>, body: &[&str]) -> Option<String> {
    let marked = body.iter().flat_map(|line| {
        let line = line.trim_start_matches(['>', ' ', '\t']);
        // A heading of an amendment, `## Amended 2026-12-28: ...` or `##
        // Amendment 2026-12-24: ...`, is dated by every day it gives.
        if line.starts_with('#') {
            if line.to_ascii_lowercase().contains("amend") {
                days_in(line)
            } else {
                Vec::new()
            }
        } else {
            marked_days(line)
        }
    });
    amendment_days(paragraph)
        .into_iter()
        .chain(amended_by.map_or_default(days_in))
        .chain(marked)
        .max()
        .map(str::to_owned)
}

/// The decision `number` of `records` as the inventory of sources links it,
/// from the specification's directory: `[0057](../decisions/0057-x.md)`.
pub(super) fn link(records: &Records, number: &str) -> Option<String> {
    records
        .get(number)
        .map(|record| format!("[{number}](../decisions/{})", record.file))
}

/// The decisions and the questions `value`, a relation's field, names, each
/// as the inventory of sources writes it -- a decision linked to its record
/// from the specification's directory, `[0057](../decisions/0057-x.md)`, a
/// question by its id, `Q-403` -- the decisions in their numbers' order,
/// then the questions in theirs.
fn named(value: &str, records: &Records) -> Vec<String> {
    let decisions = linked(value)
        .into_iter()
        .filter_map(|number| link(records, &number));
    decisions
        .chain(
            super::questions::named(value)
                .into_iter()
                .map(super::questions::id),
        )
        .collect()
}

/// Every decision's state as the inventory of sources says it, by its
/// number, read from its header alone: its status -- `in force` where it is
/// accepted or amended; `in force in part; superseded in part by` and
/// `superseded by`, `absorbed by`, each with what its field of the relation
/// names; `proposed`; `withdrawn` -- and its newest amendment: `amended by`
/// what its field `Amended by` names, and `amended <day>` of the newest day
/// it says it was amended on, `; ` between them, or `-` where it says
/// neither. A record whose Status says no state has none here: C-RECORDS-1
/// says it.
pub(super) fn stated(records: &Records) -> BTreeMap<String, super::Stated> {
    let mut stated = BTreeMap::new();
    for (number, record) in records {
        // What a relation's inverse field names: its records, or where it
        // names none -- an owner's answer, which C-RECORDS-1 lets the
        // field name where no record did -- its words to the first
        // bracket or semicolon.
        let by = |relation: Relation| {
            record
                .values
                .get(&(relation, true))
                .map_or_default(|value| {
                    let named = named(value, records);
                    if named.is_empty() {
                        value
                            .split([';', '('])
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .to_owned()
                    } else {
                        named.join(", ")
                    }
                })
        };
        let said = |word: &str, relation: Relation| {
            let by = by(relation);
            if by.is_empty() {
                word.to_owned()
            } else {
                format!("{word} by {by}")
            }
        };
        let status = match record.state {
            None => continue,
            Some(State::Accepted | State::Amended) => "in force".to_owned(),
            Some(State::Proposed) => "proposed".to_owned(),
            Some(State::Withdrawn) => "withdrawn".to_owned(),
            Some(State::SupersededInPart) => format!(
                "in force in part; {}",
                said("superseded in part", Relation::SupersedesInPart)
            ),
            Some(State::Superseded) => said("superseded", Relation::Supersedes),
            Some(State::Absorbed) => said("absorbed", Relation::Absorbs),
        };
        // The records that amended it alone: an answer's amendment is said
        // by its day.
        let amending = record
            .values
            .get(&(Relation::Amends, true))
            .map_or_default(|value| named(value, records).join(", "));
        let amendment = [
            (!amending.is_empty()).then(|| format!("amended by {amending}")),
            record.amended.as_ref().map(|day| format!("amended {day}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ");
        stated.insert(
            number.clone(),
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

/// What a decision's forward field `relation` names of the questions:
/// each question it supersedes, in part or whole, or amends, by number.
pub(super) fn questions_overtaken(records: &Records) -> Vec<(String, u32, Relation)> {
    let mut overtaken = Vec::new();
    for (number, record) in records {
        for relation in [
            Relation::Supersedes,
            Relation::SupersedesInPart,
            Relation::Amends,
        ] {
            if let Some(value) = record.values.get(&(relation, false)) {
                for question in super::questions::named(value) {
                    overtaken.push((number.clone(), question, relation));
                }
            }
        }
    }
    overtaken
}

/// Every state's words, as a list.
fn states() -> String {
    State::ALL
        .iter()
        .map(|state| state.word())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The relation whose inverse field makes `record`'s state, if any makes
/// one: a field naming an owner's answer, or a record of `records` that is
/// not itself proposed.
fn made(record: &Record, records: &Records) -> Option<Relation> {
    [
        Relation::Supersedes,
        Relation::Absorbs,
        Relation::SupersedesInPart,
        Relation::Amends,
    ]
    .into_iter()
    .find(|relation| {
        record.answered.contains(relation)
            || record.related.get(&(*relation, true)).is_some_and(|named| {
                named.iter().any(|number| {
                    records
                        .get(number)
                        .is_none_or(|newer| newer.state != Some(State::Proposed))
                })
            })
    })
}

/// Every finding of `records` against one another and their index.
pub(super) fn check(tree: &Tree, records: &Records, findings: &mut Vec<Finding>) {
    for (number, record) in records {
        let path = format!("{DECISIONS}{}", record.file);
        states_agree(&path, record, records, findings);
        for ((relation, inverse), named) in &record.related {
            for other in named {
                let (field, back) = if *inverse {
                    (relation.inverse(), relation.forward())
                } else {
                    (relation.forward(), relation.inverse())
                };
                let Some(related) = records.get(other) else {
                    findings.push(finding(
                        &path,
                        record.status_line,
                        format!("its {field} names {other}, which is no record"),
                    ));
                    continue;
                };
                let says = related
                    .related
                    .get(&(*relation, !inverse))
                    .is_some_and(|their| their.contains(number));
                if !says {
                    findings.push(finding(
                        &format!("{DECISIONS}{}", related.file),
                        related.status_line,
                        format!(
                            "{number}'s {field} names {other}, and {other} has no {back} \
                             naming {number}: a relation is said by both its records"
                        ),
                    ));
                }
            }
        }
    }
    index(tree, records, findings);
}

/// The findings of a record whose Status says another state than its
/// inverse fields make it.
fn states_agree(path: &str, record: &Record, records: &Records, findings: &mut Vec<Finding>) {
    let Some(state) = record.state else { return };
    if matches!(state, State::Withdrawn | State::Proposed) {
        return;
    }
    match made(record, records) {
        Some(relation) if relation.state() != state => findings.push(finding(
            path,
            record.status_line,
            format!(
                "has a field {}, which makes it {}, and its Status says {}",
                relation.inverse(),
                relation.state().word(),
                state.word()
            ),
        )),
        None if state != State::Accepted => {
            let by = Relation::ALL
                .into_iter()
                .find(|relation| relation.state() == state)
                .map_or("", Relation::inverse);
            findings.push(finding(
                path,
                record.status_line,
                format!(
                    "says it is {}, and no field {by} names an owner's answer or a record that \
                     is not itself proposed",
                    state.word()
                ),
            ));
        }
        _ => {}
    }
}

/// The cells of a table's row `line`, trimmed, between its outer pipes; a
/// pipe escaped with a backslash is a cell's own.
fn cells(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0;
    let bytes = line.as_bytes();
    for (at, byte) in bytes.iter().enumerate() {
        if *byte == b'|' && (at == 0 || bytes[at - 1] != b'\\') {
            if at > 0 {
                cells.push(line[start..at].trim());
            }
            start = at + 1;
        }
    }
    cells
}

/// The findings of the index against the records.
fn index(tree: &Tree, records: &Records, findings: &mut Vec<Finding>) {
    let text = match document(tree, INDEX) {
        Ok(text) => text,
        Err(missing) => {
            findings.push(missing);
            return;
        }
    };
    let shape = format!(
        "**Status:** {}",
        State::ALL
            .iter()
            .map(|state| state.word())
            .collect::<Vec<_>>()
            .join(" | ")
    );
    if !text.lines().any(|line| line.trim() == shape) {
        findings.push(finding(
            INDEX,
            0,
            format!("has no Shape whose Status lists the states a record may be in: {shape}"),
        ));
    }
    let mut rows = BTreeMap::new();
    let mut last = String::new();
    let mut within = false;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.starts_with("## ") {
            within = line.trim() == "## Index";
            continue;
        }
        if !within || !line.starts_with("| [") {
            continue;
        }
        let Some(read) = row(line, number, records, findings) else {
            continue;
        };
        if let Some(before) = rows.insert(read.clone(), number) {
            findings.push(finding(
                INDEX,
                number,
                format!("is {read}'s row, as line {before} is: one row a record"),
            ));
        } else if read <= last {
            findings.push(finding(
                INDEX,
                number,
                format!(
                    "is {read}'s row, after {last}'s: the rows go in the order of their numbers"
                ),
            ));
        }
        last = read;
    }
    for (number, record) in records {
        if !rows.contains_key(number) {
            findings.push(finding(
                INDEX,
                0,
                format!("has no row for {number}, {}", record.file),
            ));
        }
    }
}

/// The record the index's row `line` is of, read; what is wrong with it is
/// added to `findings`.
fn row(
    line: &str,
    number: usize,
    records: &Records,
    findings: &mut Vec<Finding>,
) -> Option<String> {
    let cells = cells(line);
    let first_cell = cells.first().and_then(|first| {
        let (label, target) = first
            .strip_prefix('[')?
            .strip_suffix(')')?
            .split_once("](")?;
        Some((label, target))
    });
    let (Some((label, target)), 2) = (first_cell, cells.len()) else {
        findings.push(finding(
            INDEX,
            number,
            "is no row of the index: | [NNNN](NNNN-slug.md) | summary |".to_owned(),
        ));
        return None;
    };
    let Some(record) = number_of(target)
        .filter(|of| *of == label)
        .and_then(|of| records.get(of).filter(|record| record.file == target))
    else {
        findings.push(finding(
            INDEX,
            number,
            format!("links [{label}] to {target}, which is no record of that number"),
        ));
        return None;
    };
    let summary = cells[1];
    let said = match summary.strip_prefix("*(") {
        None => Some(State::Accepted),
        Some(rest) => State::starting(rest),
    };
    if let (Some(said), Some(state)) = (said, record.state)
        && said != state
    {
        findings.push(finding(
            INDEX,
            number,
            format!(
                "{label}'s row says it is {}, and its record says {}: the row begins \
                 *({} and the record's Status with the same, or neither",
                said.word(),
                state.word(),
                state.word()
            ),
        ));
    } else if said.is_none() {
        findings.push(finding(
            INDEX,
            number,
            format!("{label}'s row begins *( with no state: one of {}", states()),
        ));
    }
    Some(label.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{State, cells, check, fields, linked, number_of, out_of_force, read};
    use crate::{Finding, Tree};

    /// Verifies: REQ-CI-679. Technique: partition -- the places a record
    /// writes its amendment's day (its header, its field `Amended by`, a
    /// heading of an amendment, a mark quoted or bracketed) against prose
    /// that names a day by another word; a relation to a record and to an
    /// owner's answer alone, and to nothing named; a record whose Status
    /// says no state. Oracle:
    /// specification -- the inventory of sources' Newest amendment and
    /// Status, as C-RECORDS-1's reader reads the header.
    #[test]
    fn a_record_s_state_and_newest_amendment_are_read_where_it_writes_them() {
        let mut tree = Tree::new();
        let mut put = |name: &str, text: &str| tree.insert(format!("docs/decisions/{name}"), text);
        put(
            "0001-a.md",
            "# 0001 -- A\n\n**Date:** 2026-12-01 \u{b7} **Status:** amended; accepted \u{b7} \
             **Amended by:** [0002](0002-b.md), Q-7 (2026-12-05: a part)\n\n## Context\n\n\
             > **Amended 2026-12-09** (a block): more.\n\nOn 2026-12-30 nothing changed.\n",
        );
        put(
            "0002-b.md",
            "# 0002 -- B\n\n**Date:** 2026-12-02 \u{b7} **Status:** superseded in part \u{b7} \
             **Amends:** [0001](0001-a.md) \u{b7} **Superseded in part by:** the owner's \
             word (2026-12-20)\n\n## Amendment 2026-12-21: a heading\n\n\
             It was *(amended 2026-12-22: a mark)* too.\n",
        );
        put(
            "0003-c.md",
            "# 0003 -- C\n\n**Date:** 2026-12-03 \u{b7} **Status:** superseded \u{b7} \
             **Superseded by:** [0002](0002-b.md)\n",
        );
        put(
            "0004-d.md",
            "# 0004 -- D\n\n**Date:** 2026-12-04 \u{b7} **Status:** decided\n",
        );
        put(
            "0005-e.md",
            "# 0005 -- E\n\n**Date:** 2026-12-05 \u{b7} **Status:** absorbed\n",
        );
        let stated = super::stated(&read(&tree, &mut Vec::new()));
        let said = |number: &str| {
            stated
                .get(number)
                .map(|stated| (stated.status.as_str(), stated.amendment.as_str()))
        };
        assert_eq!(
            said("0001"),
            Some((
                "in force",
                "amended by [0002](../decisions/0002-b.md), Q-007; amended 2026-12-09"
            ))
        );
        assert_eq!(
            said("0002"),
            Some((
                "in force in part; superseded in part by the owner's word",
                "amended 2026-12-22"
            ))
        );
        assert_eq!(
            said("0003"),
            Some(("superseded by [0002](../decisions/0002-b.md)", "-"))
        );
        assert_eq!(said("0004"), None);
        // A state with no field naming by what: the state's word alone.
        assert_eq!(said("0005"), Some(("absorbed", "-")));
    }

    /// Verifies: REQ-DEP-20. Technique: partition over the seven states
    /// and a Status of none. Oracle: specification (docs/decisions/README.md:
    /// accepted, amended and superseded in part are in force).
    #[test]
    fn a_record_decides_only_in_force() {
        let record = |status: &str| {
            format!(
                "# 0001 -- A\n\n**Date:** 2026-12-24 \u{b7} **Status:** {status}\n\n## Context\n"
            )
        };
        for (status, decides) in [
            ("proposed (to the coordinator)", false),
            ("accepted 2026-12-24", true),
            ("amended; accepted 2026-12-13", true),
            ("superseded in part; accepted", true),
            ("superseded", false),
            ("absorbed", false),
            ("withdrawn", false),
            ("decided", false),
        ] {
            assert_eq!(super::in_force(&record(status)), decides, "{status}");
        }
        assert!(!super::in_force("# 0001 -- A\n\n**Date:** 2026-12-24\n"));
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: partition of a header's
    /// states -- each of the seven, and none said. Oracle: specification --
    /// out of force are the three of which nothing holds: superseded whole,
    /// absorbed, withdrawn.
    #[test]
    fn a_decision_is_out_of_force_superseded_whole_absorbed_or_withdrawn() {
        let state = |status: &str| {
            out_of_force(&format!(
                "# 0007 -- A record\n\n**Date:** 2026-01-01 \u{b7} **Status:** {status}\n\
                 \u{b7} **Paragraphs:** none\n\nThe body. **Status:** superseded\n"
            ))
        };
        for (status, out) in [
            ("proposed", None),
            ("accepted", None),
            ("amended by [0008](0008-b.md)", None),
            ("superseded in part by [0008](0008-b.md)", None),
            ("superseded by [0008](0008-b.md)", Some("superseded")),
            ("absorbed into [0008](0008-b.md)", Some("absorbed")),
            ("withdrawn on 2026-01-02", Some("withdrawn")),
            ("decided", None),
        ] {
            assert_eq!(state(status), out, "{status}");
        }
        assert_eq!(
            out_of_force("# 0007 -- A record\n\n**Date:** 2026-01-01\n"),
            None
        );
        assert_eq!(out_of_force(""), None);
    }

    /// Every finding's place and message, for a tree of `files`.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        let mut findings: Vec<Finding> = Vec::new();
        let records = read(&tree, &mut findings);
        check(&tree, &records, &mut findings);
        findings
            .iter()
            .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// The index's Shape and its heading, before `rows`.
    fn index(rows: &str) -> String {
        format!(
            "## Shape\n\n**Status:** proposed | accepted | amended | superseded in part | \
             superseded | absorbed | withdrawn\n\n## Index\n\n| Document | Decision |\n| --- | \
             --- |\n{rows}"
        )
    }

    /// Technique: each state's words, and the near misses of each.
    /// Oracle: the README's Shape -- a Status begins with its state.
    #[test]
    fn a_status_begins_with_its_state_the_longest_that_fits() {
        assert_eq!(
            State::starting("superseded in part by 0125"),
            Some(State::SupersededInPart)
        );
        assert_eq!(
            State::starting("superseded by 0040"),
            Some(State::Superseded)
        );
        assert_eq!(
            State::starting("accepted 2026-12-12, by voice"),
            Some(State::Accepted)
        );
        assert_eq!(State::starting("accepted"), Some(State::Accepted));
        assert_eq!(State::starting("amended; see below"), Some(State::Amended));
        assert_eq!(
            State::starting("proposed (the block's)"),
            Some(State::Proposed)
        );
        assert_eq!(State::starting("absorbed by 0099"), Some(State::Absorbed));
        assert_eq!(
            State::starting("withdrawn on 2026-12-08"),
            Some(State::Withdrawn)
        );
        for near in [
            "acceptedly",
            "taken while silent",
            "Accepted",
            " accepted",
            "",
        ] {
            assert_eq!(State::starting(near), None, "{near}");
        }
    }

    /// Technique: partition of names. Oracle: the README's Shape --
    /// `NNNN-short-slug.md`.
    #[test]
    fn a_record_s_name_is_four_digits_a_dash_a_slug_and_md() {
        assert_eq!(number_of("0125-atomos-syscall.md"), Some("0125"));
        for near in [
            "125-a.md",
            "01250-a.md",
            "0125_a.md",
            "0125-.md",
            "0125-A.md",
            "0125-a.txt",
            "0125",
            "README.md",
        ] {
            assert_eq!(number_of(near), None, "{near}");
        }
    }

    /// Technique: a header of several fields, bold words that are none,
    /// a field after no separator. Oracle: the README's Shape --
    /// `**Name:** value`, apart by ` · `.
    #[test]
    fn a_header_s_fields_are_its_bold_names_with_a_colon() {
        let said = fields(
            "**Date:** 2026-12-20 · **Status:** accepted, **not** built · **Supersedes in part:** \
             [0011](0011-a.md) and decisions/0012-b.md · **lower:** x · **Amends** \
             **Paragraphs:** §3",
        );
        assert_eq!(
            said,
            [
                ("Date", "2026-12-20", true),
                ("Status", "accepted, **not** built", true),
                (
                    "Supersedes in part",
                    "[0011](0011-a.md) and decisions/0012-b.md · **lower:** x · **Amends**",
                    true
                ),
                ("Paragraphs", "§3", false),
            ]
        );
        assert_eq!(
            linked(said[2].1).into_iter().collect::<Vec<_>>(),
            ["0011", "0012"]
        );
        assert!(linked("[0011](0011.md), 0012-a").is_empty());
    }

    /// Technique: a row's cells, an escaped pipe among them. Oracle: GFM's
    /// tables -- `\|` is a cell's own.
    #[test]
    fn a_row_s_cells_are_between_its_pipes() {
        assert_eq!(cells("| a | b \\| c |"), ["a", "b \\| c"]);
        assert_eq!(cells("no pipes"), Vec::<&str>::new());
    }

    const FIRST: &str = "docs/decisions/0001-first.md";
    const SECOND: &str = "docs/decisions/0002-second.md";

    /// Technique: one relation with each end said or not, for each of the
    /// four. Oracle: the README's Shape -- a relation is said by both its
    /// records, and the inverse field makes the older's state.
    #[test]
    fn a_relation_is_said_by_both_its_records() {
        for (forward, inverse, state) in [
            ("Supersedes", "Superseded by", "superseded"),
            (
                "Supersedes in part",
                "Superseded in part by",
                "superseded in part",
            ),
            ("Amends", "Amended by", "amended"),
            ("Absorbs", "Absorbed by", "absorbed"),
        ] {
            let older =
                format!("# 0001\n\n**Status:** {state} · **{inverse}:** [0002](0002-second.md)\n");
            let newer =
                format!("# 0002\n\n**Status:** accepted · **{forward}:** [0001](0001-first.md)\n");
            let rows = index(&format!(
                "| [0001](0001-first.md) | *({state})* a |\n| [0002](0002-second.md) | b |\n"
            ));
            let both = [
                (FIRST, older.as_str()),
                (SECOND, newer.as_str()),
                ("docs/decisions/README.md", rows.as_str()),
            ];
            assert_eq!(found(&both), Vec::<String>::new(), "{forward}");
            let lone = [
                (FIRST, older.as_str()),
                (SECOND, "# 0002\n\n**Status:** accepted\n"),
                ("docs/decisions/README.md", rows.as_str()),
            ];
            assert_eq!(
                found(&lone),
                [format!(
                    "{SECOND}:3: 0001's {inverse} names 0002, and 0002 has no {forward} naming \
                     0001: a relation is said by both its records"
                )],
                "{forward}"
            );
            let unsaid = [
                (FIRST, "# 0001\n\n**Status:** accepted\n"),
                (SECOND, newer.as_str()),
                ("docs/decisions/README.md", rows.as_str()),
            ];
            let said = found(&unsaid);
            assert!(
                said.contains(&format!(
                    "{FIRST}:3: 0002's {forward} names 0001, and 0001 has no {inverse} naming \
                     0002: a relation is said by both its records"
                )),
                "{said:?}"
            );
        }
    }

    /// Technique: state transitions -- each inverse field against each
    /// Status. Oracle: the README's Shape -- the first inverse field that
    /// applies makes the state, none leaves accepted, and a proposed or a
    /// withdrawn record stays so.
    #[test]
    fn a_record_s_state_is_the_one_its_inverse_fields_make() {
        let one = |header: &str, summary: &str| {
            found(&[
                (FIRST, &format!("# 0001\n\n{header}\n")),
                (
                    "docs/decisions/README.md",
                    &index(&format!("| [0001](0001-first.md) | {summary} |\n")),
                ),
            ])
        };
        assert_eq!(
            one("**Status:** accepted · **Superseded by:** Q-346", "a"),
            [format!(
                "{FIRST}:3: has a field Superseded by, which makes it superseded, and its Status says accepted"
            ),]
        );
        assert_eq!(
            one(
                "**Status:** superseded · **Superseded by:** Q-346 · **Amended by:** Q-1",
                "*(superseded by Q-346)* a"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            one(
                "**Status:** withdrawn · **Amended by:** Q-1",
                "*(withdrawn)* a"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            one("**Status:** amended 2026-12-20", "*(amended)* a"),
            [format!(
                "{FIRST}:3: says it is amended, and no field Amended by names an owner's answer \
                 or a record that is not itself proposed"
            )]
        );
        assert_eq!(
            one("**Status:** proposed", "*(proposed)* a"),
            Vec::<String>::new()
        );
        assert_eq!(
            one(
                "**Status:** proposed; taken while silent · **Superseded in part by:** Q-7",
                "*(proposed; superseded in part by Q-7)* a"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            one(
                "**Status:** accepted **Paragraphs:** §3 · **Corrects:** decision 0078",
                "a"
            ),
            [
                format!(
                    "{FIRST}:3: has its field Paragraphs after no ` · `: a header's fields are \
                     apart by ` · `"
                ),
                format!("{FIRST}:3: names a field Corrects: a relation is said as Amends"),
            ]
        );
        assert_eq!(
            one("**Status:** taken while silent", "a"),
            [format!(
                "{FIRST}:3: has a Status that begins with no state: it begins with one of \
                 proposed, accepted, amended, superseded in part, superseded, absorbed, withdrawn"
            )]
        );
        assert_eq!(
            one("**Date:** 2026-12-01", "a"),
            [format!(
                "{FIRST}:3: has no Status in its header, the paragraph after its title"
            )]
        );
        assert_eq!(
            one(
                "**Status:** accepted · amends [decision 0002](0002-x.md)",
                "a"
            ),
            [format!(
                "{FIRST}:3: says a relation in words, \"amends\": a relation is a field of the \
                 header, **Supersedes:**, **Supersedes in part:**, **Amends:** or **Absorbs:** \
                 and their inverses"
            )]
        );
        assert_eq!(
            one(
                "**Status:** accepted · **Amended:** by Q-1 · **Superseded by:** [0009](0009-x.md)",
                "a"
            ),
            [
                format!("{FIRST}:3: names a field Amended: a relation is said as Amended by"),
                format!(
                    "{FIRST}:3: has a field Superseded by, which makes it superseded, and its Status says accepted"
                ),
                format!("{FIRST}:3: its Superseded by names 0009, which is no record"),
            ]
        );
    }

    /// Technique: decision table of the newer record's state -- proposed or
    /// accepted -- against the older's Status. Oracle: the README's Shape
    /// -- a proposed record changes no other's state until it is accepted,
    /// and the relation is still said by both.
    #[test]
    fn a_proposed_record_makes_no_state_until_it_is_accepted() {
        let pair = |newer: &str, older: &str, summary: &str| {
            let rows = index(&format!(
                "| [0001](0001-first.md) | {summary} |\n| [0002](0002-second.md) | {} |\n",
                if newer == "proposed" {
                    "*(proposed)* b"
                } else {
                    "b"
                }
            ));
            found(&[
                (
                    FIRST,
                    &format!(
                        "# 0001\n\n**Status:** {older} · **Amended by:** [0002](0002-second.md) \
                         · Q-9\n"
                    ),
                ),
                (
                    SECOND,
                    &format!("# 0002\n\n**Status:** {newer} · **Amends:** [0001](0001-first.md)\n"),
                ),
                ("docs/decisions/README.md", &rows),
            ])
        };
        assert_eq!(pair("proposed", "accepted", "a"), Vec::<String>::new());
        assert_eq!(
            pair("accepted", "amended", "*(amended by 0002)* a"),
            Vec::<String>::new()
        );
        assert_eq!(
            pair("proposed", "amended", "*(amended by 0002)* a"),
            [format!(
                "{FIRST}:3: says it is amended, and no field Amended by names an owner's answer \
                 or a record that is not itself proposed"
            )]
        );
        assert_eq!(
            pair("accepted", "accepted", "a"),
            [format!(
                "{FIRST}:3: has a field Amended by, which makes it amended, and its Status says \
                 accepted"
            )]
        );
    }

    /// Technique: the index's rows -- each kind of row wrong once.
    /// Oracle: the README's Shape -- one row a record, in the order of
    /// their numbers, its link the record's file, its state the record's.
    #[test]
    fn the_index_has_one_row_a_record_in_order_saying_its_state() {
        let records = [
            (FIRST, "# 0001 -- One\n\n**Status:** proposed\n"),
            (SECOND, "# 0002 -- Two\n\n**Status:** accepted\n"),
            (
                "docs/decisions/0003-third.md",
                "# 0003\n\n**Status:** accepted\n",
            ),
        ];
        let with = |rows: &str| {
            let text = index(rows);
            let mut files = records.to_vec();
            files.push(("docs/decisions/README.md", &text));
            found(&files)
        };
        assert_eq!(
            with(
                "| [0001](0001-first.md) | *(proposed)* a |\n| [0002](0002-second.md) | b |\n\
                  | [0003](0003-third.md) | c |\n"
            ),
            Vec::<String>::new()
        );
        let said = with(
            "| [0002](0002-second.md) | *(amended by Q-1)* b |\n| [0001](0001-first.md) | a |\n\
             | [0002](0002-second.md) | b |\n| [0004](0004-x.md) | d |\n| [0003](0003-third.md) | \
             *(maybe)* c |\n| [0003](0003-thirdly.md) | c |\n| [0003] | c |\n| [0003](0003-third.md) \
             | c | d |\n",
        );
        assert_eq!(
            said,
            [
                "docs/decisions/README.md:9: 0002's row says it is amended, and its record says \
                 accepted: the row begins *(accepted and the record's Status with the same, or \
                 neither",
                "docs/decisions/README.md:10: 0001's row says it is accepted, and its record says \
                 proposed: the row begins *(proposed and the record's Status with the same, or \
                 neither",
                "docs/decisions/README.md:10: is 0001's row, after 0002's: the rows go in the \
                 order of their numbers",
                "docs/decisions/README.md:11: is 0002's row, as line 9 is: one row a record",
                "docs/decisions/README.md:12: links [0004] to 0004-x.md, which is no record of \
                 that number",
                "docs/decisions/README.md:13: 0003's row begins *( with no state: one of \
                 proposed, accepted, amended, superseded in part, superseded, absorbed, withdrawn",
                "docs/decisions/README.md:14: links [0003] to 0003-thirdly.md, which is no record \
                 of that number",
                "docs/decisions/README.md:15: is no row of the index: | [NNNN](NNNN-slug.md) | \
                 summary |",
                "docs/decisions/README.md:16: is no row of the index: | [NNNN](NNNN-slug.md) | \
                 summary |",
            ]
        );
        let none = with("| [0001](0001-first.md) | *(proposed)* a |\n");
        assert_eq!(
            none,
            [
                "docs/decisions/README.md:0: has no row for 0002, 0002-second.md",
                "docs/decisions/README.md:0: has no row for 0003, 0003-third.md",
            ]
        );
    }

    /// Technique: the directory's files -- a stray name, two records of
    /// one number, a title of another, bytes that are no text, the index
    /// and its Shape gone. Oracle: the README's Shape and §10.
    #[test]
    fn the_directory_holds_records_alone_each_its_own_number() {
        let mut tree = Tree::new();
        tree.insert(FIRST, "# 0002 -- wrong\n\n**Status:** accepted\n");
        tree.insert(
            "docs/decisions/0001-again.md",
            "# 0001\n\n**Status:** accepted\n",
        );
        tree.insert("docs/decisions/notes.txt", "x");
        tree.insert("docs/decisions/0005-bytes.md", vec![0xff]);
        let mut findings = Vec::new();
        let records = read(&tree, &mut findings);
        check(&tree, &records, &mut findings);
        let said: Vec<String> = findings
            .iter()
            .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
            .collect();
        assert_eq!(
            said,
            [
                "docs/decisions/0001-first.md:1: is decision 0001, and its title does not begin \
                 # 0001",
                "docs/decisions/0001-first.md:0: is decision 0001, as 0001-again.md is: every \
                 record has a number of its own",
                "docs/decisions/0005-bytes.md:0: is no UTF-8 (invalid utf-8 sequence of 1 bytes \
                 from index 0), and the records' rule reads it as text",
                "docs/decisions/notes.txt:0: is no record's name: a decision is \
                 docs/decisions/NNNN-slug.md, its slug lower-case letters, digits and dashes",
                "docs/decisions/README.md:0: is not there, and the records' rule reads it: a \
                 record moved is a rule moved with it (§10)",
            ]
        );
        let mut shapeless = Tree::new();
        shapeless.insert("docs/decisions/README.md", "## Index\n");
        let mut findings = Vec::new();
        check(&shapeless, &read(&shapeless, &mut findings), &mut findings);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .message
                .starts_with("has no Shape whose Status lists")
        );
    }
}
