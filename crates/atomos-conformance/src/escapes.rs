// SPDX-License-Identifier: Apache-2.0

//! §7a rule 14: the escape ledger, `docs/escapes.md`, read, and held to the
//! words of a fault -- its tables of them by C-ESCAPES-1, its entries by
//! C-ESCAPES-2.
//!
//! The ledger lists the vocabulary a fault is classified in, a table an
//! attribute, each word in backticks in its first column -- the escape
//! classes plain, as the monthly count's columns name them. **The tables of
//! the words are those of [`crate::faults`]** (C-ESCAPES-1), in its order,
//! and the columns that say what the code decides -- a class's remedy by
//! default, a kind's place and whether it may be the one that should have
//! found a fault -- say what it decides: the code and the ledger are one
//! list, and neither changes alone. The impacts are §7a rule 13's keys,
//! which the ledger names without listing them again, and
//! [`crate::faults::Impact`] is held to that table of CONTRIBUTING's.
//!
//! **Each entry is an escape written whole** (C-ESCAPES-2): its id
//! `ESC-<n>`, given once; its type and qualifier, trigger, impact (`--`
//! where the fault touched no quality of the product), class, finder and
//! the kind that should have found it, each a word of the vocabulary, its
//! finder acting later than that kind
//! ([`crate::faults::Classification::is_escape`]); its escape classes, `; `
//! between them, each perhaps followed by why in parentheses; and what it
//! added, typed (§7a rule 8): one clause or more, `; ` between them, each
//! `added: ` or `open: `, one remedy or more of the vocabulary, `by` and the
//! roadmap rows that carry them -- a block's row, since the commit that
//! mends the fault cannot name its own hash -- and after ` -- ` what else it
//! says. A remedy reaches the class -- a generator of its cases, a decision
//! table over a policy, a simulator, a construction -- and a test of the one
//! instance is none: it is told after the clauses, as the generator's seed.
//! Whether the remedy named reaches the class is review's to judge; the rule
//! holds that one is named.
//!
//! [`escapes`] is the ledger's one reader: the commit stage reads through
//! it the row a fix names in its `Escape` trailer.

use std::collections::{BTreeMap, BTreeSet};

use crate::faults::{
    Classification, EscapeClass, FaultClass, Impact, Kind, Place, Qualifier, Remedy, Trigger,
    Typed, Word, read,
};
use crate::specification::{self, Row, Table, Vocabulary};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule of the words (decision 0279).
const WORDS_ID: &str = "C-ESCAPES-1";

/// The id of the rule of the entries (decision 0279).
const ENTRIES_ID: &str = "C-ESCAPES-2";

/// The ledger.
pub const LEDGER: &str = "docs/escapes.md";

/// The book whose rule 13 holds the impacts' keys.
const CONTRIBUTING: &str = "CONTRIBUTING.md";

/// What the rule of the words reads: the ledger, and the book of the
/// impacts.
const WORDS_PLACES: &[&str] = &[LEDGER, CONTRIBUTING];

/// What the rule of the entries reads: the ledger, and the roadmap of the
/// remedies' rows.
const ENTRIES_PLACES: &[&str] = &[LEDGER, atomos_roadmap::PATH];

/// The header of the entries' table.
pub const ENTRIES: [&str; 13] = [
    "ID",
    "Found",
    "Symptom",
    "Root cause",
    "Type",
    "Trigger",
    "Impact",
    "Class",
    "Found by",
    "Should find",
    "Escape class",
    "Would have caught it",
    "Added",
];

/// The cell of an entry that says no impact.
const NO_IMPACT: &str = "--";

/// The prefix of an entry's id.
const PREFIX: &str = "ESC-";

/// The Done of a roadmap row whose work is whole.
const DONE: &str = "100";

/// What separates an entry's typed clauses of what it added from what else
/// it says.
const PROSE: &str = " -- ";

/// The ledger's entries, by id: each with its classification, or none
/// where a cell of it does not read -- which the rule says where.
#[must_use]
pub fn escapes(text: &str) -> BTreeMap<String, Option<Classification>> {
    entries_table(&specification::tables(text)).map_or_default(|table| {
        table
            .rows
            .iter()
            .filter_map(|row| {
                let id = row.cells.first()?.text;
                Some((id.to_owned(), classified(row).ok()))
            })
            .collect()
    })
}

/// Whether `text` is an entry's id: `ESC-` and a number, no leading nought.
#[must_use]
pub fn is_id(text: &str) -> bool {
    text.strip_prefix(PREFIX).is_some_and(|number| {
        !number.is_empty()
            && !number.starts_with('0')
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The entries' table among `tables`, by its header.
fn entries_table<'a, 't>(tables: &'a [Table<'t>]) -> Option<&'a Table<'t>> {
    tables.iter().find(|table| {
        table
            .header
            .cells
            .first()
            .is_some_and(|cell| cell.text == "ID")
    })
}

/// The text of `row`'s cell under `column` of [`ENTRIES`].
fn cell<'t>(row: &Row<'t>, column: &str) -> &'t str {
    ENTRIES
        .iter()
        .position(|name| *name == column)
        .and_then(|index| row.cells.get(index))
        .map_or("", |cell| cell.text)
}

/// The column of `row`'s cell under `column`, from one, for a finding.
fn column_of(row: &Row<'_>, column: &str) -> usize {
    ENTRIES
        .iter()
        .position(|name| *name == column)
        .and_then(|index| row.cells.get(index))
        .map_or(0, |cell| cell.column)
}

/// The classification `row` writes, or each cell that does not read: its
/// column, and why.
fn classified(row: &Row<'_>) -> Result<Classification, Vec<(&'static str, String)>> {
    let mut wrong = Vec::new();
    let mut note = |column: &'static str, why: String| wrong.push((column, why));
    let typed = Typed::read(cell(row, "Type"))
        .map_err(|unknown| note("Type", atomos_error::said(&unknown)));
    let trigger = read::<Trigger>(cell(row, "Trigger"))
        .map_err(|unknown| note("Trigger", atomos_error::said(&unknown)));
    let impact = match cell(row, "Impact") {
        NO_IMPACT => Ok(None),
        impact => read::<Impact>(impact).map(Some).map_err(|unknown| {
            note(
                "Impact",
                format!("{}, or {NO_IMPACT} for none", atomos_error::said(&unknown)),
            );
        }),
    };
    let class = read::<FaultClass>(cell(row, "Class"))
        .map_err(|unknown| note("Class", atomos_error::said(&unknown)));
    let found_by = read::<Kind>(cell(row, "Found by"))
        .map_err(|unknown| note("Found by", atomos_error::said(&unknown)));
    let should_find = read::<Kind>(cell(row, "Should find"))
        .map_err(|unknown| note("Should find", atomos_error::said(&unknown)));
    match (typed, trigger, impact, class, found_by, should_find) {
        (Ok(typed), Ok(trigger), Ok(impact), Ok(class), Ok(found_by), Ok(should_find)) => {
            Ok(Classification {
                typed,
                trigger,
                impact,
                class,
                found_by,
                should_find,
            })
        }
        _ => Err(wrong),
    }
}

/// What the code says a column of a value's row holds.
type Says<T> = fn(T) -> &'static str;

/// A table of the words of `T`: its header's first cell, and every other
/// cell of a row's that the code decides, by its column and the text the
/// code gives it for the value.
struct Words<T: Word> {
    /// The header's first cell.
    first: &'static str,
    /// The columns the code decides: each column's header, and the text
    /// the code gives it for a value.
    decided: &'static [(&'static str, Says<T>)],
}

/// Every finding of the table of `T` among `tables`: missing, or its words
/// other than the code's -- in another order, or one more or one less --
/// or a column the code decides saying another thing.
fn words_of<T: Word>(tables: &[Table<'_>], words: &Words<T>, findings: &mut Vec<Finding>) {
    let Some(table) = tables.iter().find(|table| {
        table
            .header
            .cells
            .first()
            .is_some_and(|cell| cell.text == words.first)
    }) else {
        findings.push(finding(
            WORDS_ID,
            0,
            0,
            format!(
                "the ledger has no table of the {}s, whose header begins \"{}\": list each word \
                 of atomos_conformance::faults, in its order: {}",
                T::ATTRIBUTE,
                words.first,
                T::words()
            ),
        ));
        return;
    };
    let written: Vec<&str> = table
        .rows
        .iter()
        .map(|row| row.cells.first().map_or("", |cell| unquoted(cell.text)))
        .collect();
    let code: Vec<&str> = T::ALL.iter().map(|value| value.word()).collect();
    if written != code {
        let missing: Vec<&str> = code
            .iter()
            .copied()
            .filter(|word| !written.contains(word))
            .collect();
        let more: Vec<&str> = written
            .iter()
            .copied()
            .filter(|word| !code.contains(word))
            .collect();
        findings.push(finding(
            WORDS_ID,
            table.header.line,
            1,
            format!(
                "the table of the {}s lists {}, and atomos_conformance::faults {}: missing {}, \
                 not of the code {}; one list, in the code's order",
                T::ATTRIBUTE,
                written.join(", "),
                code.join(", "),
                listed(&missing),
                listed(&more),
            ),
        ));
        return;
    }
    for (row, value) in table.rows.iter().zip(T::ALL) {
        for (column, says) in words.decided {
            let index = table
                .header
                .cells
                .iter()
                .position(|cell| cell.text == *column);
            let written = index
                .and_then(|index| row.cells.get(index))
                .map(|cell| unquoted(cell.text));
            if written != Some(says(*value)) {
                findings.push(finding(
                    WORDS_ID,
                    row.line,
                    index
                        .and_then(|index| row.cells.get(index))
                        .map_or(1, |cell| cell.column),
                    format!(
                        "the {} {}'s {} is {}, as atomos_conformance::faults decides it; the \
                         ledger says {}",
                        T::ATTRIBUTE,
                        value.word(),
                        column.to_lowercase(),
                        says(*value),
                        written.map_or_else(|| "nothing".to_owned(), |text| format!("\"{text}\""))
                    ),
                ));
            }
        }
    }
}

/// `text` without the backticks around it.
fn unquoted(text: &str) -> &str {
    text.strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .unwrap_or(text)
}

/// `words` joined, or "none".
fn listed(words: &[&str]) -> String {
    if words.is_empty() {
        "none".to_owned()
    } else {
        words.join(", ")
    }
}

/// A finding of the rule `rule` in the ledger at `line` and `column`.
fn finding(rule: &'static str, line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: LEDGER.to_owned(),
        line,
        column,
        rule,
        message,
    }
}

/// A class's remedy by default, as the table writes it.
fn remedy_of(class: FaultClass) -> &'static str {
    class.remedy().word()
}

/// A kind's place, as the table writes it.
fn place_of(kind: Kind) -> &'static str {
    kind.place().word()
}

/// Whether a kind may be the one that should have found a fault, as the
/// table writes it.
fn expected_of(kind: Kind) -> &'static str {
    if kind.may_be_expected() { "yes" } else { "no" }
}

/// Every finding of the ledger's tables of the words.
fn vocabulary(tables: &[Table<'_>], findings: &mut Vec<Finding>) {
    words_of(
        tables,
        &Words::<crate::faults::FaultType> {
            first: "Type",
            decided: &[],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<Qualifier> {
            first: "Qualifier",
            decided: &[],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<Trigger> {
            first: "Trigger",
            decided: &[],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<FaultClass> {
            first: "Class",
            decided: &[("Remedy by default", remedy_of)],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<Place> {
            first: "Place",
            decided: &[],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<Kind> {
            first: "Kind",
            decided: &[("Place", place_of), ("Should find", expected_of)],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<Remedy> {
            first: "Remedy",
            decided: &[],
        },
        findings,
    );
    words_of(
        tables,
        &Words::<EscapeClass> {
            first: "Escape class",
            decided: &[],
        },
        findings,
    );
}

/// The impacts held to rule 13's keys, as CONTRIBUTING's `text` writes
/// them: a finding at the table of rule 13 where they differ.
fn impacts(text: &str, findings: &mut Vec<Finding>) {
    let keys = Vocabulary::read(text).characteristics;
    let code: Vec<&str> = Impact::ALL.iter().map(|impact| impact.word()).collect();
    if keys.iter().map(String::as_str).ne(code.iter().copied()) {
        let line = specification::tables(text)
            .iter()
            .find(|table| {
                table
                    .header
                    .cells
                    .first()
                    .is_some_and(|cell| cell.text == "Key")
            })
            .map_or(0, |table| table.header.line);
        findings.push(Finding {
            path: CONTRIBUTING.to_owned(),
            line,
            column: 1,
            rule: WORDS_ID,
            message: format!(
                "rule 13's keys are {}, and the impacts of atomos_conformance::faults {}: a \
                 fault's impact is a quality of rule 13's, one list -- change both together",
                listed(&keys.iter().map(String::as_str).collect::<Vec<_>>()),
                code.join(", ")
            ),
        });
    }
}

/// Why a cell of an entry does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum Error {
    /// A part of the escape classes names none, or the whole where its
    /// parentheses do not pair.
    #[error(
        "\"{0}\" names no escape class (one of: {classes}), each perhaps followed by why in \
         parentheses, \"; \" between them",
        classes = EscapeClass::words()
    )]
    NoEscapeClass(String),
    /// A clause of what an entry added that is neither added nor open.
    #[error(
        "\"{0}\" is no clause of what it added: write \"added: <remedies> by <rows>\" or \
         \"open: <remedies> by <rows>\", what else it says after \" -- \""
    )]
    NoClause(String),
    /// A clause that names no rows.
    #[error("\"{0}\" names no rows: write \"by\" and the roadmap rows that carry its remedies")]
    NoRows(String),
    /// A remedy that is a kind of test, but no generator of its class's
    /// cases: the instance's test.
    #[error(
        "\"{word}\" names a test of the instance, no remedy of its class (\u{a7}7a rule 8): name \
         the generator or construction that reaches every fault of the class -- one of: \
         {remedies} -- and tell the instance's test after \" -- \", as its seed",
        word = .0.word(),
        remedies = Remedy::words()
    )]
    Instance(Kind),
    /// A remedy that is no word of the vocabulary.
    #[error("\"{0}\" is no remedy of the vocabulary (one of: {remedies})", remedies = Remedy::words())]
    NoRemedy(String),
    /// A remedy that runs the whole product, said of no class: the run that
    /// found the fault again ([`Remedy::needs_reach`]).
    #[error(
        "\"{word}\" runs the whole product, and said of no class it is the run that found the \
         fault again: write \"{word} (<the class it reaches beyond its instance>)\"",
        word = .0.word()
    )]
    NoReach(Remedy),
    /// What an entry added, its parentheses unpaired, which could hide a
    /// clause.
    #[error("\"{0}\": its parentheses do not pair, which could hide a clause or a remedy")]
    Unpaired(String),
}

/// `text` split at each `separator` that stands outside parentheses; none
/// where its parentheses do not pair.
fn outside<'t>(text: &'t str, separator: &str) -> Option<Vec<&'t str>> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0;
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        let at = text.len() - rest.len();
        if depth == 0 && rest.starts_with(separator) {
            parts.push(&text[start..at]);
            start = at + separator.len();
            rest = &rest[separator.len()..];
            continue;
        }
        match character {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        rest = &rest[character.len_utf8()..];
    }
    (depth == 0).then(|| {
        parts.push(&text[start..]);
        parts
    })
}

/// The escape classes `text` names, each perhaps followed by why in
/// parentheses, `; ` between them; or the part that names none -- the whole
/// text where its parentheses do not pair, which could hide a part.
fn escape_classes(text: &str) -> Result<Vec<EscapeClass>, Error> {
    outside(text, ";")
        .ok_or_else(|| Error::NoEscapeClass(text.to_owned()))?
        .into_iter()
        .map(|part| {
            let part = part.trim();
            let named = part.split_once(" (").map_or(part, |(named, _)| named);
            EscapeClass::from_word(named).ok_or_else(|| Error::NoEscapeClass(part.to_owned()))
        })
        .collect()
}

/// A clause of what an entry added: its remedies, and the roadmap rows that
/// carry them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Clause<'t> {
    /// Whether it is open: its remedies not landed yet.
    open: bool,
    /// Its remedies.
    remedies: Vec<Remedy>,
    /// The rows that carry them.
    rows: Vec<&'t str>,
}

/// What an entry added, typed: each clause, or why one does not read. A
/// remedy may be followed by the class it reaches in parentheses, `<remedy>
/// (<reach>)`, and one that runs the whole product must be
/// ([`Remedy::needs_reach`]); the separators inside parentheses separate
/// nothing.
fn added(text: &str) -> Result<Vec<Clause<'_>>, Error> {
    let head = text.split_once(PROSE).map_or(text, |(head, _)| head);
    outside(head, "; ")
        .ok_or_else(|| Error::Unpaired(head.to_owned()))?
        .into_iter()
        .map(|clause| {
            let (open, rest) = match (
                clause.strip_prefix("added: "),
                clause.strip_prefix("open: "),
            ) {
                (Some(rest), _) => (false, rest),
                (None, Some(rest)) => (true, rest),
                (None, None) => return Err(Error::NoClause(clause.to_owned())),
            };
            let parts = outside(rest, " by ").unwrap_or_default();
            let [remedies, rows] = parts.as_slice() else {
                return Err(Error::NoRows(clause.to_owned()));
            };
            let remedies = outside(remedies, ", ")
                .unwrap_or_default()
                .into_iter()
                .map(remedy)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Clause {
                open,
                remedies,
                rows: rows.split(", ").collect(),
            })
        })
        .collect()
}

/// The remedy `text` names, `<remedy>` or `<remedy> (<the class it
/// reaches>)`; or why it names none.
fn remedy(text: &str) -> Result<Remedy, Error> {
    let (word, reach) = match text.split_once(" (") {
        Some((word, rest)) => (
            word,
            Some(
                rest.strip_suffix(')')
                    .ok_or_else(|| Error::NoRemedy(text.to_owned()))?
                    .trim(),
            ),
        ),
        None => (text, None),
    };
    let remedy = Remedy::from_word(word).ok_or_else(|| match Kind::from_word(word) {
        Some(kind) => Error::Instance(kind),
        None => Error::NoRemedy(word.to_owned()),
    })?;
    if remedy.needs_reach() && reach.is_none_or(str::is_empty) {
        return Err(Error::NoReach(remedy));
    }
    Ok(remedy)
}

/// The roadmap's rows, each id with its Done as written, where it has one.
type Rows<'t> = BTreeMap<&'t str, Option<&'t str>>;

/// Every finding of the ledger's entries; `rows` the roadmap's.
fn entries(tables: &[Table<'_>], rows: &Rows<'_>, findings: &mut Vec<Finding>) {
    let Some(table) = entries_table(tables) else {
        findings.push(finding(
            ENTRIES_ID,
            0,
            0,
            format!(
                "the ledger has no table of its entries, whose header is | {} |",
                ENTRIES.join(" | ")
            ),
        ));
        return;
    };
    if !table.is(&ENTRIES) {
        findings.push(finding(
            ENTRIES_ID,
            table.header.line,
            1,
            format!(
                "the entries' header is not | {} |, with its separator row",
                ENTRIES.join(" | ")
            ),
        ));
        return;
    }
    let mut ids = BTreeSet::new();
    for row in &table.rows {
        let id = cell(row, "ID");
        if row.cells.len() != ENTRIES.len() {
            findings.push(finding(
                ENTRIES_ID,
                row.line,
                1,
                format!(
                    "{id}: has {} cells, the entries' header {}",
                    row.cells.len(),
                    ENTRIES.len()
                ),
            ));
            continue;
        }
        if !is_id(id) {
            findings.push(finding(
                ENTRIES_ID,
                row.line,
                column_of(row, "ID"),
                format!("\"{id}\" is no entry's id: ESC- and a number, without a leading nought"),
            ));
        } else if !ids.insert(id) {
            findings.push(finding(
                ENTRIES_ID,
                row.line,
                column_of(row, "ID"),
                format!("{id} is given twice: an id is never given twice"),
            ));
        }
        entry(row, id, rows, findings);
    }
    months(table, months_table(tables), findings);
}

/// The first column of the table of the escapes by month.
const MONTH: &str = "Month";

/// The header of the table of the escapes by month: the month, its
/// escapes, then the entries that name each escape class, in the code's
/// order.
fn months_header() -> Vec<&'static str> {
    [MONTH, "Escapes"]
        .into_iter()
        .chain(EscapeClass::ALL.iter().map(|class| class.word()))
        .collect()
}

/// The ledger's table of the escapes by month, by its first column.
fn months_table<'a, 't>(tables: &'a [Table<'t>]) -> Option<&'a Table<'t>> {
    tables.iter().find(|table| {
        table
            .header
            .cells
            .first()
            .is_some_and(|cell| cell.text == MONTH)
    })
}

/// The finding where the ledger has no table of the escapes by month, or
/// one whose columns are not the escape classes of the code.
fn months_words(tables: &[Table<'_>], findings: &mut Vec<Finding>) {
    let header = months_header();
    match months_table(tables) {
        None => findings.push(finding(
            WORDS_ID,
            0,
            0,
            format!(
                "the ledger has no table of the escapes by month, whose header is | {} |",
                header.join(" | ")
            ),
        )),
        Some(table) if !table.is(&header) => findings.push(finding(
            WORDS_ID,
            table.header.line,
            1,
            format!(
                "the escapes by month's header is not | {} |, with its separator row: a column \
                 for each escape class of atomos_conformance::faults, in its order",
                header.join(" | ")
            ),
        )),
        Some(_) => {}
    }
}

/// The month of an entry's `found`, `YYYY-MM`, where it begins with its
/// day, `YYYY-MM-DD`.
fn month_of(found: &str) -> Option<&str> {
    let day = found.get(..10)?;
    day.bytes()
        .enumerate()
        .all(|(index, byte)| {
            if index == 4 || index == 7 {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
        .then_some(day.get(..7))
        .flatten()
}

/// Every finding of the escapes by month against what the entries of
/// `table` count: by the month of each entry's day, its escapes and the
/// entries that name each escape class. Nothing where `months` is not the
/// table [`months_words`] asks for, which that rule says.
fn months(table: &Table<'_>, months: Option<&Table<'_>>, findings: &mut Vec<Finding>) {
    let Some(months) = months.filter(|months| months.is(&months_header())) else {
        return;
    };
    let mut counted: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for row in table
        .rows
        .iter()
        .filter(|row| row.cells.len() == ENTRIES.len())
    {
        let Some(month) = month_of(cell(row, "Found")) else {
            findings.push(finding(
                ENTRIES_ID,
                row.line,
                column_of(row, "Found"),
                format!(
                    "{}: its found does not begin with its day, YYYY-MM-DD, by whose month the \
                     escapes by month count it",
                    cell(row, "ID")
                ),
            ));
            continue;
        };
        let named: BTreeSet<EscapeClass> = escape_classes(cell(row, "Escape class"))
            .unwrap_or_default()
            .into_iter()
            .collect();
        let counts = counted
            .entry(month)
            .or_insert_with(|| vec![0; EscapeClass::ALL.len() + 1]);
        let flags =
            std::iter::once(true).chain(EscapeClass::ALL.iter().map(|class| named.contains(class)));
        for (count, named_here) in counts.iter_mut().zip(flags) {
            *count += usize::from(named_here);
        }
    }
    let said = |counts: &[usize]| {
        counts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let mut written = BTreeSet::new();
    for row in &months.rows {
        let month = row.cells.first().map_or("", |cell| cell.text);
        let numbers: Vec<&str> = row.cells.iter().skip(1).map(|cell| cell.text).collect();
        let message = if !written.insert(month) {
            format!("{month} is given twice: the escapes by month have one row a month")
        } else if let Some(counts) = counted.get(month) {
            let expected = said(counts);
            if numbers.join(" | ") == expected {
                continue;
            }
            format!(
                "{month}: the entries count | {month} | {expected} |, and the row says | {month} \
                 | {} |",
                numbers.join(" | ")
            )
        } else {
            format!("{month}: no entry was found in it: take its row away")
        };
        findings.push(finding(ENTRIES_ID, row.line, 1, message));
    }
    for (month, counts) in counted
        .iter()
        .filter(|(month, _)| !written.contains(*month))
    {
        findings.push(finding(
            ENTRIES_ID,
            months.header.line,
            1,
            format!(
                "{month}: the entries found in it have no row of the escapes by month: write | \
                 {month} | {} |",
                said(counts)
            ),
        ));
    }
}

/// Every finding of the entry `row`, of `id`.
fn entry(row: &Row<'_>, id: &str, rows: &Rows<'_>, findings: &mut Vec<Finding>) {
    match classified(row) {
        Ok(classification) => {
            if !classification.should_find.may_be_expected() {
                findings.push(finding(
                    ENTRIES_ID,
                    row.line,
                    column_of(row, "Should find"),
                    format!(
                        "{id}: \"{}\" found what a kind let through, and is no kind that should \
                         have found it: name the kind of test or check that should have",
                        classification.should_find.word()
                    ),
                ));
            } else if !classification.is_escape() {
                findings.push(finding(
                    ENTRIES_ID,
                    row.line,
                    column_of(row, "Found by"),
                    format!(
                        "{id}: found by {} at {}, no later than {} at {}, which should have \
                         found it: a fault found where it should be is no escape (\u{a7}7a rule \
                         14)",
                        classification.found_by.word(),
                        classification.found_by.place().word(),
                        classification.should_find.word(),
                        classification.should_find.place().word()
                    ),
                ));
            }
            if !classification.impact_is_due() {
                findings.push(finding(
                    ENTRIES_ID,
                    row.line,
                    column_of(row, "Impact"),
                    format!(
                        "{id}: a fault of the class {} {}: a fault of the tests and the CI alone \
                         touches no quality of the product, every other one a key of rule 13's",
                        classification.class.word(),
                        classification.impact.map_or_else(
                            || "names no impact".to_owned(),
                            |impact| format!("names the impact {}", impact.word())
                        )
                    ),
                ));
            }
        }
        Err(wrong) => {
            for (column, why) in wrong {
                findings.push(finding(
                    ENTRIES_ID,
                    row.line,
                    column_of(row, column),
                    format!("{id}: its {}: {why}", column.to_lowercase()),
                ));
            }
        }
    }
    if let Err(error) = escape_classes(cell(row, "Escape class")) {
        findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Escape class"),
            format!("{id}: {}", atomos_error::said(&error)),
        ));
    }
    added_of(row, id, rows, findings);
}

/// Every finding of what the entry `row`, of `id`, added: its clauses as
/// they read, each row they name one of the roadmap's `rows`, an open one
/// not done.
fn added_of(row: &Row<'_>, id: &str, rows: &Rows<'_>, findings: &mut Vec<Finding>) {
    match added(cell(row, "Added")) {
        Ok(clauses) => {
            for clause in clauses
                .iter()
                .filter(|clause| clause.open)
                .flat_map(|clause| &clause.rows)
                .filter(|named| rows.get(*named) == Some(&Some(DONE)))
            {
                findings.push(finding(
                    ENTRIES_ID,
                    row.line,
                    column_of(row, "Added"),
                    format!(
                        "{id}: what it added is open by {clause}, a row done: write what landed \
                         as \"added:\", or name the row that carries what is still open"
                    ),
                ));
            }
            for named in clauses.iter().flat_map(|clause| &clause.rows) {
                if !rows.contains_key(named) {
                    findings.push(finding(
                        ENTRIES_ID,
                        row.line,
                        column_of(row, "Added"),
                        format!(
                            "{id}: what it added names \"{named}\", no row of the roadmap: name \
                             the row of the block that carries the remedy"
                        ),
                    ));
                }
            }
        }
        Err(error) => findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Added"),
            format!("{id}: what it added: {}", atomos_error::said(&error)),
        )),
    }
}

/// Every place of the ledger, and of rule 13's table, that breaks the rule
/// of the words.
fn check_words(tree: &Tree) -> Vec<Finding> {
    let Some(text) = specification::text(tree, LEDGER) else {
        return vec![missing(WORDS_ID)];
    };
    let mut findings = Vec::new();
    let tables = specification::tables(&text);
    vocabulary(&tables, &mut findings);
    months_words(&tables, &mut findings);
    let contributing = specification::text(tree, CONTRIBUTING).unwrap_or_default();
    impacts(&contributing, &mut findings);
    findings
}

/// Every place of the ledger that breaks the rule of the entries.
fn check_entries(tree: &Tree) -> Vec<Finding> {
    let Some(text) = specification::text(tree, LEDGER) else {
        return vec![missing(ENTRIES_ID)];
    };
    let roadmap = specification::text(tree, atomos_roadmap::PATH).unwrap_or_default();
    let rows: Rows<'_> = atomos_roadmap::rows(&roadmap)
        .iter()
        .map(|row| (row.id, row.done))
        .collect();
    let mut findings = Vec::new();
    entries(&specification::tables(&text), &rows, &mut findings);
    findings
}

/// The finding of `rule` that the ledger is missing.
fn missing(rule: &'static str) -> Finding {
    finding(
        rule,
        0,
        0,
        "the escape ledger is missing: every escaped fault is an entry of it, in the words of \
         a fault (\u{a7}7a rule 14)"
            .to_owned(),
    )
}

/// Rule 13's keys, as a CONTRIBUTING of the cases writes them.
const RULE_13: &str = "| Key | Quality |\n| --- | --- |\n| `functional` | a |\n\
| `performance.time-behaviour`, `performance.capacity` | b |\n\
| `performance.resource-utilisation` | c |\n| `compatibility` | d |\n| `interaction` | e |\n\
| `reliability` | f |\n| `security` | g |\n| `maintainability` | h |\n| `flexibility` | i |\n\
| `safety` | j |\n| `integrity` | k |\n| `concurrency` | l |\n| `endurance` | m |\n\
| `localisation` | n |\n| `reproducibility` | o |\n";

/// The ledger's tables of the words, as the code has them.
const WORDS: &str = "# The escape ledger\n\n\
| Type | What |\n| --- | --- |\n| `function` | a |\n| `assignment` | a |\n| `interface` | a |\n\
| `checking` | a |\n| `timing` | a |\n| `build` | a |\n| `documentation` | a |\n\
| `algorithm` | a |\n\n\
| Qualifier | What |\n| --- | --- |\n| `missing` | a |\n| `incorrect` | a |\n\n\
| Trigger | Activity | The condition |\n| --- | --- | --- |\n| `design-conformance` | r | a |\n\
| `logic-flow` | r | a |\n| `lateral-compatibility` | r | a |\n| `concurrency` | r | a |\n\
| `internal-document` | r | a |\n| `language-dependency` | r | a |\n| `side-effects` | r | a |\n\
| `rare-situation` | r | a |\n| `simple-path` | u | a |\n| `complex-path` | u | a |\n\
| `function-coverage` | f | a |\n| `variation` | f | a |\n| `sequencing` | f | a |\n\
| `function-interaction` | f | a |\n| `workload` | s | a |\n| `recovery` | s | a |\n\
| `restart` | s | a |\n| `hardware-configuration` | s | a |\n\
| `software-configuration` | s | a |\n| `normal-mode` | s | a |\n\n\
| Class | The fault | Remedy by default |\n| --- | --- | --- |\n| `race` | a | `flakes` |\n\
| `environment` | a | `flakes` |\n| `resource` | a | `fault-injection` |\n\
| `parse` | a | `fuzz` |\n| `security-policy` | a | `decision-table` |\n\
| `distributed-protocol` | a | `model` |\n| `performance` | a | `budget` |\n\
| `logic` | a | `property` |\n| `integration` | a | `construction` |\n\
| `test-and-ci` | a | `breaker` |\n\n\
| Place | Where |\n| --- | --- |\n| `block` | a |\n| `develop` | a |\n| `hardware` | a |\n\
| `owner` | a |\n| `field` | a |\n\n\
| Kind | Place | Should find | What finds |\n| --- | --- | --- | --- |\n\
| `static` | `block` | yes | a |\n| `unit` | `block` | yes | a |\n\
| `integration` | `block` | yes | a |\n| `golden` | `block` | yes | a |\n\
| `property` | `block` | yes | a |\n| `fault-injection` | `block` | yes | a |\n\
| `model` | `block` | yes | a |\n| `coverage` | `block` | yes | a |\n\
| `breaker` | `block` | yes | a |\n| `acceptance` | `block` | yes | a |\n\
| `review` | `block` | yes | a |\n| `flakes` | `block` | yes | a |\n\
| `oracle` | `develop` | yes | a |\n| `fuzz` | `develop` | yes | a |\n\
| `mutation` | `develop` | yes | a |\n| `endurance` | `develop` | yes | a |\n\
| `update` | `develop` | yes | a |\n| `budget` | `develop` | yes | a |\n\
| `advisory` | `develop` | yes | a |\n| `stage-3` | `develop` | no | a |\n\
| `chance-red` | `develop` | no | a |\n| `later-block` | `develop` | no | a |\n\
| `audit` | `develop` | no | a |\n\
| `hardware` | `hardware` | yes | a |\n| `owner` | `owner` | no | a |\n\
| `field` | `field` | no | a |\n\n\
| Remedy | What it adds |\n| --- | --- |\n| `property` | a |\n| `fault-injection` | a |\n\
| `model` | a |\n| `breaker` | a |\n| `flakes` | a |\n| `fuzz` | a |\n| `endurance` | a |\n\
| `update` | a |\n| `budget` | a |\n| `hardware` | a |\n| `decision-table` | a |\n\
| `simulator` | a |\n| `construction` | a |\n\n\
| Escape class | The gap |\n| --- | --- |\n| no requirement | a |\n\
| unverified requirement | a |\n| missing partition | a |\n| weak oracle | a |\n\
| environment not modelled | a |\n| flaky | a |\n| gate not run | a |\n\n\
| Month | Escapes | no requirement | unverified requirement | missing partition | weak oracle \
| environment not modelled | flaky | gate not run |\n\
| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n";

/// The rule of the words.
pub(crate) const WORDS_RULE: Rule = Rule {
    id: WORDS_ID,
    paragraph: "\u{a7}7a rule 14",
    holds: "the escape ledger lists the words of a fault as atomos_conformance::faults has \
            them, and the impacts are rule 13's keys",
    // Positive (decision 0279): the ledger's tables of the words are the
    // code's list, matched to it word for word.
    class: Class::Positive,
    // A word of the ledger's rows, matched to the code's vocabulary
    // (atomos_conformance::faults): a page's word, which no type reaches.
    spellings: &[crate::Spelling {
        text: "yes",
        unreached: Some(crate::classes::PAGE),
    }],
    set: Set::Lint,
    reach: Reach::Tree,
    places: WORDS_PLACES,
    reads: Reads::Text,
    check: check_words,
    breakers: &[
        Case {
            name: "a ledger without its tables of the words",
            files: &[(LEDGER, "# The escape ledger\n"), (CONTRIBUTING, RULE_13)],
            links: &[],
        },
        Case {
            name: "a table of the kinds with a word the code does not have",
            files: &[
                (
                    LEDGER,
                    "| Kind | Place | Should find | What finds |\n| --- | --- | --- | --- |\n\
                     | `smoke` | `block` | yes | a |\n",
                ),
                (CONTRIBUTING, RULE_13),
            ],
            links: &[],
        },
        Case {
            name: "rule 13 with a key the impacts lack",
            files: &[
                (LEDGER, WORDS),
                (
                    CONTRIBUTING,
                    "| Key | Quality |\n| --- | --- |\n| `functional` | a |\n| `beauty` | b |\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "no ledger",
            files: &[(CONTRIBUTING, RULE_13)],
            links: &[],
        },
        Case {
            name: "a table of the escapes by month without a class's column",
            files: &[
                (
                    LEDGER,
                    "| Month | Escapes | flaky |\n| --- | --- | --- |\n| 2026-12 | 1 | 1 |\n",
                ),
                (CONTRIBUTING, RULE_13),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the code's words, and rule 13's keys",
        files: &[(LEDGER, WORDS), (CONTRIBUTING, RULE_13)],
        links: &[],
    }],
};

/// A roadmap of the cases, its rows M0.1 and M0.2 under way and M0.3 done.
const ROADMAP: &str = "| Id | Item | Days | Done | Source |\n| --- | --- | --- | --- | --- |\n\
| M0.1 | a | 1 | 0 | a |\n| M0.2 | b | 1 | 0 | b |\n| M0.3 | c | 1 | 100 | c |\n";

/// The rule of the entries.
pub(crate) const ENTRIES_RULE: Rule = Rule {
    id: ENTRIES_ID,
    paragraph: "\u{a7}7a rule 14",
    holds: "each entry of the escape ledger is an escape in the words of a fault, given once, \
            and what it added a remedy of the class by the rows that carry it",
    // Positive (decision 0279): each entry states its classification in
    // the vocabulary, the order of the places makes it an escape, and its
    // remedy is typed by a remedy's word and a row that exists.
    class: Class::Positive,
    // A word of the ledger's rows, matched to the code's vocabulary
    // (atomos_conformance::faults): a page's word, which no type reaches.
    spellings: &[crate::Spelling {
        text: "workload",
        unreached: Some(crate::classes::PAGE),
    }],
    set: Set::Lint,
    reach: Reach::Tree,
    places: ENTRIES_PLACES,
    reads: Reads::Text,
    check: check_entries,
    breakers: &[
        Case {
            name: "an entry whose remedy is the instance's test alone",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability | race ",
                        "| chance-red | unit | missing partition (d) | e | added: unit by M0.1 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose remedy is prose alone",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability | race ",
                        "| chance-red | unit | flaky | e | the test that failed, marked |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "an entry found where it should be, no escape",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | a | b | c | algorithm, incorrect | simple-path | functional ",
                        "| logic | unit | unit | weak oracle | e | added: property by M0.1 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose words are none of the vocabulary's, its remedy's row none",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-01 | a | b | c | protocol, missing | luck | speed | bug | laptop ",
                        "| hope | bad luck | e | open: fuzz by M9.9 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "an id given twice, and a row of another width",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability | race ",
                        "| chance-red | unit | flaky | e | added: flakes by M0.1 |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability | race ",
                        "| chance-red | unit | flaky | e | added: flakes by M0.1 |\n",
                        "| ESC-2 | a | b |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "an entry of the product's fault without its impact, open by a row done",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | -- | race ",
                        "| chance-red | unit | flaky (d (e) | f | open: flakes by M0.3 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "an entry whose remedy is the hardware tests, said of no class",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability | race ",
                        "| owner | unit | flaky | e | open: hardware by M0.1 -- the rounds |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "the escapes by month counted otherwise than the entries",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Escape class | Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- |\n",
                        "| ESC-1 | 2026-12-22, a | b | c | timing, incorrect | workload ",
                        "| reliability | race | chance-red | unit | missing partition (d); flaky ",
                        "| e | added: flakes by M0.1 |\n",
                        "| ESC-2 | the day after | b | c | timing, incorrect | workload ",
                        "| reliability | race | chance-red | unit | flaky | e ",
                        "| added: flakes by M0.1 |\n",
                        "| ESC-3 | 2027-01-02, a | b | c | timing, incorrect | workload ",
                        "| reliability | race | chance-red | unit | flaky | e ",
                        "| added: flakes by M0.1 |\n\n",
                        "## Escapes by month\n\n",
                        "| Month | Escapes | no requirement | unverified requirement ",
                        "| missing partition | weak oracle | environment not modelled | flaky ",
                        "| gate not run |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
                        "| 2026-11 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |\n",
                        "| 2026-12 | 2 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |\n",
                        "| 2026-12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
        Case {
            name: "a ledger without its entries",
            files: &[
                (LEDGER, "# The escape ledger\n"),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "escapes in the words of a fault, each remedy typed by its rows",
        files: &[
            (
                LEDGER,
                concat!(
                    "## The entries\n\n",
                    "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                    "Found by | Should find | Escape class | Would have caught it | Added |\n",
                    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                    "| --- |\n",
                    "| ESC-1 | 2026-12-22, a | b | c | timing, incorrect | workload | reliability ",
                    "| race | chance-red | unit | missing partition (d; e); flaky | f ",
                    "| added: flakes, property by M0.1; open: hardware (every app's start, by ",
                    "M0.1's harness; cold, warm) by M0.1, M0.2 -- the instance's test, its seed: ",
                    "`a_test` |\n",
                    "| ESC-2 | 2026-12-23, a | b | c | checking, missing | hardware-configuration ",
                    "| -- | test-and-ci | hardware | unit | weak oracle | f | open: construction ",
                    "by M0.2 |\n\n",
                    "## Escapes by month\n\n",
                    "| Month | Escapes | no requirement | unverified requirement ",
                    "| missing partition | weak oracle | environment not modelled | flaky ",
                    "| gate not run |\n",
                    "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
                    "| 2026-12 | 2 | 0 | 0 | 1 | 1 | 0 | 1 | 0 |\n",
                ),
            ),
            (atomos_roadmap::PATH, ROADMAP),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        CONTRIBUTING, Clause, ENTRIES, ENTRIES_RULE, Error, LEDGER, ROADMAP, RULE_13, WORDS,
        WORDS_RULE, added, escape_classes, escapes, is_id,
    };
    use crate::faults::{
        Classification, EscapeClass, FaultClass, FaultType, Impact, Kind, Qualifier, Remedy,
        Trigger, Typed, Word,
    };
    use crate::{Rule, Tree};

    /// The entries' table of `rows`, each a row's cells after its id.
    fn ledger(rows: &[(&str, &str)]) -> String {
        let mut text = format!(
            "## The entries\n\n| {} |\n|{}\n",
            ENTRIES.join(" | "),
            " --- |".repeat(ENTRIES.len())
        );
        text.extend(
            rows.iter()
                .map(|(id, cells)| format!("| {id} | a | b | c | {cells} |\n")),
        );
        text
    }

    /// What `rule` finds in a tree of `files`, each finding as its line and
    /// its message.
    fn found(rule: &Rule, files: &[(&str, &str)]) -> Vec<(usize, String)> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (rule.check)(&tree)
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.rule, rule.id);
                (finding.line, finding.message)
            })
            .collect()
    }

    /// The messages of what `rule` finds in a tree of `files`.
    fn messages(rule: &Rule, files: &[(&str, &str)]) -> Vec<String> {
        found(rule, files)
            .into_iter()
            .map(|(_, message)| message)
            .collect()
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- one breaker a kind
    /// of finding. Oracle: specification.
    #[test]
    fn every_breaker_of_the_words_is_found_for_what_it_breaks() {
        let said: Vec<Vec<String>> = WORDS_RULE
            .breakers
            .iter()
            .map(|case| {
                (WORDS_RULE.check)(&case.tree())
                    .into_iter()
                    .map(|finding| finding.message)
                    .collect()
            })
            .collect();
        // No table at all: a finding for each of the eight tables of the
        // words and one for the escapes by month.
        assert_eq!(said[0].len(), 9, "{:?}", said[0]);
        assert_eq!(
            said[0][8],
            "the ledger has no table of the escapes by month, whose header is | Month | Escapes \
             | no requirement | unverified requirement | missing partition | weak oracle | \
             environment not modelled | flaky | gate not run |"
        );
        assert!(said[0][0].starts_with(
            "the ledger has no table of the types, whose header begins \"Type\": list each word \
             of atomos_conformance::faults, in its order: function, assignment, "
        ));
        assert!(
            said[1].iter().any(|message| message.starts_with(
                "the table of the kinds lists smoke, and atomos_conformance::faults static, unit, "
            ) && message.ends_with(
                ": missing static, unit, integration, golden, property, fault-injection, model, \
                 coverage, breaker, acceptance, review, flakes, oracle, fuzz, mutation, \
                 endurance, update, budget, advisory, stage-3, chance-red, later-block, audit, \
                 hardware, owner, field, not of the code smoke; one list, in the code's order"
            )),
            "{:?}",
            said[1]
        );
        assert_eq!(
            said[2],
            ["rule 13's keys are functional, beauty, and the impacts of \
                 atomos_conformance::faults functional, performance.time-behaviour, \
                 performance.capacity, performance.resource-utilisation, compatibility, \
                 interaction, reliability, security, maintainability, flexibility, safety, \
                 integrity, concurrency, endurance, localisation, reproducibility: a fault's \
                 impact is a quality of rule 13's, one list -- change both together"]
        );
        assert_eq!(
            said[3],
            [
                "the escape ledger is missing: every escaped fault is an entry of it, in the \
                 words of a fault (\u{a7}7a rule 14)"
            ]
        );
        assert_eq!(
            said[4].last().map(String::as_str),
            Some(
                "the escapes by month's header is not | Month | Escapes | no requirement | \
                 unverified requirement | missing partition | weak oracle | environment not \
                 modelled | flaky | gate not run |, with its separator row: a column for each \
                 escape class of atomos_conformance::faults, in its order"
            )
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- a column the code
    /// decides, each changed: a class's remedy, a kind's place, whether a
    /// kind should find; and a word moved out of the code's order. Oracle:
    /// specification.
    #[test]
    fn a_column_the_code_decides_is_held_to_what_it_decides() {
        let check =
            |ledger: &str| messages(&WORDS_RULE, &[(LEDGER, ledger), (CONTRIBUTING, RULE_13)]);
        assert_eq!(check(WORDS), Vec::<String>::new());
        assert_eq!(
            check(&WORDS.replace("| `parse` | a | `fuzz` |", "| `parse` | a | `property` |")),
            [
                "the class parse's remedy by default is fuzz, as atomos_conformance::faults \
                 decides it; the ledger says \"property\""
            ]
        );
        assert_eq!(
            check(&WORDS.replace(
                "| `budget` | `develop` | yes | a |",
                "| `budget` | `block` | no | a |"
            )),
            [
                "the kind budget's place is develop, as atomos_conformance::faults decides it; \
                 the ledger says \"block\"",
                "the kind budget's should find is yes, as atomos_conformance::faults decides \
                 it; the ledger says \"no\""
            ]
        );
        let reordered = WORDS.replace(
            "| `missing` | a |\n| `incorrect` | a |",
            "| `incorrect` | a |\n| `missing` | a |",
        );
        assert_eq!(
            check(&reordered),
            ["the table of the qualifiers lists incorrect, missing, and \
                 atomos_conformance::faults missing, incorrect: missing none, not of the code \
                 none; one list, in the code's order"]
        );
        // A row that lacks a column the code decides says nothing there.
        let short = WORDS.replace("| `logic` | a | `property` |", "| `logic` | a |");
        assert_eq!(
            check(&short),
            [
                "the class logic's remedy by default is property, as atomos_conformance::faults \
                 decides it; the ledger says nothing"
            ]
        );
    }

    /// Verifies: REQ-CI-6125. Technique: exhaustive. Oracle: specification.
    /// The impacts are rule 13's keys of CONTRIBUTING as committed, in its
    /// order, and the ledger's tables of the words the code's, as
    /// committed.
    #[test]
    fn the_repository_s_ledger_and_rule_13_hold_the_code_s_words() {
        let contributing = include_str!("../../../CONTRIBUTING.md");
        let committed = include_str!("../../../docs/escapes.md");
        assert_eq!(
            messages(
                &WORDS_RULE,
                &[(LEDGER, committed), (CONTRIBUTING, contributing)]
            ),
            Vec::<String>::new()
        );
    }

    /// What the rule of the entries finds in each of its breakers: each
    /// finding's line and message.
    fn breakers_said() -> Vec<Vec<(usize, String)>> {
        ENTRIES_RULE
            .breakers
            .iter()
            .map(|case| {
                (ENTRIES_RULE.check)(&case.tree())
                    .into_iter()
                    .map(|finding| (finding.line, finding.message))
                    .collect()
            })
            .collect()
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- one breaker a kind
    /// of finding. Oracle: specification.
    #[test]
    fn every_breaker_of_the_entries_is_found_for_what_it_breaks() {
        let said = breakers_said();
        assert_eq!(
            said[0],
            [(
                5,
                "ESC-1: what it added: \"unit\" names a test of the instance, no remedy of its \
                 class (\u{a7}7a rule 8): name the generator or construction that reaches every \
                 fault of the class -- one of: property, fault-injection, model, breaker, \
                 flakes, fuzz, endurance, update, budget, hardware, decision-table, simulator, \
                 construction -- and tell the instance's test after \" -- \", as its seed"
                    .to_owned()
            )]
        );
        assert_eq!(
            said[1],
            [(
                5,
                "ESC-1: what it added: \"the test that failed, marked\" is no clause of what it \
                 added: write \"added: <remedies> by <rows>\" or \"open: <remedies> by <rows>\", \
                 what else it says after \" -- \""
                    .to_owned()
            )]
        );
        assert_eq!(
            said[2],
            [(
                5,
                "ESC-1: found by unit at block, no later than unit at block, which should have \
                 found it: a fault found where it should be is no escape (\u{a7}7a rule 14)"
                    .to_owned()
            )]
        );
        assert_eq!(
            said[5],
            [
                (
                    5,
                    "ESC-1: a fault of the class race names no impact: a fault of the tests and \
                     the CI alone touches no quality of the product, every other one a key of \
                     rule 13's"
                        .to_owned()
                ),
                (
                    5,
                    "ESC-1: \"flaky (d (e)\" names no escape class (one of: no requirement, \
                     unverified requirement, missing partition, weak oracle, environment not \
                     modelled, flaky, gate not run), each perhaps followed by why in parentheses, \
                     \"; \" between them"
                        .to_owned()
                ),
                (
                    5,
                    "ESC-1: what it added is open by M0.3, a row done: write what landed as \
                     \"added:\", or name the row that carries what is still open"
                        .to_owned()
                ),
            ]
        );
        assert_eq!(
            said[8],
            [(
                0,
                format!(
                    "the ledger has no table of its entries, whose header is | {} |",
                    ENTRIES.join(" | ")
                )
            )]
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- a remedy that runs
    /// the whole product said of no class; the escapes by month with a
    /// month of no entry, a count of another, a month given twice, a month
    /// of entries without its row, and an entry whose found names no day.
    /// Oracle: specification (the coordinator, 2026-12-28 13:37; the review
    /// of faulttrailers, finding 2): the counts are the entries'.
    #[test]
    fn a_remedy_names_its_class_and_the_months_count_the_entries() {
        let said = breakers_said();
        assert_eq!(
            said[6],
            [(
                5,
                "ESC-1: what it added: \"hardware\" runs the whole product, and said of no class \
                 it is the run that found the fault again: write \"hardware (<the class it \
                 reaches beyond its instance>)\""
                    .to_owned()
            )]
        );
        let said: Vec<(usize, &str)> = said[7]
            .iter()
            .map(|(line, message)| (*line, message.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    6,
                    "ESC-2: its found does not begin with its day, YYYY-MM-DD, by whose month \
                     the escapes by month count it"
                ),
                (13, "2026-11: no entry was found in it: take its row away"),
                (
                    14,
                    "2026-12: the entries count | 2026-12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 |, and \
                     the row says | 2026-12 | 2 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |"
                ),
                (
                    15,
                    "2026-12 is given twice: the escapes by month have one row a month"
                ),
                (
                    11,
                    "2027-01: the entries found in it have no row of the escapes by month: \
                     write | 2027-01 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- an entry whose every
    /// classifying cell names no word, and one given twice beside a row
    /// short of cells. Oracle: specification.
    #[test]
    fn every_cell_of_an_entry_that_does_not_read_is_found() {
        let said = breakers_said();
        let unread: Vec<&str> = said[3]
            .iter()
            .map(|(_, message)| message.as_str())
            .collect();
        assert_eq!(
            unread,
            [
                "\"ESC-01\" is no entry's id: ESC- and a number, without a leading nought",
                "ESC-01: its type: \"protocol\" is no type of the vocabulary (one of: function, \
                 assignment, interface, checking, timing, build, documentation, algorithm)",
                "ESC-01: its trigger: \"luck\" is no trigger of the vocabulary (one of: \
                 design-conformance, logic-flow, lateral-compatibility, concurrency, \
                 internal-document, language-dependency, side-effects, rare-situation, \
                 simple-path, complex-path, function-coverage, variation, sequencing, \
                 function-interaction, workload, recovery, restart, hardware-configuration, \
                 software-configuration, normal-mode)",
                "ESC-01: its impact: \"speed\" is no impact of the vocabulary (one of: \
                 functional, performance.time-behaviour, performance.capacity, \
                 performance.resource-utilisation, compatibility, interaction, reliability, \
                 security, maintainability, flexibility, safety, integrity, concurrency, \
                 endurance, localisation, reproducibility), or -- for none",
                "ESC-01: its class: \"bug\" is no class of the vocabulary (one of: race, \
                 environment, resource, parse, security-policy, distributed-protocol, \
                 performance, logic, integration, test-and-ci)",
                "ESC-01: its found by: \"laptop\" is no kind of the vocabulary (one of: static, \
                 unit, integration, golden, property, fault-injection, model, coverage, breaker, \
                 acceptance, review, flakes, oracle, fuzz, mutation, endurance, update, budget, \
                 advisory, stage-3, chance-red, later-block, audit, hardware, owner, field)",
                "ESC-01: its should find: \"hope\" is no kind of the vocabulary (one of: static, \
                 unit, integration, golden, property, fault-injection, model, coverage, breaker, \
                 acceptance, review, flakes, oracle, fuzz, mutation, endurance, update, budget, \
                 advisory, stage-3, chance-red, later-block, audit, hardware, owner, field)",
                "ESC-01: \"bad luck\" names no escape class (one of: no requirement, unverified \
                 requirement, missing partition, weak oracle, environment not modelled, flaky, \
                 gate not run), each perhaps followed by why in parentheses, \"; \" between them",
                "ESC-01: what it added names \"M9.9\", no row of the roadmap: name the row of \
                 the block that carries the remedy",
            ]
        );
        assert_eq!(
            said[4],
            [
                (
                    6,
                    "ESC-1 is given twice: an id is never given twice".to_owned()
                ),
                (7, "ESC-2: has 3 cells, the entries' header 13".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- a should-find that
    /// finds only what a kind let through, a header of other columns, no
    /// ledger. Oracle: specification.
    #[test]
    fn an_entry_names_a_kind_that_should_have_found_it_under_the_entries_header() {
        let check = |text: &str| {
            found(
                &ENTRIES_RULE,
                &[(LEDGER, text), (atomos_roadmap::PATH, ROADMAP)],
            )
        };
        assert_eq!(
            check(&ledger(&[(
                "ESC-1",
                "timing, incorrect | workload | reliability | race | field | owner | flaky | e | \
                 open: flakes by M0.1"
            )])),
            [(
                5,
                "ESC-1: \"owner\" found what a kind let through, and is no kind that should have \
                 found it: name the kind of test or check that should have"
                    .to_owned()
            )]
        );
        let other = ledger(&[]).replace("| Added |", "| Remedy |");
        assert_eq!(
            check(&other),
            [(
                3,
                format!(
                    "the entries' header is not | {} |, with its separator row",
                    ENTRIES.join(" | ")
                )
            )]
        );
        assert_eq!(
            messages(&ENTRIES_RULE, &[(atomos_roadmap::PATH, ROADMAP)]),
            [
                "the escape ledger is missing: every escaped fault is an entry of it, in the \
                 words of a fault (\u{a7}7a rule 14)"
            ]
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- clauses added and
    /// open, several remedies and rows, prose after them, a remedy that is
    /// no word, a clause without its rows. Oracle: specification.
    #[test]
    fn what_an_entry_added_is_read_as_its_typed_clauses() {
        assert_eq!(
            added("added: property, fuzz by M0.1; open: simulator by M0.2, M0.3 -- a; b -- c"),
            Ok(vec![
                Clause {
                    open: false,
                    remedies: vec![
                        Remedy::Generator(Kind::Property),
                        Remedy::Generator(Kind::Fuzz)
                    ],
                    rows: vec!["M0.1"]
                },
                Clause {
                    open: true,
                    remedies: vec![Remedy::Simulator],
                    rows: vec!["M0.2", "M0.3"]
                },
            ])
        );
        assert_eq!(
            added("open: hope by M0.1"),
            Err(Error::NoRemedy("hope".to_owned()))
        );
        assert_eq!(
            added("added: property"),
            Err(Error::NoRows("added: property".to_owned()))
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- each remedy that runs
    /// the whole product with its class, without, with an empty one; a
    /// remedy of a generator with a reach; separators inside a reach; a
    /// reach not closed. Oracle: specification (the coordinator, 2026-12-28
    /// 13:37): such a remedy is admitted only where it says the class it
    /// reaches beyond its instance.
    #[test]
    fn a_remedy_that_runs_the_whole_product_is_read_only_with_its_class() {
        for remedy in [Kind::Hardware, Kind::Endurance, Kind::Update] {
            let word = remedy.word();
            assert_eq!(
                added(&format!("open: {word} by M0.1")),
                Err(Error::NoReach(Remedy::Generator(remedy)))
            );
            assert_eq!(
                added(&format!("open: {word} () by M0.1")),
                Err(Error::NoReach(Remedy::Generator(remedy)))
            );
            assert_eq!(
                added(&format!(
                    "open: {word} (every app's start; cold, warm by turns) by M0.1"
                )),
                Ok(vec![Clause {
                    open: true,
                    remedies: vec![Remedy::Generator(remedy)],
                    rows: vec!["M0.1"]
                }])
            );
        }
        assert_eq!(
            added(
                "added: property (every sequence of keys), budget by M0.1, M0.2; open: fuzz by M0.3"
            ),
            Ok(vec![
                Clause {
                    open: false,
                    remedies: vec![
                        Remedy::Generator(Kind::Property),
                        Remedy::Generator(Kind::Budget)
                    ],
                    rows: vec!["M0.1", "M0.2"]
                },
                Clause {
                    open: true,
                    remedies: vec![Remedy::Generator(Kind::Fuzz)],
                    rows: vec!["M0.3"]
                },
            ])
        );
        assert_eq!(
            added("open: hardware (every frame by M0.1"),
            Err(Error::Unpaired(
                "open: hardware (every frame by M0.1".to_owned()
            ))
        );
        assert_eq!(
            added("open: hardware (every frame) x by M0.1"),
            Err(Error::NoRemedy("hardware (every frame) x".to_owned()))
        );
    }

    /// Verifies: REQ-CI-6125. Technique: partition -- one class, several,
    /// a reason holding the separator, a phrase of no class. Oracle:
    /// specification.
    #[test]
    fn an_entry_s_escape_classes_are_read_past_their_reasons() {
        assert_eq!(escape_classes("flaky"), Ok(vec![EscapeClass::Flaky]));
        assert_eq!(
            escape_classes("no requirement (a; b); weak oracle (c (d))"),
            Ok(vec![EscapeClass::NoRequirement, EscapeClass::WeakOracle])
        );
        assert_eq!(
            escape_classes("weak oracle; nobody looked"),
            Err(Error::NoEscapeClass("nobody looked".to_owned()))
        );
        // Parentheses that do not pair could hide a part: the whole is
        // refused.
        for unpaired in ["flaky (x; nonsense", "flaky) (x"] {
            assert_eq!(
                escape_classes(unpaired),
                Err(Error::NoEscapeClass(unpaired.to_owned()))
            );
        }
        assert!(is_id("ESC-10"));
        for id in ["ESC-", "ESC-0", "ESC-01", "ESC-1a", "esc-1", "ESC1"] {
            assert!(!is_id(id), "{id}");
        }
    }

    /// Verifies: REQ-CI-6124. Technique: partition -- a row that reads, one
    /// that does not, a ledger without entries. Oracle: specification.
    #[test]
    fn the_reader_gives_each_entry_s_classification_by_its_id() {
        let text = ledger(&[
            (
                "ESC-3",
                "interface, missing | hardware-configuration | reliability | environment | \
                 hardware | acceptance | environment not modelled | e | added: simulator by M0.1",
            ),
            (
                "ESC-4",
                "interface | workload | -- | race | owner | unit | flaky | e | open: flakes by M0.1",
            ),
        ]);
        let read = escapes(&text);
        assert_eq!(read.len(), 2);
        assert_eq!(
            read["ESC-3"],
            Some(Classification {
                typed: Typed {
                    fault_type: FaultType::Interface,
                    qualifier: Qualifier::Missing,
                },
                trigger: Trigger::HardwareConfiguration,
                impact: Some(Impact::Reliability),
                class: FaultClass::Environment,
                found_by: Kind::Hardware,
                should_find: Kind::Acceptance,
            })
        );
        assert_eq!(read["ESC-4"], None);
        assert!(escapes("# no entries\n").is_empty());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6125. Technique: property. Oracle: relation.
        /// Any entry written in the vocabulary's words is read back as the
        /// classification it writes, and the rule passes it exactly where
        /// its finder acts later than the kind that should have, its impact
        /// is as due, and a remedy that runs the whole product says the
        /// class it reaches.
        #[test]
        fn any_entry_in_the_words_reads_back_and_is_judged_by_its_places(
            typed in proptest::sample::select(FaultType::ALL),
            qualifier in proptest::sample::select(Qualifier::ALL),
            trigger in proptest::sample::select(Trigger::ALL),
            impact in proptest::option::of(proptest::sample::select(Impact::ALL)),
            class in proptest::sample::select(FaultClass::ALL),
            found_by in proptest::sample::select(Kind::ALL),
            should_find in proptest::sample::select(Kind::ALL),
            remedy in proptest::sample::select(Remedy::ALL),
            reached in any::<bool>(),
        ) {
            let remedy_written = if reached {
                format!("{} (every part of the class)", remedy.word())
            } else {
                remedy.word().to_owned()
            };
            let cells = format!(
                "{}, {} | {} | {} | {} | {} | {} | missing partition | e | added: {} by M0.2",
                typed.word(),
                qualifier.word(),
                trigger.word(),
                impact.map_or("--", Impact::word),
                class.word(),
                found_by.word(),
                should_find.word(),
                remedy_written,
            );
            let text = ledger(&[("ESC-7", &cells)]);
            let classification = Classification {
                typed: Typed { fault_type: typed, qualifier },
                trigger,
                impact,
                class,
                found_by,
                should_find,
            };
            prop_assert_eq!(escapes(&text).get("ESC-7").copied(), Some(Some(classification)));
            let said = found(&ENTRIES_RULE, &[(LEDGER, &text), (atomos_roadmap::PATH, ROADMAP)]);
            prop_assert_eq!(
                said.is_empty(),
                should_find.may_be_expected()
                    && classification.is_escape()
                    && classification.impact_is_due()
                    && (reached || !remedy.needs_reach()),
                "{:?}",
                said
            );
        }
    }
}
