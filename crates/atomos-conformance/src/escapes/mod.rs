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
//! **What an entry states of the incident** (ISO/IEC/IEEE 29119-3:2021
//! section 8.11; the review norms-r15, finding 3): its level -- the
//! integrity level (CONTRIBUTING §7a rule 10) of the requirements the
//! defect violated, the highest of them as the book levels it, or, where no
//! requirement asked for the behaviour and the entry says so, the level the
//! table of levels gives the path of the code mended -- the depth the
//! requirement demanded, standing in for 29119-3's severity; where it was
//! seen, a commit named or why none was recorded, and what mended it, a
//! commit or a roadmap row, or the rows that carry a mend none has landed
//! of; and among what it added its regression's red, once (the review
//! assurance-r12, finding 3): the instance's tests and the commit they were
//! red on, the mend's parent; the tests and that parent, not run on it yet,
//! why, and the rows that carry the run -- QEMU tests alone, and only of a
//! fault found before 2027-01-01, whose entries the backfill wrote (the
//! coordinator's ruling of 2026-12-31, ruling 1 on ledgerbackfill); that no
//! test shows it yet -- the mend added none that fails for the escape's
//! reason, or added but does not build on the parent -- why, and the rows
//! that carry one, again only of a fault found before 2027-01-01 (the
//! coordinator's ruling of 2026-12-31, ruling 2 on ledgerbackfill); or that
//! a lane cannot run it, and why. A mend is landed only by a commit or a
//! row done.
//!
//! **An environment not modelled names its difference**: the ledger's table
//! of the test environments' known differences (29119-2:2021 section
//! 8.3.4.2 c) gives each difference between where atomos is tested and
//! where it runs an id `TE-<n>`, once, and what covers it; an entry whose
//! escape classes say the environment was not modelled names, in that
//! class's parentheses, the rows of the differences it fell through.
//!
//! [`escapes`] is the ledger's one reader: the commit stage reads through
//! it the row a fix names in its `Escape` trailer.

use std::collections::{BTreeMap, BTreeSet};

use crate::faults::{
    Classification, EscapeClass, FaultClass, Impact, Kind, Place, Qualifier, Remedy, Trigger,
    Typed, Word, read,
};
use crate::specification::{self, Row, Table, Vocabulary};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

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

/// What the rule of the entries reads: the ledger, the roadmap of the
/// remedies' rows, and the book whose requirements and table of levels an
/// entry's level names.
const ENTRIES_PLACES: &[&str] = &[
    LEDGER,
    atomos_roadmap::PATH,
    specification::DIRECTORY,
    specification::rulebook::BOOK,
];

/// The header of the entries' table.
pub const ENTRIES: [&str; 15] = [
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
    "Level",
    "Seen in",
    "Escape class",
    "Would have caught it",
    "Added",
];

/// The header of the table of the test environments' known differences:
/// each between where atomos is tested and where it runs.
pub const DIFFERENCES: [&str; 6] = [
    "Difference",
    "What differs",
    "Tested on",
    "Runs on",
    "What it can hide",
    "Covered by",
];

/// The prefix of a difference's id.
const DIFFERENCE: &str = "TE-";

/// What a level says where no requirement asked for the behaviour, before
/// the path of the code mended.
const NO_REQUIREMENT: &str = "no requirement, ";

/// What a seen-in says, after where it was seen, before what mended it.
const MENDED: &str = "mended by ";

/// What a seen-in says, after where it was seen, before the rows that
/// carry a mend none has landed of.
const UNMENDED: &str = "not mended yet, by ";

/// What a seen-in says where no commit was recorded, before why.
const NOT_RECORDED: &str = "not recorded ";

/// The clause of what an entry added that says its regression's red.
const RED: &str = "red: ";

/// What a red says where no lane can run the instance's test, before why.
const NOT_RUNNABLE: &str = "not runnable by a lane ";

/// What a red says where no test of the instance shows it yet, before why
/// and the rows that carry one.
const NO_TEST: &str = "no test ";

/// What a red says after its tests where they are not run on the mend's
/// parent yet, before that commit, why and the rows that carry the run.
const NOT_RUN: &str = " not run on ";

/// The first day of the faults whose red is never left not run, nor said
/// of no test: the backfill wrote the entries before it.
const BACKFILL_ENDS: &str = "2027-01-01";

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

/// What mended each of the ledger's entries, by id, as its seen-in says
/// after `; mended by `: commits and roadmap rows, as written; nothing for
/// an entry not mended yet, nor for one whose seen-in does not read, which
/// the rule says.
#[must_use]
pub fn mended(text: &str) -> BTreeMap<String, Vec<String>> {
    entries_table(&specification::tables(text)).map_or_default(|table| {
        table
            .rows
            .iter()
            .filter_map(|row| {
                let id = row.cells.first()?.text;
                let read = seen(cell(row, "Seen in")).ok()?;
                let mends = read.landed.then_some(read.mended)?;
                Some((
                    id.to_owned(),
                    mends.into_iter().map(str::to_owned).collect(),
                ))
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
    /// A level that is no level of rule 10 followed by what it rests on.
    #[error(
        "\"{0}\" is no level: write \"<critical, major or minor>: <the requirements the defect \
         violated>\", or, where none asked for the behaviour, \"<level>: no requirement, <the \
         path of the code mended>\""
    )]
    NoLevel(String),
    /// A seen-in that names no commit, or says no mend.
    #[error(
        "\"{0}\" is no seen-in: write \"<what it was seen in, a commit named>; mended by \
         <commits or roadmap rows>\" or \"...; not mended yet, by <rows>\", and \"not recorded \
         (<why>)\" where no commit was kept"
    )]
    NoSeen(String),
    /// A red that is none of the four forms.
    #[error(
        "\"{0}\" is no red: write \"red: `<test>`, ... on <the commit it was red on>\", \"red: \
         `<test>`, ... not run on <the mend's parent> (<why>) by <rows>\", \"red: no test \
         (<why>) by <rows>\" or \"red: not runnable by a lane (<why>)\""
    )]
    NoRed(String),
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
    Ok(escape_parts(text)?
        .into_iter()
        .map(|(class, _)| class)
        .collect())
}

/// The escape classes `text` names, as [`escape_classes`] reads them, each
/// with the part that names it, its why among it.
fn escape_parts(text: &str) -> Result<Vec<(EscapeClass, &str)>, Error> {
    outside(text, ";")
        .ok_or_else(|| Error::NoEscapeClass(text.to_owned()))?
        .into_iter()
        .map(|part| {
            let part = part.trim();
            let named = part.split_once(" (").map_or(part, |(named, _)| named);
            EscapeClass::from_word(named)
                .map(|class| (class, part))
                .ok_or_else(|| Error::NoEscapeClass(part.to_owned()))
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

/// What an entry says of its regression's red: the instance's test red on
/// the mend's parent, after rustc's rule that a fix's regression test fail
/// before it and pass after.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Red<'t> {
    /// The tests that fail for the escape's reason, by their names, and the
    /// commit they were red on.
    Shown {
        /// The tests.
        tests: Vec<&'t str>,
        /// The commit they were red on, the mend's parent.
        commit: &'t str,
    },
    /// The tests, by their names, not run on the mend's parent yet: that
    /// commit, why, and the rows that carry the run.
    NotRun {
        /// The tests.
        tests: Vec<&'t str>,
        /// The commit to run them on, the mend's parent.
        commit: &'t str,
        /// The rows that carry the run.
        rows: Vec<&'t str>,
    },
    /// No test of the instance shows its red yet: the rows that carry one.
    NoTest(Vec<&'t str>),
    /// No lane can run it: a claim of the test laptop, which QA alone runs.
    NotRunnable,
}

/// What an entry added, typed: its clauses of remedies, and what it says of
/// its regression's red.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Added<'t> {
    /// Its clauses of remedies, added and open.
    clauses: Vec<Clause<'t>>,
    /// What it says of its regression's red: once, where it is whole.
    reds: Vec<Red<'t>>,
}

/// What an entry added, typed: each clause, or why one does not read. A
/// remedy may be followed by the class it reaches in parentheses, `<remedy>
/// (<reach>)`, and one that runs the whole product must be
/// ([`Remedy::needs_reach`]); a clause `red: ` says its regression's red
/// ([`red`]); the separators inside parentheses separate nothing.
fn added(text: &str) -> Result<Added<'_>, Error> {
    let head = text.split_once(PROSE).map_or(text, |(head, _)| head);
    let mut read = Added {
        clauses: Vec::new(),
        reds: Vec::new(),
    };
    for clause in outside(head, "; ").ok_or_else(|| Error::Unpaired(head.to_owned()))? {
        if let Some(rest) = clause.strip_prefix(RED) {
            read.reds.push(red(rest)?);
            continue;
        }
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
        read.clauses.push(Clause {
            open,
            remedies,
            rows: rows.split(", ").collect(),
        });
    }
    Ok(read)
}

/// The red `text` says after `red: `: `` `<test>`, ... on <commit> ``;
/// `` `<test>`, ... not run on <commit> (<why>) by <rows> ``; `no test
/// (<why>) by <rows>`; or `not runnable by a lane (<why>)`.
fn red(text: &str) -> Result<Red<'_>, Error> {
    let refused = || Error::NoRed(text.to_owned());
    if let Some(why) = text.strip_prefix(NOT_RUNNABLE) {
        return parenthesised(why)
            .then_some(Red::NotRunnable)
            .ok_or_else(refused);
    }
    if let Some(rest) = text.strip_prefix(NO_TEST) {
        let parts = outside(rest, " by ").ok_or_else(refused)?;
        let [why, rows] = parts.as_slice() else {
            return Err(refused());
        };
        return (parenthesised(why) && !rows.is_empty())
            .then(|| Red::NoTest(rows.split(", ").collect()))
            .ok_or_else(refused);
    }
    let (tests, rest) = named(text).ok_or_else(refused)?;
    if let Some(commit) = rest.strip_prefix(" on ") {
        return is_commit(commit)
            .then_some(Red::Shown { tests, commit })
            .ok_or_else(refused);
    }
    let parts = rest
        .strip_prefix(NOT_RUN)
        .and_then(|rest| outside(rest, " by "))
        .ok_or_else(refused)?;
    let [run, rows] = parts.as_slice() else {
        return Err(refused());
    };
    let (commit, why) = run.split_once(' ').ok_or_else(refused)?;
    (is_commit(commit) && parenthesised(why) && !rows.is_empty())
        .then(|| Red::NotRun {
            tests,
            commit,
            rows: rows.split(", ").collect(),
        })
        .ok_or_else(refused)
}

/// The tests `text` names first, `` `<test>` ``, `, ` between them, and
/// what follows them; none where it names none, or one empty. A why after
/// them may quote names of its own.
fn named(text: &str) -> Option<(Vec<&str>, &str)> {
    let mut tests = Vec::new();
    let mut rest = text;
    loop {
        let (name, after) = rest.strip_prefix('`')?.split_once('`')?;
        if name.is_empty() {
            return None;
        }
        tests.push(name);
        match after.strip_prefix(", ") {
            Some(next) if next.starts_with('`') => rest = next,
            _ => return Some((tests, after)),
        }
    }
}

/// Whether `text` is a why in one pair of parentheses, `(<why>)`: not
/// empty, every parenthesis inside it paired, none closing the pair before
/// its end.
fn parenthesised(text: &str) -> bool {
    let Some(inner) = text
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return false;
    };
    let mut depth = 0_usize;
    for character in inner.chars() {
        match character {
            '(' => depth += 1,
            ')' => match depth.checked_sub(1) {
                Some(less) => depth = less,
                None => return false,
            },
            _ => {}
        }
    }
    depth == 0 && !inner.trim().is_empty()
}

/// Whether `word` is a commit's name: ten to forty hexadecimal digits,
/// small letters. Its form alone: the rules read the files the index
/// holds and no Git object, so that the commit exists is the reviewer's
/// to see.
fn is_commit(word: &str) -> bool {
    (10..=40).contains(&word.len())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The commits `text` names: each of its words, its punctuation taken off,
/// that [`is_commit`].
fn commits_in(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| is_commit(word))
}

/// Where an entry's escape was seen, and what mended it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen<'t> {
    /// The commits, pins or images it was seen in, as written.
    place: &'t str,
    /// Whether a mend has landed: what follows is what mended it, commits
    /// or rows; else the rows that carry the mend.
    landed: bool,
    /// The commits or roadmap rows that mended it, or carry its mend.
    mended: Vec<&'t str>,
}

/// Where `text` says an escape was seen -- a commit named among it, or
/// `not recorded (<why>)` -- and, after `; `, `mended by ` its mends,
/// commits or rows, or `not mended yet, by ` the rows that carry one, `, `
/// between them; the separators inside parentheses separate nothing.
fn seen(text: &str) -> Result<Seen<'_>, Error> {
    let refused = || Error::NoSeen(text.to_owned());
    let parts = outside(text, "; ").ok_or_else(refused)?;
    let last = *parts.last().ok_or_else(refused)?;
    let place = text
        .strip_suffix(last)
        .and_then(|place| place.strip_suffix("; "))
        .ok_or_else(refused)?;
    let recorded = place
        .strip_prefix(NOT_RECORDED)
        .map_or_else(|| commits_in(place).next().is_some(), parenthesised);
    let (landed, mended) = match (last.strip_prefix(MENDED), last.strip_prefix(UNMENDED)) {
        (Some(mended), _) => (true, mended),
        (None, Some(rows)) => (false, rows),
        (None, None) => return Err(refused()),
    };
    let mended: Vec<&str> = mended.split(", ").collect();
    (recorded && mended.iter().all(|mend| !mend.is_empty()))
        .then_some(Seen {
            place,
            landed,
            mended,
        })
        .ok_or_else(refused)
}

/// What an entry's level rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Basis<'t> {
    /// The requirements the defect violated, by their ids.
    Requirements(Vec<&'t str>),
    /// No requirement asked for the behaviour: the path of the code mended.
    Path(&'t str),
}

/// The level `text` says and what it rests on: `<level>: <requirements>`,
/// `, ` between them, or `<level>: no requirement, <path>`.
fn graded(text: &str) -> Result<(&str, Basis<'_>), Error> {
    let refused = || Error::NoLevel(text.to_owned());
    let (level, rest) = text.split_once(": ").ok_or_else(refused)?;
    if !specification::pages::LEVELS.contains(&level) {
        return Err(refused());
    }
    if let Some(path) = rest.strip_prefix(NO_REQUIREMENT) {
        let path = path.trim();
        return (!path.is_empty() && !path.contains(' '))
            .then_some((level, Basis::Path(path)))
            .ok_or_else(refused);
    }
    let ids: Vec<&str> = rest.split(", ").collect();
    ids.iter()
        .all(|id| specification::is_id(id))
        .then_some((level, Basis::Requirements(ids)))
        .ok_or_else(refused)
}

/// The level the table of levels gives `path`: the level of its longest
/// row's path that holds it -- the file itself, or a directory, ending in
/// `/`, it lies under; none where no row holds it.
fn level_of_path<'t>(levels: &[(&'t str, &'t str)], path: &str) -> Option<&'t str> {
    levels
        .iter()
        .filter(|(row, _)| *row == path || (row.ends_with('/') && path.starts_with(row)))
        .max_by_key(|(row, _)| row.len())
        .map(|(_, level)| *level)
}

/// The ids of the test environments' differences `text` names: each word
/// `TE-<n>`.
fn differences_in(text: &str) -> Vec<&str> {
    text.split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .filter(|word| is_difference(word))
        .collect()
}

/// Whether `text` is a difference's id: `TE-` and a number, no leading
/// nought.
fn is_difference(text: &str) -> bool {
    text.strip_prefix(DIFFERENCE).is_some_and(|number| {
        !number.is_empty()
            && !number.starts_with('0')
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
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

/// What the rule of the entries reads beside the ledger's entries.
struct Read<'t> {
    /// The roadmap's rows.
    rows: Rows<'t>,
    /// The book's requirements, each id with its level.
    requirements: BTreeMap<String, String>,
    /// The table of levels: each row's path and its level.
    levels: Vec<(&'t str, &'t str)>,
    /// The ids of the ledger's test environments' differences; none where
    /// it has no such table.
    differences: Option<BTreeSet<&'t str>>,
}

/// The ledger's table of the test environments' differences, by its first
/// column.
fn differences_table<'a, 't>(tables: &'a [Table<'t>]) -> Option<&'a Table<'t>> {
    tables.iter().find(|table| {
        table
            .header
            .cells
            .first()
            .is_some_and(|cell| cell.text == DIFFERENCES[0])
    })
}

/// Every finding of the ledger's table of the test environments'
/// differences -- its header, each id given once as `TE-<n>`, what covers
/// it said -- and the ids it gives, where it is there.
fn differences<'t>(tables: &[Table<'t>], findings: &mut Vec<Finding>) -> Option<BTreeSet<&'t str>> {
    let table = differences_table(tables)?;
    if !table.is(&DIFFERENCES) {
        findings.push(finding(
            ENTRIES_ID,
            table.header.line,
            1,
            format!(
                "the test environments' differences' header is not | {} |, with its separator \
                 row",
                DIFFERENCES.join(" | ")
            ),
        ));
        return Some(BTreeSet::new());
    }
    let mut ids = BTreeSet::new();
    for row in &table.rows {
        let id = row.cells.first().map_or("", |cell| cell.text);
        let message = if row.cells.len() != DIFFERENCES.len() {
            format!(
                "{id}: has {} cells, the differences' header {}",
                row.cells.len(),
                DIFFERENCES.len()
            )
        } else if !is_difference(id) {
            format!(
                "\"{id}\" is no difference's id: {DIFFERENCE} and a number, without a leading \
                 nought"
            )
        } else if !ids.insert(id) {
            format!("{id} is given twice: a difference's id is never given twice")
        } else if row.cells.last().is_some_and(|cell| cell.text.is_empty()) {
            format!(
                "{id}: says nothing of what covers it: name the claim or test on hardware, or \
                 `uncovered`"
            )
        } else {
            continue;
        };
        findings.push(finding(ENTRIES_ID, row.line, 1, message));
    }
    Some(ids)
}

/// Every finding of the ledger's entries; `read` what the rule reads beside
/// them.
fn entries(tables: &[Table<'_>], read: &Read<'_>, findings: &mut Vec<Finding>) {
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
        entry(row, id, read, findings);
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
    day_of(found)?.get(..7)
}

/// The day an entry's `found` begins with, `YYYY-MM-DD`; none where it
/// begins otherwise.
fn day_of(found: &str) -> Option<&str> {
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
        .then_some(day)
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
fn entry(row: &Row<'_>, id: &str, read: &Read<'_>, findings: &mut Vec<Finding>) {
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
    // The cells in the order of their columns: the level, where it was
    // seen, the escape classes, what it added.
    let parts = escape_parts(cell(row, "Escape class"));
    level_of(row, id, parts.as_deref().ok(), read, findings);
    seen_of(row, id, read, findings);
    match &parts {
        Ok(parts) => environments_of(row, id, parts, read, findings),
        Err(error) => findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Escape class"),
            format!("{id}: {}", atomos_error::said(error)),
        )),
    }
    added_of(row, id, &read.rows, findings);
    if let Some(day) = day_of(cell(row, "Found")).filter(|day| *day >= BACKFILL_ENDS)
        && let Ok(Added { reds, .. }) = added(cell(row, "Added"))
    {
        for said in reds.iter().filter_map(|red| match red {
            Red::NotRun { .. } => Some("not run"),
            Red::NoTest(_) => Some("of no test"),
            Red::Shown { .. } | Red::NotRunnable => None,
        }) {
            findings.push(finding(
                ENTRIES_ID,
                row.line,
                column_of(row, "Added"),
                format!(
                    "{id}: found on {day}, from {BACKFILL_ENDS} on, and its regression's red \
                     {said}: write the test against what its parent has, run it there and \
                     write \"red: `<test>` on <the mend's parent>\""
                ),
            ));
        }
    }
}

/// Every finding of the differences the entry `row`, of `id`, names where
/// its escape classes `parts` say the environment was not modelled: one or
/// more, each a row of the ledger's table of them.
fn environments_of(
    row: &Row<'_>,
    id: &str,
    parts: &[(EscapeClass, &str)],
    read: &Read<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut say = |message: String| {
        findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Escape class"),
            message,
        ));
    };
    for (_, part) in parts
        .iter()
        .filter(|(class, _)| *class == EscapeClass::EnvironmentNotModelled)
    {
        let Some(known) = &read.differences else {
            say(format!(
                "{id}: its environment not modelled needs the ledger's table of the test \
                 environments' differences, whose header is | {} |",
                DIFFERENCES.join(" | ")
            ));
            continue;
        };
        let named = differences_in(part);
        if named.is_empty() {
            say(format!(
                "{id}: its environment not modelled names no difference: name in its \
                 parentheses the {DIFFERENCE}<n> of each difference of the test environments it \
                 fell through"
            ));
        }
        for unknown in named.iter().filter(|named| !known.contains(*named)) {
            say(format!(
                "{id}: its environment not modelled names {unknown}, no row of the test \
                 environments' differences"
            ));
        }
    }
}

/// Every finding of the entry `row`'s level, of `id`: a level of rule 10,
/// the highest the book gives the requirements it names, each one of the
/// book's; or, where its escape classes `parts` say no requirement, the
/// level the table of levels gives the path it names, and only then --
/// which is not judged where the escape classes do not read.
fn level_of(
    row: &Row<'_>,
    id: &str,
    parts: Option<&[(EscapeClass, &str)]>,
    read: &Read<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut say = |message: String| {
        findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Level"),
            message,
        ));
    };
    let unasked = parts.map(|parts| {
        parts
            .iter()
            .any(|(class, _)| *class == EscapeClass::NoRequirement)
    });
    match graded(cell(row, "Level")) {
        Err(error) => say(format!("{id}: its level: {}", atomos_error::said(&error))),
        Ok((_, Basis::Requirements(_))) if unasked == Some(true) => say(format!(
            "{id}: its escape classes say no requirement, and its level names requirements: \
             write \"<level>: {NO_REQUIREMENT}<the path of the code mended>\""
        )),
        Ok((_, Basis::Path(path))) if unasked == Some(false) => say(format!(
            "{id}: its level rests on the path {path}, and its escape classes do not say no \
             requirement: name the requirements the defect violated"
        )),
        Ok((level, Basis::Requirements(ids))) => {
            let mut highest: Option<(&str, &str)> = None;
            for named in ids {
                match read.requirements.get(named) {
                    None => say(format!(
                        "{id}: its level names {named}, no requirement of the book"
                    )),
                    Some(its) => {
                        if highest.is_none_or(|(_, top)| {
                            specification::levels::rank(its) > specification::levels::rank(top)
                        }) {
                            highest = Some((named, its.as_str()));
                        }
                    }
                }
            }
            if let Some((named, its)) = highest.filter(|(_, its)| *its != level) {
                say(format!(
                    "{id}: its level is {level}, and the book levels {named}, the highest of the \
                     requirements it names, {its}: an escape's level is its requirement's"
                ));
            }
        }
        Ok((level, Basis::Path(path))) => match level_of_path(&read.levels, path) {
            None => say(format!(
                "{id}: its level rests on {path}, which no row of the table of levels holds"
            )),
            Some(its) if its != level => say(format!(
                "{id}: its level is {level}, and the table of levels gives {path} {its}"
            )),
            Some(_) => {}
        },
    }
}

/// Every finding of where the entry `row`, of `id`, says it was seen and
/// what mended it: the form; each mend a commit or a row of the roadmap;
/// and where none has landed, each row that carries it one of the
/// roadmap's, not done.
fn seen_of(row: &Row<'_>, id: &str, read: &Read<'_>, findings: &mut Vec<Finding>) {
    let mut say = |message: String| {
        findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Seen in"),
            message,
        ));
    };
    match seen(cell(row, "Seen in")) {
        Err(error) => say(format!(
            "{id}: where it was seen: {}",
            atomos_error::said(&error)
        )),
        Ok(Seen {
            landed: true,
            mended,
            ..
        }) => {
            for mend in mended.iter().filter(|mend| !is_commit(mend)) {
                match read.rows.get(mend) {
                    None => say(format!(
                        "{id}: mended by \"{mend}\", neither a commit nor a row of the roadmap"
                    )),
                    Some(Some(DONE)) => {}
                    Some(_) => say(format!(
                        "{id}: mended by {mend}, a row not done: write \"not mended yet, by \
                         {mend}\", or name what mended it"
                    )),
                }
            }
        }
        Ok(Seen {
            landed: false,
            mended,
            ..
        }) => {
            for row in mended {
                match read.rows.get(row) {
                    None => say(format!(
                        "{id}: not mended yet, by \"{row}\", no row of the roadmap: name the row \
                         that carries its mend"
                    )),
                    Some(Some(DONE)) => say(format!(
                        "{id}: not mended yet, by {row}, a row done: name what mended it, or the \
                         row that carries its mend still"
                    )),
                    Some(_) => {}
                }
            }
        }
    }
}

/// Every finding of what the entry `row`, of `id`, added: its clauses as
/// they read, each row they name one of the roadmap's `rows`, an open one
/// not done.
fn added_of(row: &Row<'_>, id: &str, rows: &Rows<'_>, findings: &mut Vec<Finding>) {
    let mut say = |message: String| {
        findings.push(finding(
            ENTRIES_ID,
            row.line,
            column_of(row, "Added"),
            message,
        ));
    };
    let Added { clauses, reds } = match added(cell(row, "Added")) {
        Ok(read) => read,
        Err(error) => {
            say(format!(
                "{id}: what it added: {}",
                atomos_error::said(&error)
            ));
            return;
        }
    };
    if clauses.is_empty() {
        say(format!(
            "{id}: what it added names no remedy: write \"added: <remedies> by <rows>\" or \
             \"open: <remedies> by <rows>\""
        ));
    }
    match reds.len() {
        0 => say(format!(
            "{id}: what it added says nothing of its regression's red: write \"red: `<test>` on \
             <the mend's parent>\", \"red: `<test>` not run on <the mend's parent> (<why>) by \
             <rows>\", \"red: no test (<why>) by <rows>\" or \"red: not runnable by a lane \
             (<why>)\""
        )),
        1 => {}
        said => say(format!(
            "{id}: what it added says its regression's red {said} times: once, every test in it"
        )),
    }
    let unshown: Vec<&str> = reds
        .iter()
        .flat_map(|red| match red {
            Red::NotRun { rows, .. } | Red::NoTest(rows) => rows.clone(),
            Red::Shown { .. } | Red::NotRunnable => Vec::new(),
        })
        .collect();
    let open = clauses
        .iter()
        .filter(|clause| clause.open)
        .flat_map(|clause| clause.rows.iter().copied());
    for named in open.filter(|named| rows.get(named) == Some(&Some(DONE))) {
        say(format!(
            "{id}: what it added is open by {named}, a row done: write what landed as \
             \"added:\", or name the row that carries what is still open"
        ));
    }
    for named in unshown
        .iter()
        .filter(|named| rows.get(*named) == Some(&Some(DONE)))
    {
        say(format!(
            "{id}: its regression's red is carried by {named}, a row done: write the red it \
             showed, \"on\" its commit, or name the row that carries it still"
        ));
    }
    for named in clauses
        .iter()
        .flat_map(|clause| clause.rows.iter().copied())
        .chain(unshown.iter().copied())
        .filter(|named| !rows.contains_key(named))
    {
        say(format!(
            "{id}: what it added names \"{named}\", no row of the roadmap: name the row of the \
             block that carries the remedy"
        ));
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
    let readme = specification::text(tree, specification::README).unwrap_or_default();
    let readme_tables = specification::tables(&readme);
    let levels = readme_tables
        .iter()
        .find(|table| table.is(&specification::levels::HEADER))
        .map_or_else(Vec::new, |table| {
            table
                .rows
                .iter()
                .filter_map(|row| Some((row.cells.first()?.text, row.cells.get(1)?.text)))
                .collect()
        });
    let requirements = specification::requirements(tree)
        .into_iter()
        .map(|requirement| (requirement.id, requirement.level))
        .collect();
    let tables = specification::tables(&text);
    let mut findings = Vec::new();
    let differences = differences(&tables, &mut findings);
    let read = Read {
        rows,
        requirements,
        levels,
        differences,
    };
    entries(&tables, &read, &mut findings);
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
    statement: "the escape ledger lists the words of a fault as atomos_conformance::faults has \
            them, and the impacts are rule 13's keys",
    verifies: &[],
    // Positive (decision 0279): the ledger's tables of the words are the
    // code's list, matched to it word for word.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: WORDS_PLACES,
    reads: Reads::Text,
    check: check_words,
    breakers: Cases::of(&[
        Breaker {
            name: "a ledger without its tables of the words",
            files: &[(LEDGER, "# The escape ledger\n"), (CONTRIBUTING, RULE_13)],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the types, whose header begins \"Type\": list each word of atomos_conformance::faults, in its order: function, assignment, interface,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the qualifiers, whose header begins \"Qualifier\": list each word of atomos_conformance::faults, in its order: missing, incorrect",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the triggers, whose header begins \"Trigger\": list each word of atomos_conformance::faults, in its order: design-conformance,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the classs, whose header begins \"Class\": list each word of atomos_conformance::faults, in its order: race, environment, resource,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the places, whose header begins \"Place\": list each word of atomos_conformance::faults, in its order: block, develop, hardware,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the kinds, whose header begins \"Kind\": list each word of atomos_conformance::faults, in its order: static, unit, integration,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the remedys, whose header begins \"Remedy\": list each word of atomos_conformance::faults, in its order: property, fault-injection,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the escape classs, whose header begins \"Escape class\": list each word of atomos_conformance::faults, in its order: no requirement,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the escapes by month, whose header is | Month | Escapes | no requirement | unverified requirement | missing partition | weak oracle",
                },
            ]),
        },
        Breaker {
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
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the types, whose header begins \"Type\": list each word of atomos_conformance::faults, in its order: function, assignment, interface,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the qualifiers, whose header begins \"Qualifier\": list each word of atomos_conformance::faults, in its order: missing, incorrect",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the triggers, whose header begins \"Trigger\": list each word of atomos_conformance::faults, in its order: design-conformance,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the classs, whose header begins \"Class\": list each word of atomos_conformance::faults, in its order: race, environment, resource,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the places, whose header begins \"Place\": list each word of atomos_conformance::faults, in its order: block, develop, hardware,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 1,
                    says: "the table of the kinds lists smoke, and atomos_conformance::faults static, unit, integration, golden, property, fault-injection, model, coverage, breaker,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the remedys, whose header begins \"Remedy\": list each word of atomos_conformance::faults, in its order: property, fault-injection,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the escape classs, whose header begins \"Escape class\": list each word of atomos_conformance::faults, in its order: no requirement,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the escapes by month, whose header is | Month | Escapes | no requirement | unverified requirement | missing partition | weak oracle",
                },
            ]),
        },
        Breaker {
            name: "rule 13 with a key the impacts lack",
            files: &[
                (LEDGER, WORDS),
                (
                    CONTRIBUTING,
                    "| Key | Quality |\n| --- | --- |\n| `functional` | a |\n| `beauty` | b |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 1,
                says: "rule 13's keys are functional, beauty, and the impacts of atomos_conformance::faults functional, performance.time-behaviour, performance.capacity,",
            }]),
        },
        Breaker {
            name: "no ledger",
            files: &[(CONTRIBUTING, RULE_13)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/escapes.md",
                line: 0,
                says: "the escape ledger is missing: every escaped fault is an entry of it, in the words of a fault (\u{a7}7a rule 14)",
            }]),
        },
        Breaker {
            name: "a table of the escapes by month without a class's column",
            files: &[
                (
                    LEDGER,
                    "| Month | Escapes | flaky |\n| --- | --- | --- |\n| 2026-12 | 1 | 1 |\n",
                ),
                (CONTRIBUTING, RULE_13),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the types, whose header begins \"Type\": list each word of atomos_conformance::faults, in its order: function, assignment, interface,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the qualifiers, whose header begins \"Qualifier\": list each word of atomos_conformance::faults, in its order: missing, incorrect",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the triggers, whose header begins \"Trigger\": list each word of atomos_conformance::faults, in its order: design-conformance,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the classs, whose header begins \"Class\": list each word of atomos_conformance::faults, in its order: race, environment, resource,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the places, whose header begins \"Place\": list each word of atomos_conformance::faults, in its order: block, develop, hardware,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the kinds, whose header begins \"Kind\": list each word of atomos_conformance::faults, in its order: static, unit, integration,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the remedys, whose header begins \"Remedy\": list each word of atomos_conformance::faults, in its order: property, fault-injection,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of the escape classs, whose header begins \"Escape class\": list each word of atomos_conformance::faults, in its order: no requirement,",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 1,
                    says: "the escapes by month's header is not | Month | Escapes | no requirement | unverified requirement | missing partition | weak oracle | environment not modelled |",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the code's words, and rule 13's keys",
        files: &[(LEDGER, WORDS), (CONTRIBUTING, RULE_13)],
        links: &[],
    }]),
};

/// A roadmap of the cases, its rows M0.1 and M0.2 under way and M0.3 done.
const ROADMAP: &str = "| Id | Item | Days | Done | Source |\n| --- | --- | --- | --- | --- |\n\
| M0.1 | a | 1 | 0 | a |\n| M0.2 | b | 1 | 0 | b |\n| M0.3 | c | 1 | 100 | c |\n";

/// A page of the book of the cases.
const BOOK_PAGE: &str = "docs/specification/ci.md";

/// The requirements of the cases' page: REQ-CI-1 critical, REQ-CI-2 major.
const PAGE: &str = "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| REQ-CI-1 | a | b | in force | functional | critical | test |\n\
| REQ-CI-2 | a | b | in force | functional | major | test |\n";

/// The table of levels of the cases: the crate `crates/a/` major, its
/// module `b.rs` critical.
const LEVELS: &str = "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
| crates/a/ | major | b | c |\n| crates/a/src/b.rs | critical | REQ-CI-1 | c |\n";

/// The rule of the entries.
pub(crate) const ENTRIES_RULE: Rule = Rule {
    id: ENTRIES_ID,
    statement: "each entry of the escape ledger is an escape in the words of a fault, given once, \
            its level its requirement's, where it was seen and what mended it said, what it \
            added a remedy of the class by the rows that carry it and its regression's red, \
            and an environment not modelled a difference of the test environments' table",
    verifies: &[],
    // Positive (decision 0279): each entry states its classification in
    // the vocabulary, the order of the places makes it an escape, its
    // level is the book's, and its remedy is typed by a remedy's word and
    // a row that exists.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: ENTRIES_PLACES,
    reads: Reads::Text,
    check: check_entries,
    breakers: Cases::of(&[
        Breaker {
            name: "an entry whose remedy is the instance's test alone",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | missing partition (d) | e | added:",
                        " unit by M0.1; red: `a_test` on 0123456789ab |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/escapes.md",
                line: 5,
                says: "ESC-1: what it added: \"unit\" names a test of the instance, no remedy of its class (\u{a7}7a rule 8): name the generator or construction that reaches every fault of",
            }]),
        },
        Breaker {
            name: "an entry whose remedy is prose alone",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky | e | the test that failed,",
                        " marked |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/escapes.md",
                line: 5,
                says: "ESC-1: what it added: \"the test that failed, marked\" is no clause of what it added: write \"added: <remedies> by <rows>\" or \"open: <remedies> by <rows>\", what",
            }]),
        },
        Breaker {
            name: "an entry found where it should be, no escape",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | algorithm, incorrect | simple-path |",
                        " functional | logic | unit | unit | critical: REQ-CI-1 | seen in",
                        " pin 3, 0123456789ab; mended by M0.3 | weak oracle | e | added:",
                        " property by M0.1; red: `a_test` on 0123456789ab |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/escapes.md",
                line: 5,
                says: "ESC-1: found by unit at block, no later than unit at block, which should have found it: a fault found where it should be is no escape (\u{a7}7a rule 14)",
            }]),
        },
        Breaker {
            name: "an entry whose words are none of the vocabulary's, its remedy's row none",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-01 | a | b | c | protocol, missing | luck | speed | bug |",
                        " laptop | hope | grave | the laptop | bad luck | e | open: fuzz by",
                        " M9.9 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "\"ESC-01\" is no entry's id: ESC- and a number, without a leading nought",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its type: \"protocol\" is no type of the vocabulary",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its trigger: \"luck\" is no trigger of the vocabulary",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its impact: \"speed\" is no impact of the vocabulary",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its class: \"bug\" is no class of the vocabulary",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its found by: \"laptop\" is no kind of the vocabulary",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its should find: \"hope\" is no kind of the vocabulary",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: its level: \"grave\" is no level",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: where it was seen: \"the laptop\" is no seen-in",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: \"bad luck\" names no escape class",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: what it added says nothing of its regression's red",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-01: what it added names \"M9.9\", no row of the roadmap",
                },
            ]),
        },
        Breaker {
            name: "an id given twice, and a row of another width",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: `a_test` on 0123456789ab |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: `a_test` on 0123456789ab |\n",
                        "| ESC-2 | a | b |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 6,
                    says: "ESC-1 is given twice: an id is never given twice",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 7,
                    says: "ESC-2: has 3 cells, the entries' header 15",
                },
            ]),
        },
        Breaker {
            name: "an entry of the product's fault without its impact, open by a row done",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | -- | race |",
                        " chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky (d (e) | f | open: flakes by",
                        " M0.3; red: `a_test` on 0123456789ab |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: a fault of the class race names no impact",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: \"flaky (d (e)\" names no escape class",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: what it added is open by M0.3, a row done",
                },
            ]),
        },
        Breaker {
            name: "an entry whose remedy is the hardware tests, said of no class",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | owner | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky | e | open: hardware by M0.1;",
                        " red: `a_test` on 0123456789ab -- the rounds |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/escapes.md",
                line: 5,
                says: "ESC-1: what it added: \"hardware\" runs the whole product, and said of no class it is the run that found the fault again: write \"hardware (<the class it reaches",
            }]),
        },
        Breaker {
            name: "the escapes by month counted otherwise than the entries",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | 2026-12-22, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen",
                        " in pin 3, 0123456789ab; mended by M0.3 | missing partition (d);",
                        " flaky | e | added: flakes by M0.1; red: `a_test` on 0123456789ab",
                        " |\n",
                        "| ESC-2 | the day after | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen",
                        " in pin 3, 0123456789ab; mended by M0.3 | flaky | e | added: flakes",
                        " by M0.1; red: `a_test` on 0123456789ab |\n",
                        "| ESC-3 | 2027-01-02, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen",
                        " in pin 3, 0123456789ab; mended by M0.3 | flaky | e | added: flakes",
                        " by M0.1; red: `a_test` on 0123456789ab |\n\n",
                        "## Escapes by month\n\n",
                        "| Month | Escapes | no requirement | unverified requirement |",
                        " missing partition | weak oracle | environment not modelled | flaky",
                        " | gate not run |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
                        "| 2026-11 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |\n",
                        "| 2026-12 | 2 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |\n",
                        "| 2026-12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 6,
                    says: "ESC-2: its found does not begin with its day, YYYY-MM-DD, by whose month the escapes by month count it",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 13,
                    says: "2026-11: no entry was found in it: take its row away",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 14,
                    says: "2026-12: the entries count | 2026-12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 |, and the row says | 2026-12 | 2 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 15,
                    says: "2026-12 is given twice: the escapes by month have one row a month",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 11,
                    says: "2027-01: the entries found in it have no row of the escapes by month: write | 2027-01 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |",
                },
            ]),
        },
        Breaker {
            name: "a ledger without its entries",
            files: &[
                (LEDGER, "# The escape ledger\n"),
                (atomos_roadmap::PATH, ROADMAP),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/escapes.md",
                line: 0,
                says: "the ledger has no table of its entries, whose header is | ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | Found by | Should find | Level | Seen in | Escape class",
            }]),
        },
        Breaker {
            name: "a level not its requirement's, a seen-in of no commit, a red said twice",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | major: REQ-CI-1, REQ-CI-2 | on the",
                        " laptop; mended by M0.3 | flaky | e | added: flakes by M0.1; red:",
                        " not runnable by a lane (a claim); red: no test (b) by M0.2 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: its level is major, and the book levels REQ-CI-1, the highest of the requirements it names, critical",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: where it was seen: \"on the laptop; mended by M0.3\" is no seen-in",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: what it added says its regression's red 2 times: once, every test in it",
                },
            ]),
        },
        Breaker {
            name: "a difference named by none or unknown, and a level by a path where one asked",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "| Difference | What differs | Tested on | Runs on | What it can",
                        " hide | Covered by |\n",
                        "| --- | --- | --- | --- | --- | --- |\n",
                        "| TE-1 | a GPU | b | c | d | `uncovered` |\n\n",
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact |",
                        " Class | Found by | Should find | Level | Seen in | Escape class |",
                        " Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
                        " --- | --- | --- | --- |\n",
                        "| ESC-1 | a | b | c | interface, missing | hardware-configuration |",
                        " functional | environment | hardware | acceptance | critical:",
                        " REQ-CI-1 | seen in pin 3, 0123456789ab; mended by M0.3 |",
                        " environment not modelled (no build VM has a GPU) | e | added:",
                        " simulator by M0.1; red: `a_test` on 0123456789ab |\n",
                        "| ESC-2 | a | b | c | interface, missing | hardware-configuration |",
                        " functional | environment | hardware | acceptance | major: no",
                        " requirement, crates/a/ | seen in 0123456789ab; mended by M0.3 |",
                        " environment not modelled (TE-9) | e | added: simulator by M0.1;",
                        " red: `a_test` on 0123456789ab |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 9,
                    says: "ESC-1: its environment not modelled names no difference",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 10,
                    says: "ESC-2: its level rests on the path crates/a/, and its escape classes do not say no requirement",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 10,
                    says: "ESC-2: its environment not modelled names TE-9, no row of the test environments' differences",
                },
            ]),
        },
        Breaker {
            name: "differences with an id twice, one without a number, one covered by nothing",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "| Difference | What differs | Tested on | Runs on | What it can",
                        " hide | Covered by |\n",
                        "| --- | --- | --- | --- | --- | --- |\n",
                        "| TE-1 | a | b | c | d | e |\n",
                        "| TE-1 | a | b | c | d | e |\n",
                        "| TE-02 | a | b | c | d | e |\n",
                        "| TE-3 | a | b | c | d | |\n\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 4,
                    says: "TE-1 is given twice: a difference's id is never given twice",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "\"TE-02\" is no difference's id: TE- and a number, without a leading nought",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 6,
                    says: "TE-3: says nothing of what covers it",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of its entries, whose header is | ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | Found by | Should find | Level | Seen in | Escape class",
                },
            ]),
        },
        Breaker {
            name: "a red without its test's name, or without its commit",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: `a_test` |\n",
                        "| ESC-2 | a | b | c | timing, incorrect | workload | reliability |",
                        " race | chance-red | unit | critical: REQ-CI-1 | seen in pin 3,",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: on 0123456789ab |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: what it added: \"`a_test`\" is no red",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 6,
                    says: "ESC-2: what it added: \"on 0123456789ab\" is no red",
                },
            ]),
        },
        Breaker {
            name: "differences under another header",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "| Difference | What | Tested on | Runs on | What it can hide |",
                        " Covered by |\n",
                        "| --- | --- | --- | --- | --- | --- |\n",
                        "| TE-1 | a | b | c | d | e |\n\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 1,
                    says: "the test environments' differences' header is not | Difference | What differs",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of its entries, whose header is | ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | Found by | Should find | Level | Seen in | Escape class",
                },
            ]),
        },
        Breaker {
            name: "a difference short of cells",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "| Difference | What differs | Tested on | Runs on | What it can",
                        " hide | Covered by |\n",
                        "| --- | --- | --- | --- | --- | --- |\n",
                        "| TE-2 | a | b | c | d |\n\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 3,
                    says: "TE-2: has 5 cells, the differences' header 6",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 0,
                    says: "the ledger has no table of its entries, whose header is | ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | Found by | Should find | Level | Seen in | Escape class",
                },
            ]),
        },
        Breaker {
            name: "a mend by a row not done, and a red not run or of no test of a fault found \
                   from 2027-01-01 on, beside both found the day before",
            files: &[
                (
                    LEDGER,
                    concat!(
                        "## The entries\n\n",
                        "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                        "Found by | Should find | Level | Seen in | Escape class | ",
                        "Would have caught it | Added |\n",
                        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                        "| --- | --- |\n",
                        "| ESC-1 | 2026-12-22, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen in",
                        " 0123456789ab; mended by M0.1 | flaky | e | added: flakes by M0.1;",
                        " red: `a_test` on 0123456789ab |\n",
                        "| ESC-2 | 2027-01-01, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen in",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: `a_test` not run on 0123456789ab (a QEMU test) by M0.2 |\n",
                        "| ESC-3 | 2027-01-01, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen in",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: no test (its tests call what the mend made) by M0.2 |\n",
                        "| ESC-4 | 2026-12-31, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen in",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: `a_test` not run on 0123456789ab (a QEMU test) by M0.2 |\n",
                        "| ESC-5 | 2026-12-31, a | b | c | timing, incorrect | workload |",
                        " reliability | race | chance-red | unit | critical: REQ-CI-1 | seen in",
                        " 0123456789ab; mended by M0.3 | flaky | e | added: flakes by M0.1;",
                        " red: no test (its tests call what the mend made) by M0.2 |\n",
                    ),
                ),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/escapes.md",
                    line: 5,
                    says: "ESC-1: mended by M0.1, a row not done",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 6,
                    says: "ESC-2: found on 2027-01-01, from 2027-01-01 on, and its regression's red not run",
                },
                Expected {
                    path: "docs/escapes.md",
                    line: 7,
                    says: "ESC-3: found on 2027-01-01, from 2027-01-01 on, and its regression's red of no test",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "escapes in the words of a fault, each remedy typed by its rows",
        files: &[
            (
                LEDGER,
                concat!(
                    "## The entries\n\n",
                    "| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | ",
                    "Found by | Should find | Level | Seen in | Escape class | ",
                    "Would have caught it | Added |\n",
                    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- ",
                    "| --- | --- |\n",
                    "| ESC-1 | 2026-12-22, a | b | c | timing, incorrect | workload |",
                    " reliability | race | chance-red | unit | critical: REQ-CI-1,",
                    " REQ-CI-2 | pin 3 of train S, 0123456789ab; mended by 0123456789ab,",
                    " M0.3 | missing partition (d; e); flaky | f | added: flakes,",
                    " property by M0.1; open: hardware (every app's start, by M0.1's",
                    " harness; cold, warm) by M0.1, M0.2; red: `a_test`, `b_test` on",
                    " 0123456789ab -- the instance's test, its seed: `a_test` |\n",
                    "| ESC-2 | 2026-12-23, a | b | c | checking, missing |",
                    " hardware-configuration | -- | test-and-ci | hardware | unit |",
                    " critical: no requirement, crates/a/src/b.rs | not recorded (g);",
                    " mended by M0.3 | no requirement (h); environment not modelled",
                    " (TE-1: i) | f | open: construction by M0.2; red: `c_test` not run",
                    " on abcdef0123 (a QEMU test) by M0.2 |\n\n",
                    "| Difference | What differs | Tested on | Runs on | What it can",
                    " hide | Covered by |\n",
                    "| --- | --- | --- | --- | --- | --- |\n",
                    "| TE-1 | a GPU | b | c | d | `uncovered` |\n\n",
                    "## Escapes by month\n\n",
                    "| Month | Escapes | no requirement | unverified requirement |",
                    " missing partition | weak oracle | environment not modelled | flaky",
                    " | gate not run |\n",
                    "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
                    "| 2026-12 | 2 | 1 | 0 | 1 | 0 | 1 | 1 | 0 |\n",
                ),
            ),
            (atomos_roadmap::PATH, ROADMAP),
            (BOOK_PAGE, PAGE),
            (specification::README, LEVELS),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests;
