// SPDX-License-Identifier: Apache-2.0

//! The desktop rulebook, read as the desktop's book of requirements.
//!
//! The rulebook's R-ids are the desktop's requirement ids (decision 0259
//! section 1; CONTRIBUTING §7a rule 1, "One registry of ids"): a rule gets
//! no second, `REQ-` id, and what a row of a page adds to its requirement
//! -- its source, status, quality key, level and verification -- the
//! rulebook records beside the rule. A rule is a list item of
//! `docs/desktop/rules.md` whose bold lead begins with its id, alone
//! (`- **R<section>.<n>**`) or before its title
//! (`- **R<section>.<n> <title>**`); its record is the table of header
//! `Source | Status | Quality | Level | Verified by` that follows it
//! within its item -- before the next rule and every other line at the
//! margin that is neither blank nor a table's -- and holds one row. The record's cells are rule 1's, which rule §7a.1 reads as it
//! reads a page's.

use super::{Table, counted, tables};

/// The rulebook.
pub(crate) const BOOK: &str = "docs/desktop/rules.md";

/// The header of a rule's record: rule 1's columns after the id and the
/// requirement, which the rule's own text is.
pub(crate) const HEADER: [&str; 5] = ["Source", "Status", "Quality", "Level", "Verified by"];

/// A rule of the rulebook: its id, the line it begins on, and the records
/// written beside it.
pub(crate) struct Ruled<'t> {
    pub(crate) id: &'t str,
    pub(crate) line: usize,
    pub(crate) records: Vec<Table<'t>>,
}

/// The rulebook, read: its rules in order, and the records that stand
/// beside no rule.
#[derive(Default)]
pub(crate) struct Rulebook<'t> {
    pub(crate) rules: Vec<Ruled<'t>>,
    pub(crate) strays: Vec<Table<'t>>,
}

/// Whether `word` is a rule's id: `R`, a section's number, `.` and the
/// rule's number, each counted from 1 and written without a leading zero.
pub(crate) fn is_rule(word: &str) -> bool {
    word.strip_prefix('R')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(section, rule)| counted(section) && counted(rule))
}

/// The id of the rule the line `text` begins, where it begins one: the
/// first word of the item's bold lead, alone (`- **R16.3** ...`) or before
/// the rule's title (`- **R1.8 GNOME's customisability ...**`).
fn begun(text: &str) -> Option<&str> {
    text.strip_prefix("- **")?
        .split(|character: char| character == '*' || character.is_whitespace())
        .next()
        .filter(|id| is_rule(id))
}

/// Whether `table` is a record by its header's words, whether or not a
/// separator follows it.
fn is_record(table: &Table<'_>) -> bool {
    table
        .header
        .cells
        .iter()
        .map(|cell| cell.text)
        .eq(HEADER.iter().copied())
}

/// Whether `line`, which begins no rule, ends the item of the rule before
/// it: a heading, a paragraph or another list item at the margin -- every
/// line that is neither blank, indented into the item, nor a table's.
fn ends_an_item(line: &str) -> bool {
    line.chars()
        .next()
        .is_some_and(|first| !first.is_whitespace() && first != '|')
}

/// The rules of the rulebook's `text` and the records beside each.
pub(crate) fn read(text: &str) -> Rulebook<'_> {
    let mut book = Rulebook::default();
    let mut ends = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if let Some(id) = begun(line) {
            book.rules.push(Ruled {
                id,
                line: index + 1,
                records: Vec::new(),
            });
        } else if ends_an_item(line) {
            ends.push(index + 1);
        }
    }
    for table in tables(text).into_iter().filter(is_record) {
        let at = table.header.line;
        let owner = book
            .rules
            .iter_mut()
            .rev()
            .find(|rule| rule.line < at)
            .filter(|rule| !ends.iter().any(|end| (rule.line..at).contains(end)));
        match owner {
            Some(rule) => rule.records.push(table),
            None => book.strays.push(table),
        }
    }
    book
}
