// SPDX-License-Identifier: Apache-2.0

//! §7a rule 13: the product's one threat model, `docs/threat-model.md`,
//! held to the decisions' records and to its own form (C-THREATS-1).
//!
//! A feature that crosses a trust boundary writes its threat model in its
//! decision record, under a heading that begins `Threat model` -- perhaps
//! with a qualifier after it, `Threat model (STRIDE, per boundary)`; the
//! heading, not the word in a sentence, makes the section. The product's
//! threat model states the security context and every boundary of the
//! product, and indexes those sections rather than copying them. The rule
//! holds three things of it:
//!
//! - **the index and the records name each other**: every record not out
//!   of force -- accepted, amended, superseded in part or proposed -- that
//!   has such a heading has one row of the index, the table `| Record |
//!   What it models | Boundaries |`, and every row links one such record
//!   and names the boundaries of the product's model it bears on;
//! - **every threat is answered or carried**: a table under a boundary's
//!   heading, `### B<n> -- <title>`, whose last column is `Answered by` is
//!   a table of threats, `| ID | STRIDE | Threat | Asset | Answered by |`;
//!   each of its rows has the id `B<n>.<m>` of that boundary, given once,
//!   its STRIDE letters in the order of the word, each once, and assets
//!   the table of the assets lists, `; ` between them; and every row of a
//!   table whose last column is `Answered by` says what answers it, every
//!   roadmap row it names is a row the roadmap has not closed, and one
//!   that says `open` names such a row, which carries it;
//! - **the review comes yearly**: the page's head names the day it was
//!   last reviewed and the day of the next review, after it and no later
//!   than the same day a year on. Whether that day has passed is no
//!   stage's to judge (CONTRIBUTING §2), nor whether the day of the last
//!   review has come: it is a date of the release's record, which the
//!   watch turns into an item (`docs/upkeep/releases.md`).
//!
//! A document the rule reads that is not there is a finding of its own
//! (§10), never "nothing to check".

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use atomos_roadmap::{Closed, Part};
use pulldown_cmark::HeadingLevel;

use crate::markdown;
use crate::records::{number_of, out_of_force};
use crate::specification::{self, Row, Table};
use crate::{Case, Class, Day, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-THREATS-1";

/// The product's threat model.
const MODEL: &str = "docs/threat-model.md";

/// The decisions' records.
const DECISIONS: &str = "docs/decisions/";

/// What the rule reads: the model, the records, and the roadmap whose rows
/// carry what is open.
const PLACES: &[&str] = &[MODEL, DECISIONS, atomos_roadmap::PATH];

/// The words a record's heading of its threat model begins with.
const SECTION: &str = "Threat model";

/// The header of the index of the records' threat models.
const INDEX: [&str; 3] = ["Record", "What it models", "Boundaries"];

/// The header of a table of threats.
const THREATS: [&str; 5] = ["ID", "STRIDE", "Threat", "Asset", "Answered by"];

/// The header of the table of the assets.
const ASSETS: [&str; 4] = ["Asset", "Where it lives", "Level", "What its loss costs"];

/// The levels of §7a rule 10 an asset is ranked by.
const LEVELS: [&str; 3] = ["critical", "major", "minor"];

/// The last column of a table whose rows each say what answers them.
const ANSWER: &str = "Answered by";

/// The word of an answer that is none yet, in any case.
const OPEN: &str = "open";

/// The letters of the kinds of threat, in their order.
const STRIDE: &str = "STRIDE";

/// The field of the page's head that names the day of its last review.
const REVIEWED: &str = "**Reviewed:** ";

/// The field of the page's head that names the day of its next review.
const NEXT: &str = "**Next review:** ";

/// What a link of the index to a record begins with, from the page's own
/// directory.
const LINK: &str = "](decisions/";

/// The roadmap's rows of its milestones, by their ids, each with how the
/// roadmap closed it, where it did.
type Rows<'t> = BTreeMap<&'t str, Option<&'t Closed>>;

/// A heading of the page of level three or above, by its line: the id of
/// the boundary it opens, where it opens one.
type Parts = Vec<(Option<String>, usize)>;

/// A finding of this rule at `line` and `column` of `path`.
fn finding(path: &str, line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Whether the heading `text` opens a record's threat model.
fn is_section(text: &str) -> bool {
    text.starts_with(SECTION)
}

/// The line of the first heading below the title of the record `text` that
/// opens its threat model, where it has one.
fn section(text: &str) -> Option<usize> {
    // Most records have none: the words decide before the page is read.
    if !text.contains(SECTION) {
        return None;
    }
    let page = markdown::read(text);
    page.headings
        .iter()
        .find(|heading| heading.level != HeadingLevel::H1 && is_section(&heading.text))
        .map(|heading| page.line(heading.start))
}

/// Whether `path` is a decision's record, as the records' rule names one.
fn is_record(path: &str) -> bool {
    path.strip_prefix(DECISIONS).and_then(number_of).is_some()
}

/// Every record in force or proposed with a threat model, by its path,
/// with the line of its heading.
fn modelled(tree: &Tree) -> BTreeMap<&str, usize> {
    tree.under(&[DECISIONS])
        .filter(|(path, _)| is_record(path))
        .filter_map(|(path, bytes)| {
            let text = String::from_utf8_lossy(bytes);
            let line = section(&text)?;
            out_of_force(&text).is_none().then_some((path, line))
        })
        .collect()
}

/// The headings of the page down to level three, each with the boundary
/// it opens: a heading of level three `B<n> -- <title>`. A second heading
/// of one boundary is a finding, and opens none.
fn parts(text: &str, findings: &mut Vec<Finding>) -> Parts {
    let page = markdown::read(text);
    let mut read: Parts = Vec::new();
    for heading in &page.headings {
        if !matches!(
            heading.level,
            HeadingLevel::H1 | HeadingLevel::H2 | HeadingLevel::H3
        ) {
            continue;
        }
        let line = page.line(heading.start);
        let id = boundary_id(heading.level, &heading.text);
        let first = id.and_then(|boundary| {
            read.iter()
                .find(|(known, _)| known.as_deref() == Some(boundary))
                .map(|(_, first)| (boundary, *first))
        });
        if let Some((boundary, first)) = first {
            findings.push(finding(
                MODEL,
                line,
                1,
                format!(
                    "the boundary {boundary} has a second heading, the first at line {first}: \
                     give this one the next free number"
                ),
            ));
        }
        read.push((id.filter(|_| first.is_none()).map(ToOwned::to_owned), line));
    }
    read
}

/// The boundary whose heading the line `line` stands under, where the last
/// heading of level three or above before it opens one.
fn under(parts: &Parts, line: usize) -> Option<&str> {
    parts
        .iter()
        .rev()
        .find(|(_, at)| *at < line)
        .and_then(|(id, _)| id.as_deref())
}

/// The id of a boundary whose heading of `level` says `text`: `B`, its
/// number without a leading nought, then ` -- ` and its title.
fn boundary_id(level: HeadingLevel, text: &str) -> Option<&str> {
    if level != HeadingLevel::H3 {
        return None;
    }
    let (id, _) = text.split_once(" -- ")?;
    is_number(id.strip_prefix('B')?).then_some(id)
}

/// Whether `text` is a number in digits with no leading nought.
fn is_number(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `letters` are some of STRIDE's, each once, in the word's order.
fn is_stride(letters: &str) -> bool {
    let mut after = 0;
    !letters.is_empty()
        && letters.chars().all(|letter| {
            STRIDE[after..].find(letter).is_some_and(|at| {
                after += at + 1;
                true
            })
        })
}

/// The table of `tables` whose header is `names`.
fn table<'t, 'a>(tables: &'a [Table<'t>], names: &[&str]) -> Option<&'a Table<'t>> {
    tables.iter().find(|table| table.is(names))
}

/// Whether the last column of `table` is `Answered by`, under its separator.
fn is_answered(table: &Table<'_>) -> bool {
    table.separated
        && table
            .header
            .cells
            .last()
            .is_some_and(|cell| cell.text == ANSWER)
}

/// The text of `row`'s cell `index`, empty where it has none, and its
/// column.
fn cell<'t>(row: &Row<'t>, index: usize) -> (&'t str, usize) {
    row.cells
        .get(index)
        .map_or(("", 1), |cell| (cell.text, cell.column))
}

/// The days of the page's head: its last review and its next, after it
/// and no later than the same day a year on.
fn review(text: &str, findings: &mut Vec<Finding>) {
    let head = text.split("\n## ").next().unwrap_or_default();
    let day = |field: &str| -> Option<(Day, usize)> {
        let at = head.find(field)?;
        let line = head[..at].matches('\n').count() + 1;
        Day::written(head[at + field.len()..].get(..10)?).map(|day| (day, line))
    };
    let (Some((reviewed, line)), Some((next, _))) = (day(REVIEWED), day(NEXT)) else {
        findings.push(finding(
            MODEL,
            1,
            0,
            format!(
                "names no day of its last review and of its next above its first section: \
                 write `{REVIEWED}YYYY-MM-DD \u{b7} {NEXT}YYYY-MM-DD` below its title"
            ),
        ));
        return;
    };
    let year_on = reviewed.a_year_on();
    if next <= reviewed || next > year_on {
        findings.push(finding(
            MODEL,
            line,
            0,
            format!(
                "its next review, {next}, is not after its last, {reviewed}, and on or before \
                 {year_on}: the model is reviewed at least once a year"
            ),
        ));
    }
}

/// The assets of the table of the assets, each with a level of §7a rule
/// 10; a missing table, or a level that is none, is a finding.
fn assets<'t>(tables: &[Table<'t>], findings: &mut Vec<Finding>) -> BTreeSet<&'t str> {
    let Some(read) = table(tables, &ASSETS) else {
        findings.push(finding(
            MODEL,
            0,
            0,
            format!(
                "has no table of the assets, `| {} |`: each threat names the assets it endangers \
                 from it",
                ASSETS.join(" | ")
            ),
        ));
        return BTreeSet::new();
    };
    for row in &read.rows {
        let (level, column) = cell(row, 2);
        if !LEVELS.contains(&level) {
            findings.push(finding(
                MODEL,
                row.line,
                column,
                format!(
                    "the asset's level is `{level}`, no level of \u{a7}7a rule 10: write {}",
                    LEVELS.join(", ")
                ),
            ));
        }
    }
    read.rows.iter().map(|row| cell(row, 0).0).collect()
}

/// Every table of threats: each table under a boundary in their form, each
/// boundary with one of a row at least, and each row with an id of that
/// boundary, given once, its letters and its assets.
fn threats(
    tables: &[Table<'_>],
    parts: &Parts,
    assets: &BTreeSet<&str>,
    findings: &mut Vec<Finding>,
) {
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    let mut threatened: BTreeSet<&str> = BTreeSet::new();
    for read in tables {
        let boundary = under(parts, read.header.line);
        if !read.is(&THREATS) {
            if let Some(boundary) = boundary {
                findings.push(finding(
                    MODEL,
                    read.header.line,
                    0,
                    format!(
                        "a table under the boundary {boundary} is a table of its threats: write \
                         its header `| {} |` under it, and its separator below",
                        THREATS.join(" | ")
                    ),
                ));
            }
            continue;
        }
        if !read.rows.is_empty() {
            threatened.extend(boundary);
        }
        for row in &read.rows {
            threat(row, boundary, &mut ids, assets, findings);
        }
    }
    for (id, line) in parts {
        if let Some(boundary) = id.as_deref().filter(|id| !threatened.contains(id)) {
            findings.push(finding(
                MODEL,
                *line,
                1,
                format!(
                    "the boundary {boundary} has no table of its threats with a row: write the \
                     threats at it by {STRIDE} under `| {} |`",
                    THREATS.join(" | ")
                ),
            ));
        }
    }
}

/// The threat `row` of a table under `boundary`: its id, its letters and
/// its assets; `ids` the ids given before it, with their lines.
fn threat<'t>(
    row: &Row<'t>,
    boundary: Option<&str>,
    ids: &mut BTreeMap<&'t str, usize>,
    assets: &BTreeSet<&str>,
    findings: &mut Vec<Finding>,
) {
    let (id, column) = cell(row, 0);
    let numbered = boundary.is_some_and(|boundary| {
        id.strip_prefix(boundary)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(is_number)
    });
    if numbered {
        match ids.entry(id) {
            Entry::Occupied(first) => findings.push(finding(
                MODEL,
                row.line,
                column,
                format!(
                    "the threat {id} is given at line {} too: give this one the next free \
                     number of its boundary",
                    first.get()
                ),
            )),
            Entry::Vacant(vacant) => {
                vacant.insert(row.line);
            }
        }
    } else {
        let message = boundary.map_or_else(
            || {
                format!(
                    "the threat `{id}` stands under no boundary: put it below a heading `### \
                     B<n> -- <title>`"
                )
            },
            |boundary| {
                format!(
                    "the threat's id `{id}` is no id of the boundary {boundary} it stands \
                     under: number it `{boundary}.<m>`"
                )
            },
        );
        findings.push(finding(MODEL, row.line, column, message));
    }
    let (letters, column) = cell(row, 1);
    if !is_stride(letters) {
        findings.push(finding(
            MODEL,
            row.line,
            column,
            format!(
                "`{letters}` are no letters of {STRIDE} each once in its order: name the kinds \
                 of threat it is"
            ),
        ));
    }
    let (named, column) = cell(row, 3);
    for asset in named.split("; ").filter(|asset| !assets.contains(asset)) {
        findings.push(finding(
            MODEL,
            row.line,
            column,
            format!(
                "the asset `{asset}` is none of the table of the assets: name one of its first \
                 column, or add it there with its level"
            ),
        ));
    }
}

/// Every row of a table whose last column is `Answered by`: something
/// answers it; each roadmap row it names is one the roadmap has and has
/// not closed; and where it says `open`, it names one. Without the
/// roadmap, `rows` is none, and its rows are not judged.
fn answers(tables: &[Table<'_>], rows: Option<&Rows<'_>>, findings: &mut Vec<Finding>) {
    for table in tables.iter().filter(|table| is_answered(table)) {
        let index = table.header.cells.len() - 1;
        for row in &table.rows {
            let (answer, column) = cell(row, index);
            if answer.is_empty() {
                findings.push(finding(
                    MODEL,
                    row.line,
                    column,
                    "says nothing that answers it: name the decision, claim, rule or test that \
                     does, or `open` and the roadmap's row that carries it"
                        .to_owned(),
                ));
                continue;
            }
            let Some(rows) = rows else {
                continue;
            };
            let words: Vec<&str> = answer
                .split(|character: char| !character.is_ascii_alphanumeric() && character != '.')
                .map(|word| word.trim_end_matches('.'))
                .collect();
            let named: Vec<&str> = words
                .iter()
                .copied()
                .filter(|word| atomos_roadmap::is_id(word))
                .collect();
            for id in &named {
                let message = match rows.get(id) {
                    None => format!(
                        "names {id}, which is no row of the roadmap: name the row that carries it"
                    ),
                    Some(Some(closed)) => format!(
                        "names {id}, which the roadmap {} on {}: name the row its work went to, \
                         or what answers it now",
                        closed.mark.verb(),
                        closed.day
                    ),
                    Some(None) => continue,
                };
                findings.push(finding(MODEL, row.line, column, message));
            }
            if named.is_empty() && words.iter().any(|word| word.eq_ignore_ascii_case(OPEN)) {
                findings.push(finding(
                    MODEL,
                    row.line,
                    column,
                    "is open and names no row of the roadmap that carries it: name the row, or \
                     claim one"
                        .to_owned(),
                ));
            }
        }
    }
}

/// The index of the records' threat models against the records that have
/// one: each row one record with a model, once, bearing on boundaries of
/// the page; each record with a model a row.
fn index(
    tree: &Tree,
    tables: &[Table<'_>],
    parts: &Parts,
    modelled: &BTreeMap<&str, usize>,
    findings: &mut Vec<Finding>,
) {
    let Some(read) = table(tables, &INDEX) else {
        findings.push(finding(
            MODEL,
            0,
            0,
            format!(
                "has no index of the records' threat models, `| {} |`: every record with a \
                 heading `{SECTION}` is a row of it",
                INDEX.join(" | ")
            ),
        ));
        return;
    };
    let mut named: BTreeMap<String, usize> = BTreeMap::new();
    for row in &read.rows {
        let (linked, column) = cell(row, 0);
        let Some(path) = linked
            .split_once(LINK)
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(name, _)| name.split_once('#').map_or(name, |(file, _)| file))
            .map(|name| format!("{DECISIONS}{name}"))
        else {
            findings.push(finding(
                MODEL,
                row.line,
                column,
                "links no record: its first cell is `[<number>](decisions/<record>.md)`".to_owned(),
            ));
            continue;
        };
        let problem = if let Some(first) = named.get(&path) {
            Some(format!(
                "names {path} again, first at line {first}: drop one row"
            ))
        } else if let Some(state) = tree
            .file(&path)
            .map(String::from_utf8_lossy)
            .and_then(|text| out_of_force(&text))
        {
            Some(format!(
                "names {path}, which is {state}: its model decides nothing any more, so its row \
                 goes, and its successor's model is indexed in its place"
            ))
        } else if !modelled.contains_key(path.as_str()) {
            Some(format!(
                "names {path}, which is no record with a heading `{SECTION}`: link the record \
                 whose section it is"
            ))
        } else {
            None
        };
        named.entry(path).or_insert(row.line);
        if let Some(message) = problem {
            findings.push(finding(MODEL, row.line, column, message));
        }
        let (bearing, column) = cell(row, 2);
        for boundary in bearing
            .split(", ")
            .filter(|boundary| !parts.iter().any(|(id, _)| id.as_deref() == Some(boundary)))
        {
            findings.push(finding(
                MODEL,
                row.line,
                column,
                format!(
                    "the record's model bears on `{boundary}`, no boundary of the page: name each \
                     boundary `B<n>` it bears on, `, ` between them"
                ),
            ));
        }
    }
    for (path, line) in modelled {
        if !named.contains_key(*path) {
            findings.push(finding(
                path,
                *line,
                0,
                format!(
                    "has a threat model, and {MODEL}'s index of the records' threat models has \
                     no row for it: add one, linking it and naming the boundaries it bears on"
                ),
            ));
        }
    }
}

/// Every place of the model and the records that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let modelled = modelled(tree);
    let Some(text) = specification::text(tree, MODEL) else {
        return vec![finding(
            MODEL,
            0,
            0,
            "is not there, and \u{a7}7a rule 13 asks it: the product's threat model, which \
             indexes every record's"
                .to_owned(),
        )];
    };
    let mut findings = Vec::new();
    review(&text, &mut findings);
    let parts = parts(&text, &mut findings);
    let tables = specification::tables(&text);
    let assets = assets(&tables, &mut findings);
    threats(&tables, &parts, &assets, &mut findings);
    let roadmap = specification::text(tree, atomos_roadmap::PATH);
    if roadmap.is_none() {
        findings.push(finding(
            atomos_roadmap::PATH,
            0,
            0,
            "is not there, and the threat model's answers name its rows: a place a check reads \
             that is not there fails it (\u{a7}10)"
                .to_owned(),
        ));
    }
    let read = roadmap
        .as_deref()
        .map_or_else(Vec::new, atomos_roadmap::rows);
    let rows: Rows<'_> = read
        .iter()
        .filter(|row| row.part == Part::Milestones)
        .map(|row| (row.id, row.closed.as_ref()))
        .collect();
    answers(&tables, roadmap.is_some().then_some(&rows), &mut findings);
    index(tree, &tables, &parts, &modelled, &mut findings);
    findings
}

/// A model that keeps the rule, of one boundary and one record.
const MODEL_LEVEL: &str = concat!(
    "# The threat model\n\n",
    "**Reviewed:** 2026-12-31 \u{b7} **Next review:** 2027-12-31\n\n",
    "## The security context\n\n",
    "| Asset | Where it lives | Level | What its loss costs |\n",
    "| --- | --- | --- | --- |\n",
    "| the vault | the ESP | critical | every secret |\n",
    "| the journal | the pool | major | what happened |\n\n",
    "## The model\n\n",
    "### B1 -- The console\n\n",
    "| ID | STRIDE | Threat | Asset | Answered by |\n",
    "| --- | --- | --- | --- | --- |\n",
    "| B1.1 | TI | A disk read elsewhere | the vault; the journal | decision 0001 |\n",
    "| B1.2 | D | A disk pulled | the journal | open: M1.1 |\n\n",
    "## External parts\n\n",
    "| Part | What atomos assumes of it | Answered by |\n",
    "| --- | --- | --- |\n",
    "| the TPM | it seals | open, M1.1 |\n\n",
    "## The records' threat models\n\n",
    "| Record | What it models | Boundaries |\n",
    "| --- | --- | --- |\n",
    "| [0001](decisions/0001-first.md) | the disk | B1 |\n",
);

/// A record in force with a threat model.
const RECORD_LEVEL: &str =
    "# 0001 -- The first\n\n**Status:** accepted\n\n## Threat model (STRIDE)\n\nWords.\n";

/// The roadmap of a tree that keeps the rule.
const ROADMAP_LEVEL: &str = "## M1 -- One\n\n| M1.1 | a | 1 | 0 | x |\n";

/// The roadmap of a tree whose row M1.1 the roadmap dropped.
const ROADMAP_DROPPED: &str = "## M1 -- One\n\n| M1.1 | **Dropped 2026-12-01** a | 1 | 0 | x |\n";

/// A model whose next review is more than a year after its last.
const MODEL_LATE: &str = concat!(
    "# The threat model\n\n",
    "**Reviewed:** 2026-12-31 \u{b7} **Next review:** 2028-01-01\n\n",
    "| Asset | Where it lives | Level | What its loss costs |\n",
    "| --- | --- | --- | --- |\n\n",
    "| Record | What it models | Boundaries |\n",
    "| --- | --- | --- |\n",
);

/// A model whose one threat stands under no boundary, says no letter of
/// STRIDE, endangers no asset of its table and is open with no row.
const MODEL_ADRIFT: &str = concat!(
    "# The threat model\n\n",
    "**Reviewed:** 2026-12-31 \u{b7} **Next review:** 2027-06-30\n\n",
    "| Asset | Where it lives | Level | What its loss costs |\n",
    "| --- | --- | --- | --- |\n\n",
    "| ID | STRIDE | Threat | Asset | Answered by |\n",
    "| --- | --- | --- | --- | --- |\n",
    "| B1.1 | X | A threat | the moon | open |\n\n",
    "| Record | What it models | Boundaries |\n",
    "| --- | --- | --- |\n",
);

/// A model whose one boundary's table is in another header: its last
/// column `Answer`.
const MODEL_UNHEADED: &str = concat!(
    "# The threat model\n\n",
    "**Reviewed:** 2026-12-31 \u{b7} **Next review:** 2027-06-30\n\n",
    "| Asset | Where it lives | Level | What its loss costs |\n",
    "| --- | --- | --- | --- |\n",
    "| the vault | the ESP | critical | every secret |\n\n",
    "### B1 -- The console\n\n",
    "| ID | STRIDE | Threat | Asset | Answer |\n",
    "| --- | --- | --- | --- | --- |\n",
    "| B1.1 | X | A threat | the moon | open |\n\n",
    "## The records' threat models\n\n",
    "| Record | What it models | Boundaries |\n",
    "| --- | --- | --- |\n",
);

/// A model whose first boundary has a heading and no table of threats.
const MODEL_BARE: &str = concat!(
    "# The threat model\n\n",
    "**Reviewed:** 2026-12-31 \u{b7} **Next review:** 2027-06-30\n\n",
    "| Asset | Where it lives | Level | What its loss costs |\n",
    "| --- | --- | --- | --- |\n",
    "| the vault | the ESP | critical | every secret |\n\n",
    "### B1 -- The console\n\n",
    "### B2 -- The ports\n\n",
    "| ID | STRIDE | Threat | Asset | Answered by |\n",
    "| --- | --- | --- | --- | --- |\n",
    "| B2.1 | T | A port | the vault | decision 0001 |\n\n",
    "## The records' threat models\n\n",
    "| Record | What it models | Boundaries |\n",
    "| --- | --- | --- |\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}7a rule 13",
    holds: "the threat model indexes every record's threat model and no other, every boundary \
            of it has a table of its threats, every threat stands under its boundary in \
            STRIDE's letters and endangers listed assets, \
            everything it lists is answered or carried by a roadmap row the roadmap has not \
            closed, and its next review is a year after its last at most",
    // Positive (decision 0279): each row names what is there -- a record
    // with a model, a boundary, an asset, an answer or a carrying row.
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "withdrawn",
        unreached: Some(crate::classes::PAGE),
    }],
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "the model gone",
            files: &[
                ("docs/decisions/0001-first.md", RECORD_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "a record's threat model the index does not name",
            files: &[
                (MODEL, MODEL_LEVEL),
                ("docs/decisions/0001-first.md", RECORD_LEVEL),
                (
                    "docs/decisions/0002-second.md",
                    "# 0002 -- The second\n\n**Status:** proposed\n\n### Threat model\n",
                ),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "an index row whose record has no threat model",
            files: &[
                (MODEL, MODEL_LEVEL),
                (
                    "docs/decisions/0001-first.md",
                    "# 0001 -- The first\n\n**Status:** accepted\n\nThe threat model is \
                     elsewhere.\n",
                ),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "an index row whose record is superseded",
            files: &[
                (MODEL, MODEL_LEVEL),
                (
                    "docs/decisions/0001-first.md",
                    "# 0001 -- The first\n\n**Status:** superseded\n\n## Threat model\n",
                ),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "an open threat carried by a row the roadmap does not have",
            files: &[
                (MODEL, MODEL_LEVEL),
                ("docs/decisions/0001-first.md", RECORD_LEVEL),
                (
                    "docs/planning/roadmap.md",
                    "## M1 -- One\n\n| M1.2 | a | 1 | 0 | x |\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an open threat carried by a row the roadmap dropped",
            files: &[
                (MODEL, MODEL_LEVEL),
                ("docs/decisions/0001-first.md", RECORD_LEVEL),
                ("docs/planning/roadmap.md", ROADMAP_DROPPED),
            ],
            links: &[],
        },
        Case {
            name: "the next review more than a year after the last",
            files: &[
                (MODEL, MODEL_LATE),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "a threat under no boundary, of no letter of STRIDE, endangering no asset",
            files: &[
                (MODEL, MODEL_ADRIFT),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "a boundary whose table of threats is in another header",
            files: &[
                (MODEL, MODEL_UNHEADED),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "a boundary with no table of threats",
            files: &[
                (MODEL, MODEL_BARE),
                ("docs/planning/roadmap.md", ROADMAP_LEVEL),
            ],
            links: &[],
        },
        Case {
            name: "the roadmap gone",
            files: &[
                (MODEL, MODEL_LEVEL),
                ("docs/decisions/0001-first.md", RECORD_LEVEL),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a model that indexes its record and answers or carries each threat",
        files: &[
            (MODEL, MODEL_LEVEL),
            ("docs/decisions/0001-first.md", RECORD_LEVEL),
            (
                "docs/decisions/0002-second.md",
                "# 0002 -- The second\n\n**Status:** withdrawn\n\n## Threat model\n",
            ),
            (
                "docs/decisions/0003-third.md",
                "# 0003 -- The third\n\n**Status:** accepted\n\nA threat model in words.\n",
            ),
            ("docs/decisions/README.md", "# Threat model\n"),
            ("docs/planning/roadmap.md", ROADMAP_LEVEL),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;
    use pulldown_cmark::HeadingLevel;

    use super::{
        ID, MODEL, MODEL_LEVEL, RECORD_LEVEL, ROADMAP_LEVEL, RULE, STRIDE, boundary_id, is_record,
        is_stride, review, section,
    };
    use crate::Tree;

    /// The rule's citation, as a finding's reader is told it.
    const CITED: &str = "(C-THREATS-1, \u{a7}7a rule 13)";

    /// What a finding says of an answer that is open and names no row.
    const UNCARRIED: &str = "is open and names no row of the roadmap that carries it: name the \
                             row, or claim one";

    /// The findings of the rule over its breaker `index`, as their reader
    /// is told them.
    fn told(index: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers[index].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The findings of the rule over the passer's tree, its model with the
    /// first `from` written as `to`.
    fn rewritten(from: &str, to: &str) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert(MODEL, MODEL_LEVEL.replacen(from, to, 1));
        tree.insert("docs/decisions/0001-first.md", RECORD_LEVEL);
        tree.insert("docs/planning/roadmap.md", ROADMAP_LEVEL);
        (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// What a finding says of a boundary with no table of threats.
    fn bare(boundary: &str) -> String {
        format!(
            "the boundary {boundary} has no table of its threats with a row: write the threats \
             at it by STRIDE under `| ID | STRIDE | Threat | Asset | Answered by |`"
        )
    }

    /// A finding at `place` of the model saying `message`, as told.
    fn at(place: &str, message: &str) -> String {
        format!("docs/threat-model.md:{place}: {message} {CITED}")
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- one breaker a kind of
    /// drift between the model and the records: the model gone, a record
    /// unindexed, a row whose record has no model, and one whose record is
    /// out of force. Oracle: specification, CONTRIBUTING §7a rule 13 --
    /// what is wrong, where, and what to do.
    #[test]
    fn each_breaker_of_the_index_is_found_where_it_breaks_and_said_so() {
        assert_eq!(
            told(0),
            [at(
                "0:0",
                "is not there, and \u{a7}7a rule 13 asks it: the product's threat model, which \
                 indexes every record's"
            )]
        );
        assert_eq!(
            told(1),
            [format!(
                "docs/decisions/0002-second.md:5:0: has a threat model, and \
                 docs/threat-model.md's index of the records' threat models has no row for it: \
                 add one, linking it and naming the boundaries it bears on {CITED}"
            )]
        );
        assert_eq!(
            told(2),
            [at(
                "31:3",
                "names docs/decisions/0001-first.md, which is no record with a heading `Threat \
                 model`: link the record whose section it is"
            )]
        );
        assert_eq!(
            told(3),
            [at(
                "31:3",
                "names docs/decisions/0001-first.md, which is superseded: its model decides \
                 nothing any more, so its row goes, and its successor's model is indexed in its \
                 place"
            )]
        );
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- one breaker a kind of
    /// drift of the model's own: an open threat carried by a row the
    /// roadmap does not have or has dropped, a review more than a year on,
    /// a threat of no boundary, letter or asset, a boundary's table in
    /// another header, a boundary with no table, and the roadmap gone.
    /// Oracle: specification, CONTRIBUTING §7a rule 13.
    #[test]
    fn each_breaker_of_the_threats_is_found_where_it_breaks_and_said_so() {
        let missing = "names M1.1, which is no row of the roadmap: name the row that carries it";
        assert_eq!(told(4), [at("19:44", missing), at("25:24", missing)]);
        let dropped = "names M1.1, which the roadmap dropped on 2026-12-01: name the row its \
                       work went to, or what answers it now";
        assert_eq!(told(5), [at("19:44", dropped), at("25:24", dropped)]);
        assert_eq!(
            told(6),
            [at(
                "3:0",
                "its next review, 2028-01-01, is not after its last, 2026-12-31, and on or \
                 before 2027-12-31: the model is reviewed at least once a year"
            )]
        );
        assert_eq!(
            told(7),
            [
                at(
                    "10:3",
                    "the threat `B1.1` stands under no boundary: put it below a heading `### \
                     B<n> -- <title>`"
                ),
                at(
                    "10:10",
                    "`X` are no letters of STRIDE each once in its order: name the kinds of \
                     threat it is"
                ),
                at(
                    "10:25",
                    "the asset `the moon` is none of the table of the assets: name one of its \
                     first column, or add it there with its level"
                ),
                at("10:36", UNCARRIED),
            ]
        );
        assert_eq!(
            told(8),
            [
                at(
                    "11:0",
                    "a table under the boundary B1 is a table of its threats: write its header \
                     `| ID | STRIDE | Threat | Asset | Answered by |` under it, and its separator \
                     below"
                ),
                at("9:1", &bare("B1")),
            ]
        );
        assert_eq!(told(9), [at("9:1", &bare("B1"))]);
        assert_eq!(
            told(10),
            [format!(
                "docs/planning/roadmap.md:0:0: is not there, and the threat model's answers name \
                 its rows: a place a check reads that is not there fails it (\u{a7}10) {CITED}"
            )]
        );
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- a threat's cells and
    /// table out of their form: an id of another boundary, an id given
    /// twice and three times, a boundary's heading twice, a table of
    /// threats under a boundary in another header or with no separator,
    /// and a boundary's table of no row. Oracle: specification,
    /// CONTRIBUTING §7a rule 13.
    #[test]
    fn each_threat_out_of_its_form_is_said_where_it_is() {
        assert_eq!(rewritten("", ""), Vec::<String>::new());
        assert_eq!(
            rewritten("| B1.2 |", "| B2.2 |"),
            [at(
                "19:3",
                "the threat's id `B2.2` is no id of the boundary B1 it stands under: number it \
                 `B1.<m>`"
            )]
        );
        let again = "the threat B1.1 is given at line 18 too: give this one the next free \
                     number of its boundary";
        assert_eq!(rewritten("| B1.2 |", "| B1.1 |"), [at("19:3", again)]);
        assert_eq!(
            rewritten(
                "| B1.2 | D | A disk pulled | the journal | open: M1.1 |\n",
                "| B1.1 | D | x | the journal | open: M1.1 |\n\
                 | B1.1 | D | y | the journal | open: M1.1 |\n"
            ),
            [at("19:3", again), at("20:3", again)]
        );
        assert_eq!(
            rewritten("## External parts", "### B1 -- Again"),
            [at(
                "21:1",
                "the boundary B1 has a second heading, the first at line 14: give this one the \
                 next free number"
            )]
        );
        let unheaded = at(
            "16:0",
            "a table under the boundary B1 is a table of its threats: write its header `| ID | \
             STRIDE | Threat | Asset | Answered by |` under it, and its separator below",
        );
        assert_eq!(
            rewritten("| ID | STRIDE |", "| ID | Kinds |"),
            [unheaded.clone(), at("14:1", &bare("B1"))]
        );
        assert_eq!(
            rewritten("| --- | --- | --- | --- | --- |\n", ""),
            [unheaded, at("14:1", &bare("B1"))]
        );
        assert_eq!(
            rewritten(
                "| B1.1 | TI | A disk read elsewhere | the vault; the journal | decision 0001 |\n\
                 | B1.2 | D | A disk pulled | the journal | open: M1.1 |\n",
                ""
            ),
            [at("14:1", &bare("B1"))]
        );
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- the headings after a
    /// boundary's: one of level four keeps what follows the boundary's,
    /// and one of level two ends the boundary, so that its threats below
    /// stand under none and it has no table. Oracle: specification,
    /// CONTRIBUTING §7a rule 13.
    #[test]
    fn a_heading_of_level_four_keeps_the_boundary_and_one_of_level_two_ends_it() {
        let heading = "### B1 -- The console\n\n";
        assert_eq!(
            rewritten(heading, &format!("{heading}#### Its threats\n\n")),
            Vec::<String>::new()
        );
        let adrift = |id: &str| {
            format!(
                "the threat `{id}` stands under no boundary: put it below a heading `### B<n> -- \
                 <title>`"
            )
        };
        assert_eq!(
            rewritten(heading, &format!("{heading}## Elsewhere\n\n")),
            [
                at("20:3", &adrift("B1.1")),
                at("21:3", &adrift("B1.2")),
                at("14:1", &bare("B1")),
            ]
        );
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- an answer out of its
    /// form: empty, missing, open in another case in its middle; and the
    /// tables whose answers are not judged: no separator, the column not
    /// last. Oracle: specification, CONTRIBUTING §7a rule 13.
    #[test]
    fn each_answer_is_judged_where_its_column_is_last() {
        let silent = "says nothing that answers it: name the decision, claim, rule or test that \
                      does, or `open` and the roadmap's row that carries it";
        assert_eq!(rewritten("| decision 0001 |", "| |"), [at("18:64", silent)]);
        assert_eq!(rewritten("| open: M1.1 |\n", "\n"), [at("19:1", silent)]);
        assert_eq!(
            rewritten("| decision 0001 |", "| decision 0001; Open for the rest |"),
            [at("18:64", UNCARRIED)]
        );
        assert_eq!(
            rewritten(
                "| --- | --- | --- |\n| the TPM | it seals | open, M1.1 |",
                "| the TPM | it seals | |"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            rewritten(
                "| Answered by |\n| --- | --- | --- |\n| the TPM | it seals | open, M1.1 |",
                "| Answered by | Notes |\n| --- | --- | --- | --- |\n| the TPM | it seals | | x |"
            ),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- the index's rows and
    /// the tables of the page out of their form: a row that links nothing,
    /// one that names a record twice, one that bears on no boundary of the
    /// page, a link with an anchor, the tables of the assets and of the
    /// index gone, an asset's level that is none, and no day of the next
    /// review. Oracle: specification, CONTRIBUTING §7a rule 13.
    #[test]
    fn each_row_of_the_index_and_the_assets_out_of_its_form_is_said_where_it_is() {
        assert_eq!(
            rewritten("[0001](decisions/0001-first.md)", "0001"),
            [
                at(
                    "31:3",
                    "links no record: its first cell is `[<number>](decisions/<record>.md)`"
                ),
                format!(
                    "docs/decisions/0001-first.md:5:0: has a threat model, and \
                     docs/threat-model.md's index of the records' threat models has no row for \
                     it: add one, linking it and naming the boundaries it bears on {CITED}"
                ),
            ]
        );
        assert_eq!(
            rewritten(
                "| [0001](decisions/0001-first.md) | the disk | B1 |\n",
                "| [0001](decisions/0001-first.md) | the disk | B1 |\n\
                 | [1](decisions/0001-first.md) | the disk | B1 |\n"
            ),
            [at(
                "32:3",
                "names docs/decisions/0001-first.md again, first at line 31: drop one row"
            )]
        );
        assert_eq!(
            rewritten("| the disk | B1 |", "| the disk | B1, B9 |"),
            [at(
                "31:48",
                "the record's model bears on `B9`, no boundary of the page: name each boundary \
                 `B<n>` it bears on, `, ` between them"
            )]
        );
        assert_eq!(
            rewritten("0001-first.md)", "0001-first.md#threat-model-stride)"),
            Vec::<String>::new()
        );
        let unlisted = |place: &str, asset: &str| {
            at(
                place,
                &format!(
                    "the asset `{asset}` is none of the table of the assets: name one of its \
                     first column, or add it there with its level"
                ),
            )
        };
        assert_eq!(
            rewritten("| Level |", "| Rank |"),
            [
                at(
                    "0:0",
                    "has no table of the assets, `| Asset | Where it lives | Level | What its \
                     loss costs |`: each threat names the assets it endangers from it"
                ),
                unlisted("18:39", "the vault"),
                unlisted("18:39", "the journal"),
                unlisted("19:30", "the journal"),
            ]
        );
        assert_eq!(
            rewritten("| critical |", "| grave |"),
            [at(
                "9:25",
                "the asset's level is `grave`, no level of \u{a7}7a rule 10: write critical, \
                 major, minor"
            )]
        );
        assert_eq!(
            rewritten("| Boundaries |", "| Bounds |"),
            [at(
                "0:0",
                "has no index of the records' threat models, `| Record | What it models | \
                 Boundaries |`: every record with a heading `Threat model` is a row of it"
            )]
        );
        assert_eq!(
            rewritten("**Next review:**", "**Next:**"),
            [at(
                "1:0",
                "names no day of its last review and of its next above its first section: write \
                 `**Reviewed:** YYYY-MM-DD \u{b7} **Next review:** YYYY-MM-DD` below its title"
            )]
        );
    }

    /// Verifies: REQ-CI-6253. Technique: boundary -- the next review before
    /// the last, on its day, the day after, a year on and a day later, from
    /// a leap day, and a day the calendar has not or written short. Oracle:
    /// specification, a review a year apart at most (IEC 62443-4-1 SR-2, as
    /// decision 0088 adopts it), a year on from 29 February the 28th.
    #[test]
    fn the_next_review_is_after_the_last_and_a_year_on_at_most() {
        let judged = |reviewed: &str, next: &str| {
            let mut findings = Vec::new();
            review(
                &format!("# M\n\n**Reviewed:** {reviewed} \u{b7} **Next review:** {next}\n"),
                &mut findings,
            );
            findings.len()
        };
        assert_eq!(judged("2027-03-01", "2027-02-28"), 1);
        assert_eq!(judged("2027-03-01", "2027-03-01"), 1);
        assert_eq!(judged("2027-03-01", "2027-03-02"), 0);
        assert_eq!(judged("2027-03-01", "2028-03-01"), 0);
        assert_eq!(judged("2027-03-01", "2028-03-02"), 1);
        assert_eq!(judged("2028-02-29", "2029-02-28"), 0);
        assert_eq!(judged("2028-02-29", "2029-03-01"), 1);
        assert_eq!(judged("2026-12-31", "2027-02-30"), 1);
        assert_eq!(judged("2026-12-31", "2027-12"), 1);
    }

    /// Verifies: REQ-CI-6253. Technique: exhaustive -- every word of up to
    /// six letters over STRIDE's and one other. Oracle: specification, the
    /// letters of STRIDE each once in its order: exactly the 63 words that
    /// are a part of it, its order kept.
    #[test]
    fn the_letters_of_a_threat_are_those_of_stride_each_once_in_its_order() {
        let kept: BTreeSet<String> = (1_u8..64)
            .map(|mask| {
                STRIDE
                    .chars()
                    .enumerate()
                    .filter(|(at, _)| mask & (1 << at) != 0)
                    .map(|(_, letter)| letter)
                    .collect()
            })
            .collect();
        assert_eq!(kept.len(), 63);
        let mut words = vec![String::new()];
        let mut last = vec![String::new()];
        for _ in 0..6 {
            last = last
                .iter()
                .flat_map(|word| {
                    "STRIDEX"
                        .chars()
                        .map(move |letter| format!("{word}{letter}"))
                })
                .collect();
            words.extend(last.iter().cloned());
        }
        assert_eq!(words.len(), 137_257);
        for word in &words {
            assert_eq!(is_stride(word), kept.contains(word), "{word}");
        }
    }

    /// Verifies: REQ-CI-6253. Technique: partition -- a record's path, a
    /// boundary's heading and a record's heading, each in and out of its
    /// form. Oracle: specification, §7a rule 13's form: a record is a
    /// decision's file as the records' rule names one, a boundary `### B<n>
    /// -- <title>`, a threat model a heading below the title that begins
    /// `Threat model`.
    #[test]
    fn records_boundaries_and_sections_are_told_by_their_form() {
        assert!(is_record("docs/decisions/0001-first.md"));
        assert!(!is_record("docs/decisions/README.md"));
        assert!(!is_record("docs/decisions/0001-first/notes.md"));
        assert!(!is_record("docs/escapes.md"));
        assert_eq!(boundary_id(HeadingLevel::H3, "B12 -- Lab"), Some("B12"));
        assert_eq!(boundary_id(HeadingLevel::H2, "B12 -- Lab"), None);
        assert_eq!(boundary_id(HeadingLevel::H3, "B012 -- Lab"), None);
        assert_eq!(boundary_id(HeadingLevel::H3, "B -- Lab"), None);
        assert_eq!(boundary_id(HeadingLevel::H3, "C1 -- Lab"), None);
        assert_eq!(boundary_id(HeadingLevel::H3, "B1 Lab"), None);
        assert_eq!(boundary_id(HeadingLevel::H3, "B1x -- Lab"), None);
        assert_eq!(section("# 0001\n\n## Threat model\n"), Some(3));
        assert_eq!(
            section("# 0001\n\n### Threat model (STRIDE, per boundary)\n"),
            Some(3)
        );
        assert_eq!(section("# 0001\n\n## Threats\n\nThreat model.\n"), None);
        assert_eq!(section("# Threat model\n"), None);
        assert_eq!(section("# 0001\n\n## Context\n"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6253. Technique: property-based, over any text
        /// in the model, a record and the roadmap, and over the passing
        /// model with any text in place of a part of one of its lines.
        /// Oracle: the rule reads any text without a panic, and each
        /// finding is its own, of a file of the tree at a line that file
        /// has, or of the model at no line.
        #[test]
        fn the_rule_reads_any_text_without_a_panic(
            model in ".{0,400}",
            record in ".{0,200}",
            roadmap in ".{0,200}",
            cell in "[|*`\\[\\]()#.:;, \\-0-9A-Za-z]{0,40}",
            at in 0_usize..800,
        ) {
            let start = at.min(MODEL_LEVEL.len());
            let start = (0..=start)
                .rev()
                .find(|at| MODEL_LEVEL.is_char_boundary(*at))
                .unwrap_or_default();
            let end = MODEL_LEVEL[start..]
                .find(['|', '\n'])
                .map_or(MODEL_LEVEL.len(), |offset| start + offset);
            let spliced = format!("{}{cell}{}", &MODEL_LEVEL[..start], &MODEL_LEVEL[end..]);
            for text in [model, spliced] {
                let mut tree = Tree::new();
                let files = [
                    (MODEL, text),
                    (
                        "docs/decisions/0001-first.md",
                        format!("# 0001\n\n## Threat model\n{record}"),
                    ),
                    ("docs/planning/roadmap.md", roadmap.clone()),
                ];
                for (path, text) in &files {
                    tree.insert(*path, text.as_str());
                }
                for finding in (RULE.check)(&tree) {
                    prop_assert_eq!(finding.rule, ID);
                    let text = files
                        .iter()
                        .find(|(path, _)| *path == finding.path)
                        .map(|(_, text)| text.as_str());
                    prop_assert!(text.is_some(), "{}", finding);
                    let lines = text.map_or(0, |text| text.lines().count());
                    prop_assert!(finding.line <= lines + 1, "{}", finding);
                }
            }
        }
    }
}
