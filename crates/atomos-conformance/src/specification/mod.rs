// SPDX-License-Identifier: Apache-2.0

//! §7a rules 1, 2 and 10: the specification of requirements, read.
//!
//! The specification is a book of the one registry of ids (decision 0259
//! section 1; roadmap M0.2): `docs/specification/`, a page an area, each
//! page one table of requirements in CONTRIBUTING §7a rule 1's form; its
//! README registers every area with its ids and page, and records the
//! integrity level of every module by path (rule 10); its inventory of
//! sources, `sources.md`, maps every decision, settled question, entry of
//! `decided.md`, roadmap row and paragraph of CONTRIBUTING to the
//! requirements it yields -- exactly those whose Source names it -- or says
//! why it yields none (rule 2). The desktop's requirements are the rules of
//! its rulebook, `docs/desktop/rules.md`, whose R-ids are the registry's
//! ids for them: each rule records beside it, in a table of rule 1's
//! columns after the id and the requirement, its source, status, quality
//! key, level and verification (`rulebook`).
//!
//! This module is the book's one reader: the four rules of this crate that
//! hold the book (`pages`, `levels`, `sources`, `cited`) and the
//! [`requirements`] the traceability check (M0.131) and the rule over the
//! vault's and the TPM's fault injection (`injected`) read are all read
//! here. The words a cell may hold are CONTRIBUTING's own -- the quality
//! keys of §7a rule 13's table and the techniques of rule 6's -- read from
//! the tree, so that the book and the rules it follows are never two lists.

pub mod cited;
pub(crate) mod injected;
pub(crate) mod levels;
pub(crate) mod pages;
pub(crate) mod rulebook;
pub(crate) mod sources;

use std::collections::{BTreeMap, BTreeSet};

use crate::{Finding, Tree, escapes};

pub use levels::{Level, Levels};

/// The book's directory.
pub(crate) const DIRECTORY: &str = "docs/specification/";

/// The README: the areas and the levels by path.
pub(crate) const README: &str = "docs/specification/README.md";

/// The inventory of sources, and of the standards the book cites.
pub const SOURCES: &str = "docs/specification/sources.md";

/// The rules the book follows.
pub(crate) const CONTRIBUTING: &str = "CONTRIBUTING.md";

/// The places a rule of the book reads: the book, the records its
/// references name, and the code its paths name. Of `fuzz/`, its sources
/// alone: its build directory, `fuzz/target/`, is no place of the book.
pub(crate) const PLACES: &[&str] = &[
    "CONTRIBUTING.md",
    "ci/",
    "crates/",
    "docs/QUESTIONS.md",
    "docs/decisions/",
    "docs/desktop/rules.md",
    escapes::LEDGER,
    "docs/measurements/",
    "docs/planning/decided.md",
    atomos_roadmap::PATH,
    "docs/specification/",
    "fuzz/Cargo.lock",
    "fuzz/Cargo.toml",
    "fuzz/README.md",
    "fuzz/corpus/",
    "fuzz/dict/",
    "fuzz/targets/",
];

/// The files and directories that hold records, which a link may name as
/// a source or what superseded one.
const RECORDS: &[&str] = &[
    CONTRIBUTING,
    "docs/QUESTIONS.md",
    "docs/decisions/",
    "docs/desktop/rules.md",
    escapes::LEDGER,
    "docs/measurements/",
    "docs/planning/",
];

/// The header of the areas' table in the README.
pub(crate) const AREAS_HEADER: [&str; 5] = ["Code", "Area", "Ids", "Page", "Crates and modules"];

/// One of a table's cells: its column, from one, and its text, trimmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cell<'t> {
    pub(crate) column: usize,
    pub(crate) text: &'t str,
}

/// A row of a table: its line, from one, and its cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row<'t> {
    pub(crate) line: usize,
    pub(crate) cells: Vec<Cell<'t>>,
}

/// A Markdown table: its header row, whether the separator row follows it,
/// and its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table<'t> {
    pub(crate) header: Row<'t>,
    pub(crate) separated: bool,
    pub(crate) rows: Vec<Row<'t>>,
}

impl Table<'_> {
    /// Whether the header's cells are `names`, in order, and the separator
    /// follows it.
    pub(crate) fn is(&self, names: &[&str]) -> bool {
        self.separated
            && self
                .header
                .cells
                .iter()
                .map(|cell| cell.text)
                .eq(names.iter().copied())
    }
}

/// The cells of a line that begins with `|`, at `line`.
fn row(line: usize, text: &str) -> Row<'_> {
    let mut cells = Vec::new();
    let inner = &text[1..];
    let inner = inner.trim_end();
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let mut offset = 1;
    for piece in inner.split('|') {
        let leading = piece.len() - piece.trim_start().len();
        cells.push(Cell {
            column: offset + leading + 1,
            text: piece.trim(),
        });
        offset += piece.len() + 1;
    }
    Row { line, cells }
}

/// Whether `text` is a table's separator row: cells of `-`, each perhaps
/// with a `:` at either end.
fn is_separator(text: &str) -> bool {
    let cells = row(0, text).cells;
    !cells.is_empty()
        && cells.iter().all(|cell| {
            let dashes = cell.text.trim_start_matches(':').trim_end_matches(':');
            !dashes.is_empty() && dashes.bytes().all(|byte| byte == b'-')
        })
}

/// The line `text` at `line` as a row of a table, where it is one: a line
/// that begins with `|`, perhaps indented, as a table in a list's item is.
fn tabled(line: usize, text: &str) -> Option<Row<'_>> {
    let trimmed = text.trim_start();
    let indent = text.len() - trimmed.len();
    trimmed.starts_with('|').then(|| {
        let mut read = row(line, trimmed);
        for cell in &mut read.cells {
            cell.column += indent;
        }
        read
    })
}

/// Every table of a Markdown text, in order: a run of lines that begin with
/// `|`, the first its header.
pub(crate) fn tables(text: &str) -> Vec<Table<'_>> {
    let lines: Vec<&str> = text.lines().collect();
    let mut tables = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let Some(header) = tabled(index + 1, lines[index]) else {
            index += 1;
            continue;
        };
        index += 1;
        let separated = lines.get(index).is_some_and(|line| {
            line.trim_start().starts_with('|') && is_separator(line.trim_start())
        });
        if separated {
            index += 1;
        }
        let mut rows = Vec::new();
        while let Some(read) = lines.get(index).and_then(|line| tabled(index + 1, line)) {
            rows.push(read);
            index += 1;
        }
        tables.push(Table {
            header,
            separated,
            rows,
        });
    }
    tables
}

/// The texts between pairs of backticks in `text`.
pub(crate) fn backticked(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

/// A text of the tree, or none where the tree holds no file at `path`.
pub(crate) fn text<'t>(tree: &'t Tree, path: &str) -> Option<std::borrow::Cow<'t, str>> {
    tree.file(path).map(String::from_utf8_lossy)
}

/// The techniques the `test:` clauses of a cell of verification name, in
/// their order: `test: partition, fault-injection; inspection: the review`
/// names `partition` and `fault-injection`.
pub(crate) fn techniques(verified: &str) -> impl Iterator<Item = &str> {
    verified
        .split("; ")
        .filter_map(|clause| clause.strip_prefix("test: "))
        .flat_map(|techniques| techniques.split(", "))
}

/// The words a cell of the book may hold, as CONTRIBUTING §7a has them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Vocabulary {
    /// Rule 13's keys, each also with every subcharacteristic its row
    /// names, where the key names a characteristic alone:
    /// `security.integrity`.
    pub(crate) qualities: BTreeSet<String>,
    /// Rule 13's keys as its first column writes them, in its order: the
    /// impacts a fault is classified by (`atomos_conformance::faults`).
    pub(crate) characteristics: Vec<String>,
    /// Rule 6's techniques.
    pub(crate) techniques: BTreeSet<String>,
}

impl Vocabulary {
    /// The vocabulary CONTRIBUTING's text holds: the table whose header
    /// begins `Key | Quality` and the one whose header begins `Technique`.
    pub(crate) fn read(contributing: &str) -> Self {
        let mut vocabulary = Self::default();
        for table in tables(contributing) {
            let header: Vec<&str> = table.header.cells.iter().map(|cell| cell.text).collect();
            if header.starts_with(&["Key", "Quality"]) {
                for row in &table.rows {
                    vocabulary.qualities_of(row);
                }
            } else if header.first() == Some(&"Technique") {
                // A row's first cell names the technique; a row always has one.
                for cell in table.rows.iter().filter_map(|row| row.cells.first()) {
                    vocabulary
                        .techniques
                        .extend(backticked(cell.text).map(ToOwned::to_owned));
                }
            }
        }
        vocabulary
    }

    /// The keys of a row of rule 13's table: each key its first cell names
    /// and, for a key of a characteristic alone, the key with each
    /// subcharacteristic its second cell lists after a `:`.
    fn qualities_of(&mut self, row: &Row<'_>) {
        let keys = row.cells.first().map_or("", |cell| cell.text);
        let subcharacteristics: Vec<String> = row
            .cells
            .get(1)
            .and_then(|cell| cell.text.split_once(": "))
            .map_or_else(Vec::new, |(_, listed)| {
                listed
                    .split(", ")
                    .map(|name| name.trim().to_ascii_lowercase().replace(' ', "-"))
                    .collect()
            });
        for key in backticked(keys) {
            self.characteristics.push(key.to_owned());
            self.qualities.insert(key.to_owned());
            if !key.contains('.') {
                for subcharacteristic in &subcharacteristics {
                    self.qualities.insert(format!("{key}.{subcharacteristic}"));
                }
            }
        }
    }

    /// Whether CONTRIBUTING held both tables.
    pub(crate) fn is_whole(&self) -> bool {
        !self.qualities.is_empty() && !self.techniques.is_empty()
    }
}

/// A reference a cell of the book makes, which must resolve in the tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reference {
    /// A link to a decision record or a measurement, `[0074](../decisions/
    /// 0074-x.md)`: the record's number and the file, from the root.
    Record { number: String, path: String },
    /// A link to another file of the repository, from the root.
    Link(String),
    /// A question of `docs/QUESTIONS.md`: `Q-123`.
    Question(String),
    /// An entry of `docs/planning/decided.md`, by the beginning of its
    /// heading: `decided.md "Q-085"`, `decided.md "Round 14"`.
    Decided(String),
    /// A roadmap row: `M4.77`.
    Row(String),
    /// A section of CONTRIBUTING, and perhaps one of its subsections by its
    /// title: `CONTRIBUTING §7a`, `CONTRIBUTING §12 "Two directives,
    /// decided"`.
    Section {
        /// The section: `§12`.
        section: String,
        /// The subsection's title, where one is named.
        title: Option<String>,
    },
    /// An entry of the escape ledger: `ESC-2`.
    Escape(String),
    /// A requirement of the book, `REQ-CI-8`, or a rule of the desktop
    /// rulebook, whose R-ids are the desktop's requirements: `R22.9`.
    Requirement(String),
    /// A path of the repository named in backticks: `crates/atomos-ci/`.
    Path(String),
}

impl Reference {
    /// Whether it names a record: a decision or a measurement, a question,
    /// an entry of decided.md, a roadmap row, a paragraph of CONTRIBUTING,
    /// the rulebook or an escape, or links to one of the files that hold
    /// them -- not a requirement, a path of code, a standard or another
    /// page.
    pub(crate) fn is_record(&self) -> bool {
        match self {
            Self::Requirement(_) | Self::Path(_) => false,
            Self::Link(path) => RECORDS.iter().any(|records| path.starts_with(records)),
            _ => true,
        }
    }

    /// How the reference is written, as a finding names it.
    pub(crate) fn said(&self) -> String {
        match self {
            Self::Record { number, path } => format!("[{number}]({path})"),
            Self::Decided(title) => format!("decided.md \"{title}\""),
            Self::Section {
                section,
                title: None,
            } => format!("CONTRIBUTING {section}"),
            Self::Section {
                section,
                title: Some(title),
            } => format!("CONTRIBUTING {section} \"{title}\""),
            Self::Link(id)
            | Self::Question(id)
            | Self::Row(id)
            | Self::Escape(id)
            | Self::Requirement(id)
            | Self::Path(id) => id.clone(),
        }
    }
}

/// `path` resolved from the book's directory, its anchor dropped: `None`
/// where it climbs out of the repository.
fn resolved(target: &str) -> Option<String> {
    let target = target.split('#').next().unwrap_or(target);
    let mut parts: Vec<&str> = DIRECTORY.trim_end_matches('/').split('/').collect();
    for part in target.split('/') {
        match part {
            "." | "" => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    let mut path = parts.join("/");
    if target.ends_with('/') {
        path.push('/');
    }
    Some(path)
}

/// Whether `word` is `prefix` followed by one or more ASCII digits.
fn numbered(word: &str, prefix: &str) -> bool {
    word.strip_prefix(prefix).is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Whether `word` is a count from 1 written as such: ASCII digits, the
/// first no `0`, as an id of the one registry numbers its requirements.
pub(crate) fn counted(word: &str) -> bool {
    numbered(word, "") && !word.starts_with('0')
}

/// Whether `word` is a requirement's id: `REQ-`, an area's code in capitals,
/// `-` and a number counted from 1, written without a leading zero.
pub(crate) fn is_requirement(word: &str) -> bool {
    area_of(word).is_some()
}

/// The code of the area whose requirement `word` is -- `BOOT` of
/// `REQ-BOOT-3` -- where it is a requirement's id ([`is_requirement`]).
fn area_of(word: &str) -> Option<&str> {
    word.strip_prefix("REQ-")
        .and_then(|rest| rest.rsplit_once('-'))
        .filter(|(code, number)| {
            !code.is_empty()
                && code.bytes().all(|byte| byte.is_ascii_uppercase())
                && counted(number)
        })
        .map(|(code, _)| code)
}

/// Whether `word` is the id of a requirement of the one registry: a page's
/// (`REQ-CI-8`) or the desktop rulebook's (`R22.9`).
pub(crate) fn is_id(word: &str) -> bool {
    is_requirement(word) || rulebook::is_rule(word)
}

/// Every reference `cell` makes, in order: its links first, then the ids
/// and paths in the rest of its text. A link to the web is no reference:
/// the book's sources are the repository's.
pub(crate) fn references(cell: &str) -> Vec<Reference> {
    let mut found = Vec::new();
    let mut rest = String::with_capacity(cell.len());
    let mut remaining = cell;
    while let Some(open) = remaining.find('[') {
        rest.push_str(&remaining[..open]);
        let after = &remaining[open + 1..];
        let link = after.split_once("](").and_then(|(label, tail)| {
            let (target, tail) = tail.split_once(')')?;
            (!label.contains('[')).then_some((label, target, tail))
        });
        let Some((label, target, tail)) = link else {
            rest.push('[');
            remaining = after;
            continue;
        };
        remaining = tail;
        if target.starts_with("http://") || target.starts_with("https://") {
            continue;
        }
        let path = resolved(target).unwrap_or_else(|| target.to_owned());
        let record = ["docs/decisions/", "docs/measurements/"]
            .iter()
            .any(|place| path.starts_with(place));
        found.push(if record && label.len() == 4 && numbered(label, "") {
            Reference::Record {
                number: label.to_owned(),
                path,
            }
        } else {
            Reference::Link(path)
        });
    }
    rest.push_str(remaining);
    let rest = titled(&rest, &mut found);
    let words: Vec<&str> = rest
        .split(|character: char| character.is_whitespace() || ",;()`\"'".contains(character))
        .map(|word| word.trim_end_matches(['.', ':']))
        .filter(|word| !word.is_empty())
        .collect();
    for word in &words {
        if is_id(word) {
            found.push(Reference::Requirement((*word).to_owned()));
        } else if numbered(word, "Q-") {
            found.push(Reference::Question((*word).to_owned()));
        } else if atomos_roadmap::is_id(word) {
            found.push(Reference::Row((*word).to_owned()));
        } else if escapes::is_id(word) {
            found.push(Reference::Escape((*word).to_owned()));
        } else if ["crates/", "ci/", "docs/", "fuzz/"]
            .iter()
            .any(|place| word.starts_with(place))
        {
            found.push(Reference::Path((*word).to_owned()));
        }
    }
    found
}

/// `text` with each titled reference taken out of it into `found`:
/// `decided.md "<heading>"` and `CONTRIBUTING §<n> "<title>"`.
fn titled(text: &str, found: &mut Vec<Reference>) -> String {
    let mut rest = String::with_capacity(text.len());
    let mut remaining = text;
    loop {
        let next = ["decided.md \"", "CONTRIBUTING §"]
            .iter()
            .filter_map(|start| remaining.find(start).map(|at| (at, *start)))
            .min();
        let Some((at, start)) = next else { break };
        rest.push_str(&remaining[..at]);
        let after = &remaining[at + start.len()..];
        if start.starts_with("decided") {
            let (title, tail) = after.split_once('"').unwrap_or((after, ""));
            found.push(Reference::Decided(title.to_owned()));
            remaining = tail;
            continue;
        }
        let end = after
            .find(|character: char| character.is_whitespace() || ",;()".contains(character))
            .unwrap_or(after.len());
        let section = format!("§{}", after[..end].trim_end_matches(['.', ':']));
        let tail = &after[end..];
        let (title, tail) = match tail
            .strip_prefix(" \"")
            .and_then(|quoted| quoted.split_once('"'))
        {
            Some((title, tail)) => (Some(title.to_owned()), tail),
            None => (None, tail),
        };
        found.push(Reference::Section { section, title });
        remaining = tail;
    }
    rest.push_str(remaining);
    rest
}

/// What the references of the book resolve against: the records, the
/// indices' ids, CONTRIBUTING's sections and the book's own requirements.
#[derive(Debug)]
pub(crate) struct Index<'t> {
    tree: &'t Tree,
    questions: BTreeSet<String>,
    decided: BTreeSet<String>,
    rows: BTreeSet<String>,
    sections: BTreeSet<String>,
    subsections: BTreeSet<String>,
    escapes: BTreeSet<String>,
    requirements: BTreeSet<String>,
}

/// The ids of the rows of the roadmap's milestones `tree` holds: what a
/// reference to a row resolves against, and what carries a move.
pub(crate) fn milestones(tree: &Tree) -> BTreeSet<String> {
    text(tree, atomos_roadmap::PATH).map_or_else(BTreeSet::new, |text| {
        atomos_roadmap::rows(&text)
            .into_iter()
            .filter(|row| row.part == atomos_roadmap::Part::Milestones)
            .map(|row| row.id.to_owned())
            .collect()
    })
}

/// The first cells of the table rows of the text at `path` above
/// where the tree holds it.
fn first_cells(tree: &Tree, path: &str) -> BTreeSet<String> {
    let Some(text) = text(tree, path) else {
        return BTreeSet::new();
    };
    text.lines()
        .filter_map(|line| line.strip_prefix('|')?.split('|').next())
        .map(|cell| cell.trim().trim_matches('`').to_owned())
        .collect()
}

impl<'t> Index<'t> {
    /// The index of `tree`, with `requirements` the ids the book's pages
    /// define.
    pub(crate) fn new(tree: &'t Tree, requirements: BTreeSet<String>) -> Self {
        let heading_words = |path: &str, prefix: &str| -> BTreeSet<String> {
            text(tree, path).map_or_else(BTreeSet::new, |text| {
                text.lines()
                    .filter_map(|line| line.strip_prefix(prefix))
                    .filter_map(|heading| heading.split_whitespace().next())
                    .map(ToOwned::to_owned)
                    .collect()
            })
        };
        let headings = |path: &str, prefix: &str| -> BTreeSet<String> {
            text(tree, path).map_or_else(BTreeSet::new, |text| {
                text.lines()
                    .filter_map(|line| line.strip_prefix(prefix))
                    .map(|heading| heading.trim().to_owned())
                    .collect()
            })
        };
        Self {
            tree,
            questions: first_cells(tree, "docs/QUESTIONS.md"),
            decided: headings("docs/planning/decided.md", "## "),
            rows: milestones(tree),
            sections: heading_words(CONTRIBUTING, "## "),
            subsections: headings(CONTRIBUTING, "### "),
            escapes: text(tree, escapes::LEDGER).map_or_else(BTreeSet::new, |text| {
                escapes::escapes(&text).into_keys().collect()
            }),
            requirements,
        }
    }

    /// Whether `reference` names something the tree holds.
    pub(crate) fn resolves(&self, reference: &Reference) -> bool {
        match reference {
            Reference::Record { number, path } => {
                self.tree.holds(path)
                    && path
                        .rsplit('/')
                        .next()
                        .is_some_and(|name| name.starts_with(&format!("{number}-")))
            }
            Reference::Link(path) | Reference::Path(path) => self.tree.holds(path),
            Reference::Question(id) => self.questions.contains(id),
            Reference::Decided(title) => {
                !title.is_empty()
                    && self.decided.iter().any(|heading| {
                        heading.strip_prefix(title.as_str()).is_some_and(|rest| {
                            !rest.starts_with(|character: char| character.is_ascii_alphanumeric())
                        })
                    })
            }
            Reference::Row(id) => self.rows.contains(id),
            Reference::Section { section, title } => {
                (self.sections.contains(section)
                    || section.rsplit_once('.').is_some_and(|(section, rule)| {
                        numbered(rule, "") && self.sections.contains(section)
                    }))
                    && title
                        .as_ref()
                        .is_none_or(|title| self.subsections.contains(title))
            }
            Reference::Escape(id) => self.escapes.contains(id),
            Reference::Requirement(id) => self.requirements.contains(id),
        }
    }

    /// What is wrong with the references of `cell`: that it makes none, or
    /// each one that does not resolve; nothing where all resolve.
    pub(crate) fn unresolved(&self, cell: &str) -> Option<String> {
        let found = references(cell);
        if found.is_empty() {
            return Some(
                "names no record: a decision or measurement linked, a Q-id, a roadmap row, \
                 `CONTRIBUTING §x`, an ESC-id, a REQ-id or a path in backticks"
                    .to_owned(),
            );
        }
        let missing: Vec<String> = found
            .iter()
            .filter(|reference| !self.resolves(reference))
            .map(Reference::said)
            .collect();
        (!missing.is_empty()).then(|| {
            format!(
                "names what the repository does not hold: {}",
                missing.join(", ")
            )
        })
    }
}

/// An area of the README: its code, the page under the book's directory
/// that holds its requirements where one does, and the row that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Area {
    pub(crate) code: String,
    pub(crate) page: Option<String>,
    pub(crate) line: usize,
}

/// The ids of the desktop rulebook, whose R-ids are the desktop's
/// requirement ids (decision 0259 section 1).
const RULEBOOK_IDS: &str = "`R<section>.<rule>`";

/// What is wrong with the ids, the page and the crates of the area `code`
/// in a row of the table of areas, the tree's crates by their folders'
/// names `folders`: each finding's column and message.
fn area_row(
    tree: &Tree,
    folders: &BTreeSet<&str>,
    code: &str,
    ids: Cell<'_>,
    page: Cell<'_>,
    crates: Cell<'_>,
) -> (Option<String>, Vec<(usize, String)>) {
    let mut wrong = Vec::new();
    let rulebook = ids.text == RULEBOOK_IDS;
    if !rulebook && ids.text != format!("`REQ-{code}-<n>`") {
        wrong.push((
            ids.column,
            format!(
                "'{}' are no ids of {code}: `REQ-{code}-<n>`, or the desktop rulebook's {RULEBOOK_IDS}",
                ids.text
            ),
        ));
    }
    let page_path = match references(page.text).as_slice() {
        [Reference::Link(path)]
            if tree.holds(path) && (rulebook || path.starts_with(DIRECTORY)) =>
        {
            Some(path.clone())
        }
        [] if page.text == "--" => None,
        _ => {
            wrong.push((
                page.column,
                format!(
                    "'{}' is no page: a link to the area's page under {DIRECTORY} that the tree holds \
                     (the rulebook's, for its ids), or `--` where its rows are not written yet",
                    page.text
                ),
            ));
            None
        }
    };
    for name in backticked(crates.text) {
        let real = if name.contains('/') {
            tree.holds(name)
        } else {
            folders.contains(name)
        };
        if !real {
            wrong.push((
                crates.column,
                format!("names `{name}`, which is no crate or path of the tree"),
            ));
        }
    }
    (page_path.filter(|_| !rulebook), wrong)
}

/// The areas the README registers, by code; and what is wrong with its
/// table of areas, as findings of `rule`.
pub(crate) fn areas(tree: &Tree, rule: &'static str) -> (BTreeMap<String, Area>, Vec<Finding>) {
    let mut areas: BTreeMap<String, Area> = BTreeMap::new();
    let mut findings = Vec::new();
    let Some(text) = text(tree, README) else {
        return (areas, findings);
    };
    let found = |line: usize, column: usize, message: String| Finding {
        path: README.to_owned(),
        line,
        column,
        rule,
        message,
    };
    let all = tables(&text);
    // Each crate of the tree, by its folder's name: `crates/<name>/`, or
    // `crates/<place>/<name>/` after the move.
    let folders: BTreeSet<&str> = tree
        .under(&["crates/"])
        .filter_map(|(path, _)| crate::domains::in_crate(path))
        .filter(|krate| !krate.within.is_empty())
        .map(|krate| krate.folder)
        .collect();
    let Some(table) = all.iter().find(|table| table.is(&AREAS_HEADER)) else {
        findings.push(found(
            0,
            0,
            format!("holds no table of areas: | {} |", AREAS_HEADER.join(" | ")),
        ));
        return (areas, findings);
    };
    for row in &table.rows {
        let [code, _, ids, page, crates] = row.cells[..] else {
            findings.push(found(
                row.line,
                1,
                format!("has {} cells, not 5", row.cells.len()),
            ));
            continue;
        };
        if code.text.is_empty() || !code.text.bytes().all(|byte| byte.is_ascii_uppercase()) {
            findings.push(found(
                row.line,
                code.column,
                format!("'{}' is no code: capitals alone", code.text),
            ));
            continue;
        }
        let (page, wrong) = area_row(tree, &folders, code.text, ids, page, crates);
        for (column, message) in wrong {
            findings.push(found(row.line, column, message));
        }
        let area = Area {
            code: code.text.to_owned(),
            page,
            line: row.line,
        };
        if let Some(earlier) = areas.insert(code.text.to_owned(), area) {
            findings.push(found(
                row.line,
                code.column,
                format!(
                    "{} is registered on line {} already",
                    code.text, earlier.line
                ),
            ));
        }
    }
    (areas, findings)
}

/// A requirement of the book, as the traceability check reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// Its id: a page's `REQ-CI-8`, or the desktop rulebook's `R22.9`.
    pub id: String,
    /// The page or the rulebook it is written in, from the root.
    pub path: String,
    /// Its line there: its row's, or the line its rule begins on.
    pub line: usize,
    /// Its quality key: `functional.correctness`, `security.integrity`
    /// -- the characteristic of ISO/IEC 25010:2023 and its subcharacteristic.
    pub quality: String,
    /// Its integrity level: `critical`, `major` or `minor`.
    pub level: String,
    /// Whether it is in force rather than superseded, met or not: a
    /// requirement in force until a roadmap row supersedes it is.
    pub in_force: bool,
    /// The roadmap row that carries it, where it is in force and the code
    /// does not meet it yet (`in force; not met until M8.30`): what the
    /// traceability check tells from a requirement left untested.
    pub carrier: Option<String>,
    /// Its Source cell, as written: its row's, or its rule's record's.
    pub source: String,
    /// The techniques its tests are designed by: those its Verified by
    /// cell's `test:` clauses name (rule 6's, `fault-injection`).
    pub techniques: Vec<String>,
}

/// An area of the book whose requirements' tests are never left out of a
/// run, as decision 0259 names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptArea {
    /// Its code in the README's table of areas: `BOOT`.
    pub code: &'static str,
    /// What decision 0259 calls it: `boot`.
    pub named: &'static str,
    /// Where decision 0259 names it.
    pub by: &'static str,
}

/// 0259 §9's list of the tests of security never exempt.
const NEVER_EXEMPT: &str = "decision 0259 §9";

/// 0259 §9's list as the quarantine's closed set of the parts of security
/// reads it (`crate::quarantine::GUARDED`): the keyring, the Secret Service
/// and the TPM's sealing are the vault's keys, cryptography is what
/// signatures are made and checked by.
const AS_GUARDED: &str = "decision 0259 §9, as the quarantine's guarded parts read it";

/// 0259 §6's floor of 2026-12-24: at least critical, whatever the
/// characteristic.
const FLOOR: &str = "decision 0259 §6's floor";

/// The areas whose requirements' tests are never left out, whatever their
/// quality key and level: 0259 §9's list -- the vault and its keys (with
/// the Secret Service, the TPM and its signer), signatures (with the
/// cryptography they are made and checked by), updates, boot, login,
/// permissions and, by the coordinator's reading, the firewall --, 0259
/// §6's floor -- updates and their rollback, backup, the installer,
/// traffic, read as the area of networking -- and the book's own area of
/// security, the hardening of services and the kernel.
pub const KEPT_AREAS: &[KeptArea] = &[
    KeptArea {
        code: "VAULT",
        named: "the vault and its keys",
        by: NEVER_EXEMPT,
    },
    KeptArea {
        code: "SECRETS",
        named: "the vault's keys in a person's Secret Service",
        by: AS_GUARDED,
    },
    KeptArea {
        code: "TPM",
        named: "the vault's keys in the TPM",
        by: AS_GUARDED,
    },
    KeptArea {
        code: "SIGN",
        named: "signatures",
        by: NEVER_EXEMPT,
    },
    KeptArea {
        code: "CRYPTO",
        named: "the cryptography of signatures",
        by: AS_GUARDED,
    },
    KeptArea {
        code: "UPDATE",
        named: "updates and their rollback",
        by: "decision 0259 §9 and §6's floor",
    },
    KeptArea {
        code: "BOOT",
        named: "boot",
        by: NEVER_EXEMPT,
    },
    KeptArea {
        code: "LOGIN",
        named: "login",
        by: NEVER_EXEMPT,
    },
    KeptArea {
        code: "PERM",
        named: "permissions",
        by: NEVER_EXEMPT,
    },
    KeptArea {
        code: "FIREWALL",
        named: "the firewall",
        by: "decision 0259 §9, by the coordinator's reading",
    },
    KeptArea {
        code: "BACKUP",
        named: "backup",
        by: FLOOR,
    },
    KeptArea {
        code: "INSTALL",
        named: "the installer",
        by: FLOOR,
    },
    KeptArea {
        code: "NET",
        named: "traffic",
        by: "decision 0259 §6's floor, its traffic read as networking",
    },
    KeptArea {
        code: "SEC",
        named: "the hardening of services and the kernel",
        by: "decision 0259 §9: a test of security is never exempt",
    },
];

/// Why a requirement's tests are never left out of a run -- never in the
/// quarantine (decision 0259 §9; decision 0358) -- each reason a variant.
/// `ci/obsolete.tsv` keeps more out of its reach: every test of safety and
/// of a critical requirement too (CONTRIBUTING §9, "Nothing is worked on
/// that is on its way out", point 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Its quality key's characteristic is security: `security`, or
    /// `security.<sub-characteristic>`.
    Security,
    /// Its quality key is the owner's `integrity`, data integrity, which
    /// ISO/IEC 25010:2023 counts as security's integrity (§3.6.2).
    Integrity,
    /// It is a requirement of an area of [`KEPT_AREAS`], as the predicate
    /// reads decision 0259 §9's list and §6's floor.
    Area(&'static KeptArea),
}

impl std::fmt::Display for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Security => formatter.write_str("whose quality characteristic is security"),
            Self::Integrity => formatter.write_str(
                "whose quality key is `integrity`, security's integrity (ISO/IEC 25010:2023 \
                 §3.6.2)",
            ),
            Self::Area(area) => write!(
                formatter,
                "a requirement of {}, whose tests are never left out ({})",
                area.named, area.by
            ),
        }
    }
}

impl Requirement {
    /// Why its tests are never left out of a run, the one answer of the
    /// book: its quality key security's or the owner's `integrity`, or its
    /// area one of [`KEPT_AREAS`], as it reads decision 0259 §9's list and
    /// §6's floor; none where they may be.
    #[must_use]
    pub fn kept(&self) -> Option<Kept> {
        match self.quality.split('.').next().map(str::trim) {
            Some("security") => return Some(Kept::Security),
            Some("integrity") => return Some(Kept::Integrity),
            _ => {}
        }
        let code = area_of(&self.id)?;
        KEPT_AREAS
            .iter()
            .find(|area| area.code == code)
            .map(Kept::Area)
    }
}

/// Every requirement the book defines, in the order of its pages and lines
/// and then the desktop rulebook's rules in theirs -- whatever else is wrong
/// with a row or a record, which the rules of this crate say. A rule's
/// level, status and source are its record's, and empty where it has none.
#[must_use]
pub fn requirements(tree: &Tree) -> Vec<Requirement> {
    let mut found = Vec::new();
    for (path, bytes) in tree.under(&[DIRECTORY]) {
        if !pages::is_page(path) {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        for table in tables(&text)
            .iter()
            .filter(|table| table.is(&pages::HEADER))
        {
            for row in &table.rows {
                let cell = |index: usize| row.cells.get(index).map_or("", |cell| cell.text);
                if is_requirement(cell(0)) {
                    found.push(Requirement::new(
                        cell(0),
                        path,
                        row.line,
                        [cell(2), cell(3), cell(4), cell(5), cell(6)],
                    ));
                }
            }
        }
    }
    if let Some(text) = text(tree, rulebook::BOOK) {
        for rule in rulebook::read(&text).rules {
            let record = rule.records.first().and_then(|table| table.rows.first());
            let cell = |index: usize| {
                record
                    .and_then(|row| row.cells.get(index))
                    .map_or("", |cell| cell.text)
            };
            found.push(Requirement::new(
                rule.id,
                rulebook::BOOK,
                rule.line,
                [cell(0), cell(1), cell(2), cell(3), cell(4)],
            ));
        }
    }
    found
}

impl Requirement {
    /// The requirement `id` defined at `path`'s `line`, of the cells
    /// `[source, status, quality, level, verified]`.
    fn new(
        id: &str,
        path: &str,
        line: usize,
        [source, status, quality, level, verified]: [&str; 5],
    ) -> Self {
        Self {
            id: id.to_owned(),
            path: path.to_owned(),
            line,
            quality: quality.to_owned(),
            level: level.to_owned(),
            in_force: status == "in force"
                || status.starts_with(pages::NOT_MET)
                || status.starts_with(pages::UNTIL),
            carrier: status.strip_prefix(pages::NOT_MET).map(ToOwned::to_owned),
            source: source.to_owned(),
            techniques: techniques(verified).map(ToOwned::to_owned).collect(),
        }
    }
}

#[cfg(test)]
mod tests;
