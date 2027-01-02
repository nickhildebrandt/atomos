// SPDX-License-Identifier: Apache-2.0

//! The workspace's one reader of the roadmap (`docs/planning/roadmap/`):
//! its rows, each milestone's page, each row's share done, and the rows its
//! table of what was dropped or changed names -- a leaf, depending on
//! nothing of the workspace but its reader of tables, so that every reader
//! of the roadmap can afford it.
//!
//! The roadmap is a directory of pages ([`Roadmap`]): one page a milestone,
//! `M<n>.md`, opened by its heading `# M<n> -- <title>` and holding the one
//! table of its rows, each an item of the plan, `| M0.8 | <item> | <days> |
//! <source> |`; the table of what was dropped or changed,
//! `dropped-or-changed.md`, which names a milestone's row again on purpose
//! (`| M0.9 | merged into M0.28 (2026-12-22) | ... |`); and the ledger of
//! the shares done, `done.tsv` ([`done`]), which the commits that land the
//! work write, so that no row's line changes when its work lands. Every
//! reader of the roadmap reads it here (REQ-CI-6096) and asks of each row
//! what it needs: the repository's rules (`atomos-conformance`) -- the
//! lists' debts (C-LISTS-1) the share of the milestone row that ends them,
//! the records' rule (C-RECORDS-1) each milestone row's id, page and line,
//! each page's heading ([`Roadmap::headings`]) and the ledger's entries, and
//! the specification's references the ids of the milestones' rows -- and
//! the manual's build, which holds the website's claims (CONTRIBUTING §8b)
//! to each claimed row's share done ([`Roadmap::milestones`]) and to
//! whether the table of what was dropped or changed names it
//! ([`Roadmap::dropped_or_changed`]).
//!
//! ```
//! let built = "# M1 -- One\n\n| ID | Item | Days | Source |\n| --- | --- | --- | --- |\n\
//!              | M1.1 | built | 1 | s |\n| M1.2 | planned | 1 | s |\n";
//! let table = "# Dropped or changed\n\n| Was | Now | Why |\n| M1.2's second half | dropped | why |\n";
//! let roadmap = atomos_roadmap::Roadmap::new([
//!     ("docs/planning/roadmap/M1.md", built),
//!     ("docs/planning/roadmap/dropped-or-changed.md", table),
//!     ("docs/planning/roadmap/done.tsv", "M1.1\t100\nM1.2\t40\n"),
//! ]);
//! let rows = roadmap.milestones();
//! assert_eq!((rows["M1.1"].share, rows["M1.2"].share), (100, 40));
//! assert!(roadmap.dropped_or_changed().contains("M1.2"));
//! ```
//!
//! A row is a line of a table whose first cell is a row's id ([`is_id`]).
//! Its cells are cut at every bar that no backslash escapes, as GitHub cuts
//! a table's row; its Days is the third cell from its end. It is counted
//! from the end because an unescaped bar inside an item's code span -- the
//! pages have such rows -- adds a cell before it, and would shift every
//! column counted from the start; a reader of `CommonMark` tables would do
//! just that, so a page is read by its lines. The page a row stands in
//! says its part ([`Part`]): a milestone's page holds the plan's rows, the
//! table's page the rows it names again (CONTRIBUTING §8, "An index's id
//! names one row"; REQ-CI-506).
//!
//! A row the plan closed without building it keeps its line, with the
//! reason, opened by its mark ([`Closed`]): `**Dropped 2026-12-20**`, or
//! `**Merged 2026-12-22** into M4.39` where its work went on in other rows.
//! A debt that names such a row (C-LISTS-1) is ended by nothing. A row says
//! its item and at most one dated line of state -- its mark, or
//! `**State <YYYY-MM-DD>:**` and what stands -- in bold
//! ([`dated_marks`]): its history stays in Git and in the records it cites.
//!
//! That table's first column, Was, says in words what was dropped or
//! changed, and names its rows where a clause of it begins: the cell, and
//! each part after a comma, a colon, a semicolon or a parenthesis. A clause
//! names one id (`| M0.9 | merged into M0.28 |`), a list of them joined by
//! `and` (`M15.38 and M15.41`; a list by commas is a clause each), a run of
//! one milestone's (`M6.1-M6.4 Kanidm`, `M3.70 to M3.74`), or one in the
//! possessive (`M22.5's wlroots layer protocol`), which ends it: `M10.2
//! "backup on" and a target; M10.4 pruning`, `keepalived for virtual
//! addresses (decision 0047, M5.5)`. An id further on in a clause's words
//! is a reference, not the row the clause names (`not shipped since
//! M15.57`, `the principal built in M18.43`), and is not read as one
//! ([`Roadmap::dropped_or_changed`]). A run is kept as its bounds
//! ([`RowSet`]), its items as their digits, so that no text makes the
//! reader list more rows than it writes or count past what a number holds.

#![forbid(unsafe_code)]

pub mod done;
mod files;

use std::collections::BTreeMap;

pub use files::{Files, Unread};

/// The roadmap's directory, in the repository, from the workspace's root.
pub const DIRECTORY: &str = "docs/planning/roadmap/";

/// The roadmap's opening page: its rules, its order, and the milestones'
/// pages by their links.
pub const INDEX: &str = "docs/planning/roadmap/README.md";

/// The table of what was dropped or changed.
pub const DROPPED_OR_CHANGED: &str = "docs/planning/roadmap/dropped-or-changed.md";

/// The ledger of the shares done ([`done`]).
pub const DONE: &str = "docs/planning/roadmap/done.tsv";

/// The milestone whose page `path` is, `M<n>`: a file `M<n>.md` directly in
/// the roadmap's directory, its number in digits; none for any other path.
#[must_use]
pub fn milestone_of(path: &str) -> Option<&str> {
    let milestone = path.strip_prefix(DIRECTORY)?.strip_suffix(".md")?;
    milestone
        .strip_prefix('M')
        .is_some_and(digits)
        .then_some(milestone)
}

/// The part of the roadmap a row stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The plan: a milestone's page. A row here is the item its id names.
    Milestones,
    /// The table of what was dropped or changed, which names a milestone's
    /// row again: a row here says what became of the item, and is not it.
    DroppedOrChanged,
}

/// A page of the roadmap: its path from the workspace's root, and its
/// text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page<'t> {
    /// Its path.
    pub path: &'t str,
    /// Its text.
    pub text: &'t str,
}

/// A milestone's page: the milestone it is, `M<n>`, as its path names it
/// ([`milestone_of`]), and the page -- read once, where the page is taken
/// as a milestone's, so that no reader of the pages asks its path again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MilestonePage<'t> {
    /// The milestone, `M<n>`, as the page's file name writes it.
    pub milestone: &'t str,
    /// The page.
    pub page: Page<'t>,
}

/// The roadmap, as its pages make it: the milestones' pages, in the order
/// of their numbers, the table of what was dropped or changed, and the
/// ledger of the shares done -- each where it is given.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Roadmap<'t> {
    /// The milestones' pages, by their milestones' numbers.
    milestones: Vec<MilestonePage<'t>>,
    /// The table of what was dropped or changed.
    table: Option<Page<'t>>,
    /// The ledger of the shares done.
    done: Option<Page<'t>>,
}

impl<'t> Roadmap<'t> {
    /// The roadmap the files `files` make, each its path from the
    /// workspace's root with its text: every milestone's page
    /// ([`milestone_of`]), the table ([`DROPPED_OR_CHANGED`]) and the
    /// ledger ([`DONE`]); any other file is no part of what it reads.
    #[must_use]
    pub fn new(files: impl IntoIterator<Item = (&'t str, &'t str)>) -> Self {
        let mut roadmap = Self::default();
        for (path, text) in files {
            let page = Page { path, text };
            if let Some(milestone) = milestone_of(path) {
                roadmap.milestones.push(MilestonePage { milestone, page });
            } else if path == DROPPED_OR_CHANGED {
                roadmap.table = Some(page);
            } else if path == DONE {
                roadmap.done = Some(page);
            }
        }
        roadmap.milestones.sort_by(|left, right| {
            let number = |page: &MilestonePage<'_>| Number::read(page.milestone.get(1..)?);
            number(left)
                .cmp(&number(right))
                .then_with(|| left.page.path.cmp(right.page.path))
        });
        roadmap
    }

    /// The milestones' pages, in the order of their numbers, each with its
    /// milestone.
    #[must_use]
    pub fn pages(&self) -> &[MilestonePage<'t>] {
        &self.milestones
    }

    /// The table of what was dropped or changed, where it is given.
    #[must_use]
    pub const fn table(&self) -> Option<Page<'t>> {
        self.table
    }

    /// The ledger of the shares done, where it is given.
    #[must_use]
    pub const fn ledger(&self) -> Option<Page<'t>> {
        self.done
    }

    /// Every row of the roadmap: each milestone's page's, in the order of
    /// the pages and of their lines, then the table's.
    #[must_use]
    pub fn rows(&self) -> Vec<Row<'t>> {
        let parts = self
            .milestones
            .iter()
            .map(|milestone| (milestone.page, Part::Milestones))
            .chain(self.table.map(|page| (page, Part::DroppedOrChanged)));
        let mut rows = Vec::new();
        for (page, part) in parts {
            rows.extend(page_rows(page, part));
        }
        rows
    }

    /// Each row of the milestones that can end a debt or be named, by its
    /// id: its Days, its share done -- the ledger's, nought where the
    /// ledger has none -- and its mark; an id's first row, where one is
    /// written twice (one id, one row, is the records' rule, C-RECORDS-1).
    #[must_use]
    pub fn milestones(&self) -> BTreeMap<String, Milestone> {
        let shares = self
            .done
            .map_or_else(BTreeMap::new, |page| done::shares(page.text));
        let mut milestones = BTreeMap::new();
        for row in self.rows() {
            if row.part == Part::Milestones {
                milestones
                    .entry(row.id.to_owned())
                    .or_insert_with(|| Milestone {
                        days: row.days.map(ToOwned::to_owned),
                        share: shares.get(row.id).copied().unwrap_or(0),
                        closed: row.closed,
                    });
            }
        }
        milestones
    }

    /// The rows the table of what was dropped or changed names: on each of
    /// its lines, the ids each clause of its first cell begins with, as the
    /// module says.
    #[must_use]
    pub fn dropped_or_changed(&self) -> RowSet {
        let mut set = RowSet::default();
        for (_, _, cells) in self.table.map(table_lines).into_iter().flatten() {
            if let [_, was, ..] = cells.as_slice() {
                for clause in was.split([',', ':', ';', '(', ')']) {
                    set.runs.extend(begun(clause));
                }
            }
        }
        set
    }

    /// Each milestone's heading in its page -- a line of level one whose
    /// first word is `M` and a milestone's number, as `# M24 -- The own
    /// base` -- with its page and line.
    #[must_use]
    pub fn headings(&self) -> Vec<Heading<'t>> {
        let mut headings = Vec::new();
        for MilestonePage { page, .. } in &self.milestones {
            for (index, line) in page.text.lines().enumerate() {
                let Some(heading) = line.strip_prefix("# ") else {
                    continue;
                };
                let milestone = heading.split(' ').next().unwrap_or(heading);
                if milestone.strip_prefix('M').is_some_and(digits) {
                    headings.push(Heading {
                        milestone,
                        path: page.path,
                        line: index + 1,
                    });
                }
            }
        }
        headings
    }
}

/// A milestone's heading in a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heading<'t> {
    /// The milestone it names, `M<n>`.
    pub milestone: &'t str,
    /// The page it stands in.
    pub path: &'t str,
    /// Its line in the page, from one.
    pub line: usize,
}

/// A row of the roadmap, as its line writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row<'t> {
    /// Its id, `M<milestone>.<item>`.
    pub id: &'t str,
    /// The page it stands in.
    pub path: &'t str,
    /// Its line in the page, from one.
    pub line: usize,
    /// Its line's text.
    pub text: &'t str,
    /// The part of the roadmap it stands in.
    pub part: Part,
    /// Its Days column as written, trimmed: the third cell from its end,
    /// where the row ends with a bar and has three cells or more between
    /// its id and its last; none where it is shorter.
    pub days: Option<&'t str>,
    /// How the plan closed it without building it, by its own mark
    /// ([`Mark`]); none where it did not.
    pub closed: Option<Closed>,
}

/// How the roadmap closed a row without building it, by its own mark in
/// the row: an item dropped or changed keeps its row with the reason (the
/// roadmap's rule), opened by a mark of [`Mark`]'s words and its day in
/// bold, `**Dropped <YYYY-MM-DD>**`, and, where its work went on in other
/// rows, those rows after the mark: `**Merged <YYYY-MM-DD>** into M4.39`,
/// `**Replaced <YYYY-MM-DD>** by M18.10-M18.12`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    /// The mark's word.
    pub mark: Mark,
    /// The mark's day, as written.
    pub day: String,
    /// The rows its work went to, as the mark names them after `into` or
    /// `by`; none where it names none.
    pub to: Option<String>,
}

/// The words the roadmap closes a row with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// `Dropped`: no work of it is left.
    Dropped,
    /// `Merged`, into the rows it names.
    Merged,
    /// `Superseded`, by the rows it names.
    Superseded,
    /// `Replaced`, by the rows it names.
    Replaced,
    /// `Folded`, into the rows it names.
    Folded,
    /// `Absorbed`, by the rows it names.
    Absorbed,
}

impl Mark {
    /// Every mark, in the order of its variants.
    const ALL: [Self; 6] = [
        Self::Dropped,
        Self::Merged,
        Self::Superseded,
        Self::Replaced,
        Self::Folded,
        Self::Absorbed,
    ];

    /// The mark's word, as the roadmap writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dropped => "Dropped",
            Self::Merged => "Merged",
            Self::Superseded => "Superseded",
            Self::Replaced => "Replaced",
            Self::Folded => "Folded",
            Self::Absorbed => "Absorbed",
        }
    }

    /// What the roadmap did to the row, as a finding says it.
    #[must_use]
    pub const fn verb(self) -> &'static str {
        match self {
            Self::Dropped => "dropped",
            Self::Merged => "merged",
            Self::Superseded => "superseded",
            Self::Replaced => "replaced",
            Self::Folded => "folded",
            Self::Absorbed => "absorbed",
        }
    }
}

/// A row of the milestones as a rule that names it reads it
/// ([`Roadmap::milestones`]): its Days as written, where it has them, its
/// share done, and how the plan closed it unbuilt, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Milestone {
    /// Its Days column, trimmed ([`Row::days`]).
    pub days: Option<String>,
    /// Its share done in per cent, as the ledger says it ([`done`]);
    /// nought where the ledger names it with none.
    pub share: u8,
    /// Its mark ([`Row::closed`]).
    pub closed: Option<Closed>,
}

/// The rows of the page `page`, each in the part `part`.
fn page_rows(page: Page<'_>, part: Part) -> Vec<Row<'_>> {
    let mut rows = Vec::new();
    for (line, text, cells) in table_lines(page) {
        let [_, id, ..] = cells.as_slice() else {
            continue;
        };
        let id = id.trim();
        if !is_id(id) {
            continue;
        }
        let days = match cells.as_slice() {
            [.., days, _, last] if cells.len() >= 6 && last.is_empty() => Some(days.trim()),
            _ => None,
        };
        rows.push(Row {
            id,
            path: page.path,
            line,
            text,
            part,
            days,
            closed: closed(text),
        });
    }
    rows
}

/// The lines of the page `page` that are a table's -- their first cell
/// empty, past any indentation -- each with its line from one, its text
/// and its cells.
fn table_lines(page: Page<'_>) -> impl Iterator<Item = (usize, &str, Vec<&str>)> {
    page.text.lines().enumerate().filter_map(|(index, line)| {
        let cells = cells(line.trim());
        cells
            .first()
            .is_some_and(|first| first.is_empty())
            .then_some((index + 1, line, cells))
    })
}

/// A set of the roadmap's rows, each run of one milestone's held as its
/// bounds: what the table of what was dropped or changed names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RowSet {
    /// The runs, in the order the table names them.
    runs: Vec<Run>,
}

impl RowSet {
    /// Whether the set holds the row `id`, `M<milestone>.<item>`: a row of
    /// one of its runs, its milestone and its item counted as numbers, so
    /// that `M6.01` is `M6.1`.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        Run::single(id).is_some_and(|row| {
            self.runs.iter().any(|run| {
                run.milestone == row.milestone && run.first <= row.first && row.first <= run.last
            })
        })
    }
}

/// A run of one milestone's rows, from `M<milestone>.<first>` to
/// `M<milestone>.<last>`; one row where the two are one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// The milestone.
    milestone: Number,
    /// The first row's item.
    first: Number,
    /// The last row's item, never below the first.
    last: Number,
}

/// A number of an id, as its digits without leading zeros: ordered as the
/// numbers are, however many digits it has.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Number {
    /// How many digits it has: a number of fewer is the smaller.
    length: usize,
    /// Its digits, the first no zero but in zero itself.
    digits: String,
}

impl Number {
    /// The number the digits `text` write; none where `text` is no digits.
    fn read(text: &str) -> Option<Self> {
        if !digits(text) {
            return None;
        }
        let digits = match text.trim_start_matches('0') {
            "" => "0",
            significant => significant,
        };
        Some(Self {
            length: digits.len(),
            digits: digits.to_owned(),
        })
    }
}

impl Run {
    /// The one row `id` names: none where it is no id.
    fn single(id: &str) -> Option<Self> {
        let (milestone, item) = id.strip_prefix('M')?.split_once('.')?;
        let item = Number::read(item)?;
        Some(Self {
            milestone: Number::read(milestone)?,
            first: item.clone(),
            last: item,
        })
    }

    /// The rows `named` names: one id, or two of one milestone joined by a
    /// hyphen, `M6.1-M6.4`, the second not before the first.
    fn read(named: &str) -> Option<Self> {
        match named.split_once('-') {
            Some((first, last)) => Self::single(first)?.through(Self::single(last)?),
            None => Self::single(named),
        }
    }

    /// The rows from this run's first to `last`'s last: none where they
    /// are two milestones', or `last` ends before this run begins.
    fn through(self, last: Self) -> Option<Self> {
        (self.milestone == last.milestone && self.first <= last.last).then_some(Self {
            last: last.last,
            ..self
        })
    }
}

/// The runs the words of `clause` begin with, as the module says: ids and
/// runs joined by `and`, `to` closing a run, up to the first word that is
/// none of these, or the first row in the possessive.
fn begun(clause: &str) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut words = clause.split_whitespace().map(possessive);
    while let Some((word, possessive)) = words.next() {
        let read = match (word, runs.last()) {
            ("and", _) if !possessive => continue,
            ("to", Some(previous)) if !possessive => {
                let previous = previous.clone();
                words.next().and_then(|(last, possessive)| {
                    let run = previous.through(Run::single(last)?)?;
                    runs.pop();
                    Some((run, possessive))
                })
            }
            (word, _) => Run::read(word).map(|run| (run, possessive)),
        };
        let Some((run, possessive)) = read else {
            break;
        };
        runs.push(run);
        if possessive {
            break;
        }
    }
    runs
}

/// A word of the table's first column, without the `'s` of the possessive
/// (`M22.5's`), and whether it had one.
fn possessive(word: &str) -> (&str, bool) {
    word.strip_suffix("'s")
        .map_or((word, false), |stem| (stem, true))
}

/// The first mark in `line` that closes its row unbuilt: a word of
/// [`Mark`] and a day, in bold, `**Superseded 2026-12-16**`, and the rows
/// named after it by `into` or `by`, up to the reason that follows them --
/// in brackets, after a colon or a semicolon -- or the cell's end. A mark
/// whose day the calendar has not ([`calendar_day`]), or whose day is not
/// the whole of the rest of the bold -- `**Superseded at stage B5
/// (2026-12-23,**`, a supersession still to come -- closes nothing.
fn closed(line: &str) -> Option<Closed> {
    line.match_indices("**").find_map(|(at, _)| {
        let (word, rest) = line.get(at + 2..)?.split_once(' ')?;
        let mark = Mark::ALL.into_iter().find(|mark| mark.word() == word)?;
        let day = rest.get(..10)?;
        let after = rest.get(10..)?.strip_prefix("**")?;
        if !calendar_day(day) {
            return None;
        }
        let to = after
            .strip_prefix(" into ")
            .or_else(|| after.strip_prefix(" by "))
            .map(|named| {
                named
                    .split(['(', ':', ';', '|'])
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_end_matches(['.', ','])
                    .trim_end()
                    .to_owned()
            })
            .filter(|named| !named.is_empty());
        Some(Closed {
            mark,
            day: day.to_owned(),
            to,
        })
    })
}

/// How many marks in bold the row's line `line` holds that write a day --
/// `**State 2026-12-24:**`, `**Dropped 2026-12-20**`, `**Amended
/// 2026-12-20**` -- each a stretch from a `**` to the next, its text
/// holding a day the calendar has (`calendar_day`): a row says at most
/// one, its one dated line of state, its history being Git's. A `**`
/// inside a code span (`` `xoshiro256**` ``) is code, no bound of bold
/// (`code_spans`).
#[must_use]
pub fn dated_marks(line: &str) -> usize {
    let spans = code_spans(line);
    let bounds: Vec<usize> = line
        .match_indices("**")
        .map(|(at, _)| at)
        .filter(|at| !spans.iter().any(|&(start, end)| start <= *at && *at < end))
        .collect();
    bounds
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|&&[open, close]| {
            line.get(open + 2..close).is_some_and(|bold| {
                bold.char_indices()
                    .any(|(at, _)| bold.get(at..at + 10).is_some_and(calendar_day))
            })
        })
        .count()
}

/// The byte ranges of `line`'s code spans, as CommonMark reads them: from
/// a run of backticks to the next run of as many, the runs within; a run
/// that no run of its length follows opens none.
fn code_spans(line: &str) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (at, character) in line.char_indices() {
        if character != '`' {
            continue;
        }
        match runs.last_mut() {
            Some((start, length)) if *start + *length == at => *length += 1,
            _ => runs.push((at, 1)),
        }
    }
    let mut spans = Vec::new();
    let mut at = 0;
    while let Some(&(start, length)) = runs.get(at) {
        let closing = runs
            .iter()
            .enumerate()
            .skip(at + 1)
            .find(|(_, (_, other))| *other == length);
        match closing {
            Some((close, &(end, _))) => {
                spans.push((start, end + length));
                at = close + 1;
            }
            None => at += 1,
        }
    }
    spans
}

/// Whether `text` is a day the calendar has, written `YYYY-MM-DD`: four
/// digits, a hyphen, two, a hyphen, two, and a date of the proleptic
/// Gregorian calendar as jiff's civil date holds one.
fn calendar_day(text: &str) -> bool {
    if text.len() != 10
        || !text.bytes().enumerate().all(|(at, byte)| {
            if at == 4 || at == 7 {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return false;
    }
    text.parse::<jiff::civil::Date>().is_ok()
}

/// The share done that `done` says, in per cent: a whole number
/// from 0 to 100, written in digits alone; none where it is anything else
/// -- a word, a sign, a fraction, past 100.
#[must_use]
pub fn share(done: &str) -> Option<u8> {
    if !digits(done) {
        return None;
    }
    done.parse().ok().filter(|share| *share <= 100)
}

/// The cells of the table row `line`: its text cut at every bar that does
/// not follow a backslash -- the empty text before a leading bar and after
/// a closing one among them.
fn cells(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0;
    let mut previous = None;
    for (at, character) in line.char_indices() {
        if character == '|' && previous != Some('\\') {
            cells.extend(line.get(start..at));
            start = at + 1;
        }
        previous = Some(character);
    }
    cells.extend(line.get(start..));
    cells
}

/// The columns a row's line `line` holds: its cells between its first and
/// its last bar, cut at every bar no backslash escapes (`cells`). A
/// milestone's row holds four, `| <id> | <item> | <days> | <source> |`:
/// one more is what the rows held before the ledger, a Done among them,
/// or a bar an item left unescaped -- a share is the landing's statement,
/// in the ledger ([`DONE`]), never a row's, and a bar in an item is `\|`.
#[must_use]
pub fn columns(line: &str) -> usize {
    let cells = cells(line.trim());
    let opened = cells.first().is_some_and(|cell| cell.is_empty());
    let closed = cells.len() > 1 && cells.last().is_some_and(|cell| cell.is_empty());
    cells
        .len()
        .saturating_sub(usize::from(opened) + usize::from(closed))
}

/// Whether `text` is a roadmap row's id: `M`, the milestone, a point and
/// the item, each in digits (CONTRIBUTING §8, "An index's id names one
/// row").
#[must_use]
pub fn is_id(text: &str) -> bool {
    text.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, item)| digits(milestone) && digits(item))
}

/// Whether `text` is one digit or more and nothing else.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests;
