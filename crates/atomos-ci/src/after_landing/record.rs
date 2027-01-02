// SPDX-License-Identifier: Apache-2.0

//! develop's record: every test each run of the `after-landing` tier ran on a
//! tree of `develop`, how it came out, its failure's signature in the one
//! normal form (`atomos_conformance::quarantine::signature`, decision
//! 0358), its time and its level, and each move of a level -- an
//! [`Event`] -- found over it ([`super::events`]). It is the proof a red's
//! course reads ("develop fails the same test, the same way, without the
//! change"; "develop is slow there too"; 01-redcourse) and the rate
//! decision 0343's test compares with.
//!
//! The record is a directory the caller names: its tables, each read and
//! written by its [`Form`] alone, its columns declared in its header as
//! the repository's lists declare theirs (`# kind: data`, `# columns:`;
//! §13a, C-FORMATS-3), a row a line, tab-separated. A line that is no row
//! of its form, or a column that does not read, refuses the record, named
//! by its file and line, for the duty to mend: nothing is read past it or
//! written over it. The free texts its rows hold carry no tab and no
//! line's end -- a test's identity, a host's key, a commit, and a
//! failure's signature in its one normal form
//! ([`atomos_conformance::quarantine::normalised`], whose control
//! characters are spaces) -- so a row is written as it is or refused:
//!
//! - [`TESTS`]: `tree test outcome signature seconds level when host`. A
//!   test of a test program is named by the lists' one identity,
//!   `<crate>/<target>/<test>`, and comes out `passed`, `failed` or
//!   `ignored`, or `unnamed` where its program failed naming no test; a
//!   job of the run is named `job:<stage>/<name>` and comes out as the
//!   run's events say (`passed`, `skipped`, `failed`, `overran`, ...); a
//!   timed row -- a stage, a step or a test program as the machine's
//!   history keeps it -- is named as the history names it, its outcome
//!   the judge's word for the run (`ok`, `high`, `moved`, `slow`, ...),
//!   its seconds the clock's and its level the one it was judged by
//!   (decision 0358 rule 3: a level is a host's and a tier's, so the host
//!   is the row's last column). A field that says nothing is `-`.
//! - [`EVENTS`]: `when kind name host tier old new factor from to` -- a
//!   level that moved, up (`slower`) or down (`gain`), the trees of the
//!   last run at the old level and the first at the new.
//! - [`RUNS`]: `tree base started ended outcome` -- each run of the tier,
//!   the tree it judged, the tree its landed range began after, and how
//!   it came out: `passed`, `failed`, `cut` where it ran past its wall,
//!   or `unjudged` where no stage started or the tree could not be laid
//!   ([`super::Outcome`]).
//!
//! The mutation job, which judges each landed range's mutants below the
//! judging run ([`super::mutants`]), keeps two tables of its own, which
//! it alone reads and writes -- the judging run and it never write
//! another's table, so that neither replaces what the other wrote while
//! it ran:
//!
//! - [`MUTATIONS`]: each of its runs, as [`RUNS`] holds the tier's: the
//!   tree the range ends on and the tree it began after, and whether it
//!   came to a verdict on every mutant of the range (`whole`);
//! - [`SURVIVORS`]: `tree base file line column mutation culprit lane
//!   when` -- each mutant of the core's lines a landed range changed that
//!   survived `develop`'s tests at the tree the range ends on, the range
//!   beginning after `base`: named by its file, line, column and change,
//!   the commit of the range that last changed its line -- its culprit,
//!   which no bisect looks for -- and the lane that landed that commit,
//!   `-` where the record's batches name none.
//!
//! Rows older than [`KEPT_FOR`] are dropped as a run adds its own: the
//! longest a reader asks of it is the seven days of a quarantine's term
//! (Q-643) and the 72 hours a mend is watched after it lands (landingdesign
//! §3.5), with the week of a release's span beside them. The mutation
//! job's newest run judged whole in `mutations.tsv` is kept however old
//! until a whole run follows it, since its next range begins after it. Each
//! table is replaced whole, so that a reader meets the old or the new.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_tsv::{Form, Refused, Undeclared, Unwritable};

use crate::continuous::mutants::Mutant;

/// The table of every test's run.
pub const TESTS: &str = "tests.tsv";

/// The table of the levels that moved.
pub const EVENTS: &str = "events.tsv";

/// The table of the tier's runs.
pub const RUNS: &str = "runs.tsv";

/// The table of the mutation job's runs ([`MUTATIONS_FORM`]).
pub const MUTATIONS: &str = "mutations.tsv";

/// The table of the mutants that survived.
pub const SURVIVORS: &str = "survivors.tsv";

/// The form of [`TESTS`].
pub const TESTS_FORM: Form<8> = Form::new([
    "tree",
    "test",
    "outcome",
    "signature",
    "seconds",
    "level",
    "when",
    "host",
]);

/// The form of [`EVENTS`].
pub const EVENTS_FORM: Form<10> = Form::new([
    "when", "kind", "name", "host", "tier", "old", "new", "factor", "from", "to",
]);

/// The form of [`RUNS`].
pub const RUNS_FORM: Form<5> = Form::new(["tree", "base", "started", "ended", "outcome"]);

/// The form of [`MUTATIONS`]: [`RUNS_FORM`]'s, and whether the run came
/// to a verdict on every mutant of its range ([`MutationRow::whole`]).
pub const MUTATIONS_FORM: Form<6> =
    Form::new(["tree", "base", "started", "ended", "outcome", "whole"]);

/// The form of [`SURVIVORS`].
pub const SURVIVORS_FORM: Form<9> = Form::new([
    "tree", "base", "file", "line", "column", "mutation", "culprit", "lane", "when",
]);

/// How long a row is kept: fourteen days, in seconds.
pub const KEPT_FOR: u64 = 14 * 24 * 60 * 60;

/// What a field that says nothing holds.
pub const UNSAID: &str = "-";

/// One run of one test on a tree of `develop`.
#[derive(Debug, Clone, PartialEq)]
pub struct TestRow {
    /// The tree: the commit of `develop` the run judged.
    pub tree: String,
    /// The test, by its identity, a job's name, or a timed row's name.
    pub test: String,
    /// How it came out.
    pub outcome: String,
    /// Its failure's signature in its normal form, where it failed and
    /// said where.
    pub signature: Option<String>,
    /// What it took of the clock, where it was timed.
    pub seconds: Option<f64>,
    /// The level it was judged by, in seconds, where it had one.
    pub level: Option<f64>,
    /// When the run ended, in seconds since the epoch.
    pub when: u64,
    /// The machine it ran on, by its key.
    pub host: String,
}

/// A level that moved.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// When it was found, in seconds since the epoch.
    pub when: u64,
    /// `slower`, or `gain`.
    pub kind: String,
    /// The test, stage or step whose level moved.
    pub name: String,
    /// The machine it moved on.
    pub host: String,
    /// The tier.
    pub tier: String,
    /// The level before, in seconds.
    pub old: f64,
    /// The level now, in seconds.
    pub new: f64,
    /// The tree of the last run at the old level.
    pub from: String,
    /// The tree of the first run at the new level.
    pub to: String,
}

impl Event {
    /// How many times the old level the new is.
    #[must_use]
    pub fn factor(&self) -> f64 {
        if self.old > 0.0 {
            self.new / self.old
        } else {
            f64::INFINITY
        }
    }
}

/// One run of the tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    /// The tree it judged.
    pub tree: String,
    /// The tree its landed range began after: the last tree judged
    /// before it, or `-` for the first run.
    pub base: Option<String>,
    /// When it started, in seconds since the epoch.
    pub started: u64,
    /// When it ended, in seconds since the epoch.
    pub ended: u64,
    /// `passed`, `failed`, `cut` or `unjudged`.
    pub outcome: String,
}

impl RunRow {
    /// Whether the run judged its tree: it passed or failed, never cut at
    /// its wall or unjudged. Only such a run's tree begins the next
    /// run's range.
    #[must_use]
    pub fn judged(&self) -> bool {
        matches!(self.outcome.as_str(), "passed" | "failed")
    }
}

/// One run of the mutation job over a landed range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationRow {
    /// The run: the tree the range ends on, the tree it began after, when
    /// it ran and how it came out.
    pub run: RunRow,
    /// Whether it came to a verdict on every mutant of its range -- it
    /// passed, or its one unit's results say so ([`crate::mutation::WHOLE`])
    /// -- never where a copy was cut short, its baseline failed or it was
    /// cut at its wall, whatever survivors it named meanwhile: only such a
    /// run's tree begins the next run's range.
    pub whole: bool,
}

impl MutationRow {
    /// The row's columns, as its table writes them.
    #[must_use]
    pub fn columns(&self) -> [String; 6] {
        let [tree, base, started, ended, outcome] = self.run.columns();
        [tree, base, started, ended, outcome, self.whole.to_string()]
    }

    /// The row of `columns`, on `line` of `path`.
    ///
    /// # Errors
    ///
    /// A column does not read.
    pub fn read(path: &Path, line: usize, columns: [String; 6]) -> Result<Self, Error> {
        let [tree, base, started, ended, outcome, whole] = columns;
        Ok(Self {
            whole: parsed(path, line, "whole", &whole)?,
            run: RunRow::read(path, line, [tree, base, started, ended, outcome])?,
        })
    }
}

/// A mutant of the core's lines a landed range changed that survived
/// `develop`'s tests at the tree the range ends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivorRow {
    /// The tree: the commit of `develop` the range ends on.
    pub tree: String,
    /// The tree the range began after.
    pub base: String,
    /// The mutant: its file, line, column and change.
    pub mutant: Mutant,
    /// The commit of the range that last changed the mutant's line, where
    /// one did.
    pub culprit: Option<String>,
    /// The lane that landed the culprit, where the record's batches name
    /// one.
    pub lane: Option<String>,
    /// When it was found, in seconds since the epoch.
    pub when: u64,
}

/// Why the record could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A table could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The table.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A table's header declares other columns than its reader's form.
    #[error("{} is no table of its reader's form", path.display())]
    Form {
        /// The table.
        path: PathBuf,
        /// Why.
        #[source]
        why: Undeclared,
    },
    /// A line of a table is no row of its form.
    #[error("{} holds a line that is no row: the duty's to mend", path.display())]
    Refused {
        /// The table.
        path: PathBuf,
        /// The line, and why.
        #[source]
        refused: Refused,
    },
    /// A column of a row does not read.
    #[error(
        "{} line {line}: the column `{column}` holds {value:?}, which does not read: the duty's to \
         mend",
        path.display()
    )]
    Field {
        /// The table.
        path: PathBuf,
        /// The line, counting from one.
        line: usize,
        /// The column.
        column: &'static str,
        /// What it holds.
        value: String,
    },
    /// A row cannot be written in its table's form.
    #[error("a row of {} cannot be written", path.display())]
    Unwritable {
        /// The table.
        path: PathBuf,
        /// Why.
        #[source]
        why: Unwritable,
    },
    /// A table could not be written.
    #[error("{} could not be written", path.display())]
    Written {
        /// The table.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The header of a table of `form`: its kind and its columns.
#[must_use]
pub fn header<const N: usize>(form: &Form<N>) -> String {
    format!("# kind: data\n# columns:\t{}", form.names().join("\t"))
}

/// The rows of the table at `path`, read by `form`, each with its line:
/// none where the table is not there yet.
///
/// # Errors
///
/// The table could not be read, declares other columns, or holds a line
/// that is no row.
pub fn rows_of<const N: usize>(
    path: &Path,
    form: &Form<N>,
) -> Result<Vec<(usize, [String; N])>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(Error::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    form.declared(&text).map_err(|why| Error::Form {
        path: path.to_owned(),
        why,
    })?;
    form.rows(&text)
        .map(|row| {
            row.map(|fields| (fields.line, fields.values.map(str::to_owned)))
                .map_err(|refused| Error::Refused {
                    path: path.to_owned(),
                    refused,
                })
        })
        .collect()
}

/// The column `column` of the row on `line` of `path`, `value`, read as a
/// `T`; or why not.
///
/// # Errors
///
/// [`Error::Field`]: it does not read as one.
pub fn parsed<T: FromStr>(
    path: &Path,
    line: usize,
    column: &'static str,
    value: &str,
) -> Result<T, Error> {
    value.parse().map_err(|_| Error::Field {
        path: path.to_owned(),
        line,
        column,
        value: value.to_owned(),
    })
}

/// The table at `path` replaced whole by `rows`, each written by `form`
/// under its header.
///
/// # Errors
///
/// A row cannot be written in the form, or the table could not be
/// written.
pub fn table_written<const N: usize>(
    path: &Path,
    form: &Form<N>,
    rows: &[[String; N]],
) -> Result<(), Error> {
    let mut text = header(form);
    text.push('\n');
    for row in rows {
        let line = form
            .write(row.each_ref().map(String::as_str))
            .map_err(|why| Error::Unwritable {
                path: path.to_owned(),
                why,
            })?;
        text.push_str(&line);
        text.push('\n');
    }
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|source| Error::Written {
        path: path.to_owned(),
        source,
    })
}

/// A number of seconds as a row writes it: tenths, as the history.
fn seconds(value: Option<f64>) -> String {
    value.map_or_else(|| UNSAID.to_owned(), |value| format!("{value:.1}"))
}

/// A field read back: none for [`UNSAID`].
fn said(field: &str) -> Option<&str> {
    (field != UNSAID).then_some(field)
}

/// A field of seconds read back: none for [`UNSAID`], or a finite number.
fn number(
    path: &Path,
    line: usize,
    column: &'static str,
    value: &str,
) -> Result<Option<f64>, Error> {
    said(value)
        .map(|text| {
            parsed::<f64>(path, line, column, text).and_then(|number| {
                if number.is_finite() {
                    Ok(number)
                } else {
                    Err(Error::Field {
                        path: path.to_owned(),
                        line,
                        column,
                        value: text.to_owned(),
                    })
                }
            })
        })
        .transpose()
}

impl TestRow {
    /// The row's columns, as its table writes them.
    #[must_use]
    pub fn columns(&self) -> [String; 8] {
        [
            self.tree.clone(),
            self.test.clone(),
            self.outcome.clone(),
            self.signature.clone().unwrap_or_else(|| UNSAID.to_owned()),
            seconds(self.seconds),
            seconds(self.level),
            self.when.to_string(),
            self.host.clone(),
        ]
    }

    /// The row of `columns`, on `line` of `path`.
    ///
    /// # Errors
    ///
    /// A column does not read.
    pub fn read(path: &Path, line: usize, columns: [String; 8]) -> Result<Self, Error> {
        let [tree, test, outcome, signature, seconds, level, when, host] = columns;
        Ok(Self {
            seconds: number(path, line, "seconds", &seconds)?,
            level: number(path, line, "level", &level)?,
            when: parsed(path, line, "when", &when)?,
            signature: said(&signature).map(str::to_owned),
            tree,
            test,
            outcome,
            host,
        })
    }
}

impl Event {
    /// The row's columns, as its table writes them.
    #[must_use]
    pub fn columns(&self) -> [String; 10] {
        [
            self.when.to_string(),
            self.kind.clone(),
            self.name.clone(),
            self.host.clone(),
            self.tier.clone(),
            format!("{:.1}", self.old),
            format!("{:.1}", self.new),
            format!("{:.2}", self.factor()),
            self.from.clone(),
            self.to.clone(),
        ]
    }

    /// The row of `columns`, on `line` of `path`.
    ///
    /// # Errors
    ///
    /// A column does not read.
    pub fn read(path: &Path, line: usize, columns: [String; 10]) -> Result<Self, Error> {
        let [when, kind, name, host, tier, old, new, _factor, from, to] = columns;
        Ok(Self {
            when: parsed(path, line, "when", &when)?,
            old: parsed(path, line, "old", &old)?,
            new: parsed(path, line, "new", &new)?,
            kind,
            name,
            host,
            tier,
            from,
            to,
        })
    }
}

impl SurvivorRow {
    /// The row's columns, as its table writes them.
    #[must_use]
    pub fn columns(&self) -> [String; 9] {
        let or_unsaid = |field: &Option<String>| field.clone().unwrap_or_else(|| UNSAID.to_owned());
        [
            self.tree.clone(),
            self.base.clone(),
            self.mutant.path.clone(),
            self.mutant.line.to_string(),
            self.mutant.column.to_string(),
            self.mutant.mutation.clone(),
            or_unsaid(&self.culprit),
            or_unsaid(&self.lane),
            self.when.to_string(),
        ]
    }

    /// The row of `columns`, on `line` of `path`.
    ///
    /// # Errors
    ///
    /// A column does not read.
    pub fn read(path: &Path, line: usize, columns: [String; 9]) -> Result<Self, Error> {
        let [
            tree,
            base,
            file,
            at,
            column,
            mutation,
            culprit,
            landed_by,
            when,
        ] = columns;
        Ok(Self {
            mutant: Mutant {
                line: parsed(path, line, "line", &at)?,
                column: parsed(path, line, "column", &column)?,
                path: file,
                mutation,
            },
            culprit: said(&culprit).map(str::to_owned),
            lane: said(&landed_by).map(str::to_owned),
            when: parsed(path, line, "when", &when)?,
            tree,
            base,
        })
    }
}

impl RunRow {
    /// The row's columns, as its table writes them.
    #[must_use]
    pub fn columns(&self) -> [String; 5] {
        [
            self.tree.clone(),
            self.base.clone().unwrap_or_else(|| UNSAID.to_owned()),
            self.started.to_string(),
            self.ended.to_string(),
            self.outcome.clone(),
        ]
    }

    /// The row of `columns`, on `line` of `path`.
    ///
    /// # Errors
    ///
    /// A column does not read.
    pub fn read(path: &Path, line: usize, columns: [String; 5]) -> Result<Self, Error> {
        let [tree, base, started, ended, outcome] = columns;
        Ok(Self {
            started: parsed(path, line, "started", &started)?,
            ended: parsed(path, line, "ended", &ended)?,
            base: said(&base).map(str::to_owned),
            tree,
            outcome,
        })
    }
}

/// The record, as read from its directory.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Record {
    /// Every test's run, the oldest first.
    pub tests: Vec<TestRow>,
    /// Every level that moved, the oldest first.
    pub events: Vec<Event>,
    /// Every run of the tier, the oldest first.
    pub runs: Vec<RunRow>,
}

/// The rows of the table `name` in `directory`, read by `form` and each
/// made a row by `read`.
///
/// # Errors
///
/// The table could not be read, declares other columns, or holds a line
/// that is no row or a column that does not read.
pub fn table<const N: usize, T>(
    directory: &Path,
    name: &str,
    form: &Form<N>,
    read: impl Fn(&Path, usize, [String; N]) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let path = directory.join(name);
    rows_of(&path, form)?
        .into_iter()
        .map(|(line, columns)| read(&path, line, columns))
        .collect()
}

/// The record in `directory`; an empty one where it holds no table yet.
///
/// # Errors
///
/// A table could not be read, is of another form, or holds a line that
/// is no row or a column that does not read: the record is refused, the
/// line named, rather than read past it.
pub fn read(directory: &Path) -> Result<Record, Error> {
    Ok(Record {
        tests: table(directory, TESTS, &TESTS_FORM, TestRow::read)?,
        events: table(directory, EVENTS, &EVENTS_FORM, Event::read)?,
        runs: table(directory, RUNS, &RUNS_FORM, RunRow::read)?,
    })
}

impl Record {
    /// The record as kept at `now`: every row of [`KEPT_FOR`] or younger.
    #[must_use]
    pub fn kept_at(mut self, now: u64) -> Self {
        let young = |when: u64| now.saturating_sub(when) <= KEPT_FOR;
        self.tests.retain(|row| young(row.when));
        self.events.retain(|event| young(event.when));
        self.runs.retain(|run| young(run.ended));
        self
    }

    /// The tree the last run judged: where the next run's landed range
    /// begins after. A run cut at its wall, or unjudged, judged nothing
    /// whole, and is passed over.
    #[must_use]
    pub fn last_judged(&self) -> Option<&RunRow> {
        self.runs.iter().rev().find(|run| run.judged())
    }

    /// The rows of the tree `tree`, by test.
    #[must_use]
    pub fn of_tree(&self, tree: &str) -> BTreeMap<&str, &TestRow> {
        self.tests
            .iter()
            .filter(|row| row.tree == tree)
            .map(|row| (row.test.as_str(), row))
            .collect()
    }

    /// The record written whole into `directory`, every table replaced.
    ///
    /// # Errors
    ///
    /// A row cannot be written in its form, or a table could not be
    /// written.
    pub fn write(&self, directory: &Path) -> Result<(), Error> {
        let tests: Vec<[String; 8]> = self.tests.iter().map(TestRow::columns).collect();
        let events: Vec<[String; 10]> = self.events.iter().map(Event::columns).collect();
        let runs: Vec<[String; 5]> = self.runs.iter().map(RunRow::columns).collect();
        table_written(&directory.join(TESTS), &TESTS_FORM, &tests)?;
        table_written(&directory.join(EVENTS), &EVENTS_FORM, &events)?;
        table_written(&directory.join(RUNS), &RUNS_FORM, &runs)
    }
}

#[cfg(test)]
mod tests {
    use super::{Event, Record, RunRow, TestRow, read};

    fn test(tree: &str, test: &str, outcome: &str, when: u64) -> TestRow {
        TestRow {
            tree: tree.to_owned(),
            test: test.to_owned(),
            outcome: outcome.to_owned(),
            signature: (outcome == "failed").then(|| "src/a.rs:3: left != right".to_owned()),
            seconds: None,
            level: None,
            when,
            host: "build5".to_owned(),
        }
    }

    fn event(old: f64) -> Event {
        Event {
            when: 200,
            kind: "slower".to_owned(),
            name: "affected".to_owned(),
            host: "build5".to_owned(),
            tier: "after-landing".to_owned(),
            old,
            new: 31.4,
            from: "c1".to_owned(),
            to: "c2".to_owned(),
        }
    }

    fn run(tree: &str, outcome: &str, ended: u64) -> RunRow {
        RunRow {
            tree: tree.to_owned(),
            base: None,
            started: ended,
            ended,
            outcome: outcome.to_owned(),
        }
    }

    /// Verifies: the record of the study landingdesign §3.5 (`tree test
    /// outcome signature seconds level when`, and the host of decision
    /// 0358 rule 3), each table read and written by its form. Technique:
    /// round trip of every table, every field said and unsaid. Oracle: the
    /// tables' headers, as the repository's lists declare theirs, and
    /// identity of what is read back.
    #[test]
    fn the_record_is_written_and_read_back_whole() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let mut timed = test("c2", "affected", "moved", 200);
        timed.seconds = Some(31.4);
        timed.level = Some(12.0);
        let mut second = run("c2", "failed", 200);
        second.base = Some("c1".to_owned());
        let record = Record {
            tests: vec![
                test("c1", "a/lib/t", "passed", 100),
                timed,
                test("c2", "a/lib/t", "failed", 200),
            ],
            events: vec![event(12.0)],
            runs: vec![run("c1", "passed", 100), second],
        };
        record.write(directory.path()).expect("written");
        assert_eq!(read(directory.path()).expect("read"), record);
        let text = std::fs::read_to_string(directory.path().join(super::TESTS)).expect("read");
        assert!(text.starts_with(
            "# kind: data\n# columns:\ttree\ttest\toutcome\tsignature\tseconds\tlevel\twhen\thost\n\
             c1\ta/lib/t\tpassed\t-\t-\t-\t100\tbuild5\n\
             c2\taffected\tmoved\t-\t31.4\t12.0\t200\tbuild5\n"
        ));
        let events = std::fs::read_to_string(directory.path().join(super::EVENTS)).expect("read");
        assert!(
            events.ends_with(
                "200\tslower\taffected\tbuild5\tafter-landing\t12.0\t31.4\t2.62\tc1\tc2\n"
            )
        );
        let back = read(directory.path()).expect("read");
        assert_eq!(back.last_judged().map(|run| run.tree.as_str()), Some("c2"));
        assert_eq!(
            back.of_tree("c1").keys().copied().collect::<Vec<_>>(),
            ["a/lib/t"]
        );
    }

    /// Verifies: a record holds fourteen days, and neither an unjudged run
    /// nor one cut at its wall begins a range (review posttier finding 2).
    /// Technique: boundary at the fourteenth day; partition of the runs'
    /// outcomes. Oracle: the record's kept span (the module's words) and
    /// the coordinator's addendum of 12-28 05:19 point 2.
    #[test]
    fn the_record_keeps_fourteen_days_and_passes_over_a_run_that_judged_nothing_whole() {
        let day = 24 * 60 * 60;
        let now = 100 * day;
        let record = Record {
            tests: vec![
                test("old", "a/lib/t", "passed", now - 14 * day - 1),
                test("edge", "a/lib/t", "passed", now - 14 * day),
            ],
            runs: vec![
                run("edge", "failed", now - day),
                run("cut", "cut", now),
                run("next", "unjudged", now),
            ],
            ..Record::default()
        }
        .kept_at(now);
        assert_eq!(record.tests.len(), 1);
        assert_eq!(record.tests[0].tree, "edge");
        assert_eq!(
            record.last_judged().map(|run| run.tree.as_str()),
            Some("edge")
        );
        assert!(run("p", "passed", 1).judged() && !run("c", "cut", 1).judged());
    }

    /// Verifies: a record whose table holds a line that is no row, or a
    /// column that does not read, is refused, the line named -- never read
    /// past or written over (review posttier finding 8, coretech-r53
    /// B53-4) -- a table of another form is refused, and a directory
    /// without tables is an empty record. Technique: error guessing over
    /// the tables' forms, each line a breaker with a good line as its
    /// control. Oracle: §13a (a header declares the columns; nothing reads
    /// two forms before 1.0, decision 0082); detect and warn, never repair.
    #[test]
    fn a_broken_line_refuses_the_record_and_names_its_line() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(read(directory.path()).expect("read"), Record::default());
        let header = super::header(&super::TESTS_FORM);
        let good = "c1\ta/lib/t\tpassed\t-\t-\t-\t100\tbuild5";
        let tests = directory.path().join(super::TESTS);
        std::fs::write(&tests, format!("{header}\n{good}\n")).expect("written");
        assert_eq!(read(directory.path()).expect("read").tests.len(), 1);
        for (broken, said) in [
            ("c1\tbroken", "line 4 has no column `outcome`"),
            (
                "c1\ta/lib/u\tpassed\t-\tmany\t-\t100\tbuild5",
                "line 4: the column `seconds` holds \"many\"",
            ),
            (
                "c1\ta/lib/u\tpassed\t-\tinf\t-\t100\tbuild5",
                "line 4: the column `seconds` holds \"inf\"",
            ),
            (
                "c1\ta/lib/u\tpassed\t-\t-\t-\tsoon\tbuild5",
                "line 4: the column `when` holds \"soon\"",
            ),
        ] {
            std::fs::write(&tests, format!("{header}\n{good}\n{broken}\n")).expect("written");
            let refused = read(directory.path()).expect_err("refused");
            let words = atomos_error::said(&refused);
            assert!(
                words.contains(said) && words.contains("tests.tsv"),
                "{words}"
            );
        }
        std::fs::write(&tests, format!("{header}\n")).expect("written");
        let runs = directory.path().join(super::RUNS);
        for broken in ["c1\t-\tlater\t1\tpassed", "c1\t-\t1\tlater\tpassed"] {
            std::fs::write(
                &runs,
                format!("{}\n{broken}\n", super::header(&super::RUNS_FORM)),
            )
            .expect("written");
            assert!(read(directory.path()).is_err(), "{broken}");
        }
        std::fs::write(&runs, "tree\tbase\n").expect("written");
        let refused = read(directory.path()).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("no table of its reader's form"),
            "{refused:?}"
        );
        std::fs::remove_file(&runs).expect("removed");
        let events = directory.path().join(super::EVENTS);
        for broken in [
            "x\tslower\ta\th\tt\t1.0\t2.0\t2.00\tc1\tc2",
            "1\tslower\ta\th\tt\tx\t2.0\t2.00\tc1\tc2",
            "1\tslower\ta\th\tt\t1.0\tx\t2.00\tc1\tc2",
        ] {
            std::fs::write(
                &events,
                format!("{}\n{broken}\n", super::header(&super::EVENTS_FORM)),
            )
            .expect("written");
            assert!(read(directory.path()).is_err(), "{broken}");
        }
        // A table that cannot be read; a record that cannot be written,
        // nor a row of a column a form cannot hold.
        std::fs::remove_file(&events).expect("removed");
        std::fs::create_dir(&runs).expect("made");
        assert!(read(directory.path()).is_err());
        let file = directory.path().join("a file");
        std::fs::write(&file, "").expect("written");
        assert!(Record::default().write(&file).is_err());
        let other = tempfile::tempdir().expect("a directory of the test's own");
        let tabbed = Record {
            tests: vec![test("c1", "a\tb", "passed", 1)],
            ..Record::default()
        };
        let refused = tabbed.write(other.path()).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("cannot be written"),
            "{refused:?}"
        );
        // A level of nothing before: a factor beyond every number.
        assert!(event(0.0).factor().is_infinite());
    }
}
