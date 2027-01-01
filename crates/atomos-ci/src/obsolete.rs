// SPDX-License-Identifier: Apache-2.0

//! The tests of what is on its way out (CONTRIBUTING §9; the owner,
//! D-20261224-0210; [`atomos_conformance::obsolete`]): the contract stage's
//! job over `ci/obsolete.tsv`, and what a run leaves out by it.
//!
//! The job reads the list from the index and judges every row by the facts
//! the rule names: the index's tests and its base's, the base's
//! specification, decisions and roadmap, and each row's first day -- the
//! author's day of the first commit whose list holds the row's name, as
//! Git's history says it, a day a rebase or a pick keeps; a row no commit
//! wrote yet is today's. A row the rule refuses fails the job.
//!
//! A run leaves out what [`left_out`] says: the tests of every row the rule
//! admits whose day has not passed, judged the same way as the run starts,
//! so that no run leaves out what the job would refuse -- a run of named
//! stages without the contract stage among them too. Each job that runs
//! test programs is handed libtest's `--skip` and each test's full name in
//! [`VARIABLE`], one word a line, and the run says each test it leaves out
//! by its number, its name and its row, in its events and in its summary.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use atomos_conformance::obsolete::class::requirements;
use atomos_conformance::obsolete::inventory::Inventory;
use atomos_conformance::obsolete::{
    Entry, Facts, LIST, Left, PLACES, Records, judged, left, read, skips,
};
use atomos_conformance::{Day, Tree};
use atomos_output::Summary;

use crate::base;
use crate::model::Stage;
use crate::plan::{Job, Plan, Work};
use crate::repository;
use crate::run::Outcome;

/// The variable a job that runs test programs reads the words it hands
/// every program from: `--skip` and a test's full name, one word a line.
pub const VARIABLE: &str = "ATOMOS_CI_LEFT_OUT";

/// The variable the coverage stage reads each left-out test from with its
/// row, to run each row's tests in a pass of their own: a line a test, the
/// row's name, a tab, the test's full name.
pub const ROWS_VARIABLE: &str = "ATOMOS_CI_LEFT_OUT_ROWS";

atomos_error::error! {
    /// Why the list or what it is judged by could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// Git could not say the index, a tree or the list's history.
        #[error("the repository could not be read")]
        Repository(#[from] repository::Error),
        /// The change has no base to judge the list against.
        #[error("the change has no base to compare with")]
        Baseless(#[from] base::Baseless),
        /// The index holds no list: it moved, or the tree is not the
        /// repository's.
        #[error("{LIST} is not in the index: a list the run reads is never taken as empty")]
        Absent,
        /// The repository's history is cut: no row's first commit can be known.
        #[error(
            "the repository is shallow: a row's first commit cannot be read from a cut history -- \
             fetch it whole (git fetch --unshallow)"
        )]
        Shallow,
        /// Rows of the list do not read.
        #[error("{LIST} does not read: {}", .0.join("; "))]
        Unread(Vec<String>),
    }
}

/// The list's rows and the facts they are judged by.
struct Gathered {
    entries: Vec<Entry>,
    entered: BTreeMap<String, Day>,
    tree: Inventory,
    base: Inventory,
    requirements: BTreeMap<String, atomos_conformance::obsolete::class::Requirement>,
    records: Records,
    today: Day,
}

impl Gathered {
    /// The facts, borrowed.
    fn facts(&self) -> Facts<'_> {
        Facts {
            today: self.today,
            entered: &self.entered,
            tree: &self.tree,
            base: &self.base,
            requirements: &self.requirements,
            records: &self.records,
        }
    }
}

/// The list of the repository at `root` and what it is judged by on
/// `today`, against the base `named`, or the one Git's history says.
///
/// # Errors
///
/// Git could not say the base, read a tree or the list's history; the list
/// is not in the index, or does not read.
fn gathered(root: &Path, named: Option<&str>, today: Day) -> Result<Gathered, Error> {
    let listed = repository::index(root, &[LIST])?;
    let text = listed.file(LIST).ok_or(Error::Absent)?;
    let entries = read(&String::from_utf8_lossy(text)).map_err(|wrong| {
        Error::Unread(
            wrong
                .iter()
                .map(|(line, why)| format!("{LIST}:{line}: {why}"))
                .collect(),
        )
    })?;
    if entries.is_empty() {
        // Nothing to judge: the base's trees are not read for an empty
        // list, the list as it stands nearly always.
        return Ok(Gathered {
            entries,
            entered: BTreeMap::new(),
            tree: Inventory::default(),
            base: Inventory::default(),
            requirements: BTreeMap::new(),
            records: Records::default(),
            today,
        });
    }
    // The crates and the records, read only for a list that has rows.
    let tree = repository::index(root, PLACES)?;
    // The base the run said ([`base::resolved`]); nothing before it where
    // there is none, the history's start.
    let base = match base::resolved(root, named)?.commit() {
        Some(commit) => repository::committed(root, commit, PLACES)?,
        None => Tree::new(),
    };
    Ok(Gathered {
        entered: entered(root)?,
        tree: Inventory::read(&tree),
        base: Inventory::read(&base),
        requirements: requirements(&base),
        records: Records::read(&base),
        entries,
        today,
    })
}

/// Each name the list's history holds, with the author's day, in UTC, of
/// the first commit whose list holds it: the earliest, wherever the history
/// merges, every side of a merge followed.
///
/// # Errors
///
/// Git could not say the history, or a list of it; the repository is
/// shallow, its history cut.
fn entered(root: &Path) -> Result<BTreeMap<String, Day>, Error> {
    // A repository with no commit yet has no history of the list.
    if repository::asked(root, &["rev-parse", "--verify", "--quiet", "HEAD"], None).is_err() {
        return Ok(BTreeMap::new());
    }
    let shallow = repository::asked(root, &["rev-parse", "--is-shallow-repository"], None)?;
    if String::from_utf8_lossy(&shallow).trim() != "false" {
        return Err(Error::Shallow);
    }
    let said = repository::asked(
        root,
        &[
            "log",
            "--full-history",
            "--format=%H %at",
            "--diff-filter=AM",
            "HEAD",
            "--",
            LIST,
        ],
        None,
    )?;
    let commits: Vec<(String, Day)> = String::from_utf8_lossy(&said)
        .lines()
        .filter_map(|line| {
            let (commit, seconds) = line.split_once(' ')?;
            // The day the commit was written on, in UTC, by jiff's
            // calendar (decision 0107); a time jiff holds no instant of is
            // no time git wrote.
            let moment = jiff::Timestamp::from_second(seconds.parse().ok()?).ok()?;
            Some((
                commit.to_owned(),
                Day::from(jiff::tz::Offset::UTC.to_datetime(moment).date()),
            ))
        })
        .collect();
    let objects: Vec<String> = commits
        .iter()
        .map(|(commit, _)| format!("{commit}:{LIST}"))
        .collect();
    let mut first: BTreeMap<String, Day> = BTreeMap::new();
    for ((_, day), text) in commits.iter().zip(repository::objects(root, &objects)?) {
        for name in names(&String::from_utf8_lossy(&text)) {
            first
                .entry(name)
                .and_modify(|earliest| *earliest = (*earliest).min(*day))
                .or_insert(*day);
        }
    }
    Ok(first)
}

/// The names a list's `text` holds, read leniently -- a row of an older
/// form still names what it named: each row's second column.
fn names(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split('\t').nth(1))
        .map(str::to_owned)
        .collect()
}

/// The contract stage's job: the list of the repository at `root` judged
/// against the base `named`, or the one Git's history says, what it found
/// written to `log`; how the job comes out.
#[must_use]
pub fn run(root: &Path, log: File, named: Option<&str>) -> Outcome {
    let (lines, outcome) = said(root, named, crate::verdict::today());
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes, and how the job comes out, on `today`.
fn said(root: &Path, named: Option<&str>, today: Day) -> (Vec<String>, Outcome) {
    let gathered = match gathered(root, named, today) {
        Ok(gathered) => gathered,
        Err(error) => {
            let why = atomos_error::said(&error);
            let mut lines = vec![format!("  FAIL  {why}")];
            if let Error::Baseless(baseless) = &error {
                lines.push(format!("        \u{2192} {}", baseless.remedy()));
            }
            return (lines, Outcome::Failed(why));
        }
    };
    let facts = gathered.facts();
    let refused = judged(&gathered.entries, &facts);
    let mut lines: Vec<String> = refused
        .iter()
        .map(|(line, refusal)| format!("  FAIL  {LIST}:{line}: {refusal}"))
        .collect();
    let left = left(&gathered.entries, &facts);
    lines.push(format!(
        "        {} row(s) of {LIST}, {} refused; {} test(s) left out of every stage that runs \
         tests",
        gathered.entries.len(),
        refused.len(),
        left.len()
    ));
    lines.extend(numbered(&left));
    let outcome = if refused.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!("{} row(s) of {LIST} refused", refused.len()))
    };
    (lines, outcome)
}

/// Each test of `left`, by its number, its program and full name, and its
/// row: the owner's decision, the roadmap row that removes it, its last day.
#[must_use]
pub fn numbered(left: &[Left]) -> Vec<String> {
    left.iter()
        .enumerate()
        .map(|(index, left)| {
            format!(
                "  {:>4}  {} {} -- {}, removed by {}, until {}",
                index + 1,
                left.program,
                left.test,
                left.decision,
                left.row,
                left.until
            )
        })
        .collect()
}

/// What a run of the repository at `root` leaves out on `today`, against
/// the base `named`: the tests of every row the rule admits whose day has
/// not passed.
///
/// # Errors
///
/// The list, or what it is judged by, could not be read --
/// a run that cannot say what it leaves out does not start.
pub fn left_out(root: &Path, named: Option<&str>, today: Day) -> Result<Vec<Left>, Error> {
    let gathered = gathered(root, named, today)?;
    Ok(left(&gathered.entries, &gathered.facts()))
}

/// What a run of `plan` in the repository at `root` leaves out today,
/// judged before any job as the contract stage judges it, against the base
/// `named` the run was given, or the one Git's history says: nothing,
/// unread, where no job of `plan` runs test programs.
///
/// # Errors
///
/// As [`left_out`].
pub fn for_run(root: &Path, plan: &Plan, named: Option<&str>) -> Result<Vec<Left>, Error> {
    if leaving(plan).is_empty() {
        return Ok(Vec::new());
    }
    left_out(root, named, crate::verdict::today())
}

/// The value of [`VARIABLE`] for `left`: libtest's words, one a line.
#[must_use]
pub fn handed(left: &[Left]) -> String {
    skips(left).join("\n")
}

/// The variables of [`VARIABLE`] and [`ROWS_VARIABLE`] for `left`, as the
/// run's environment holds them.
#[must_use]
pub fn environment(left: &[Left]) -> [(String, String); 2] {
    let rows: Vec<String> = left
        .iter()
        .map(|left| format!("{}\t{}", left.name, left.test))
        .collect();
    [
        (VARIABLE.to_owned(), handed(left)),
        (ROWS_VARIABLE.to_owned(), rows.join("\n")),
    ]
}

/// The stages whose steps hand every test program they run the words of
/// [`VARIABLE`]: the shell script's that run cargo's test steps (the
/// README's in `contract`) and the coverage's measurement, the driver's
/// jobs of the manual's examples and the transcripts in `docbuild`, and
/// its flakes rounds (`flakes::rounds::words`). The doc tests are
/// rustdoc's, which no row names; `effect` runs claims, which no row
/// leaves out.
pub const LEAVING: [Stage; 6] = [
    Stage::Contract,
    Stage::Docbuild,
    Stage::Affected,
    Stage::Mechanism,
    Stage::Coverage,
    Stage::Flakes,
];

/// The jobs of `plan` that leave out what a run leaves out: the script's
/// stages of [`LEAVING`], the driver's tests of the affected and mechanism
/// stages, the docbuild stage's jobs that run test programs, and its
/// flakes rounds.
#[must_use]
pub fn leaving(plan: &Plan) -> Vec<&Job> {
    plan.jobs
        .iter()
        .filter(|job| {
            let tests = match &job.work {
                Work::Legacy { .. } | Work::Flakes | Work::Tests { .. } => true,
                Work::Docbuild(docbuild) => docbuild.runs_tests(),
                _ => false,
            };
            tests && LEAVING.contains(&job.stage)
        })
        .collect()
}

/// The section of a run's summary that says what `plan`'s jobs that run
/// test programs leave out, `left`: its title and each test's line; none
/// where nothing is left out, or no job runs test programs.
#[must_use]
pub fn section(plan: &Plan, left: &[Left]) -> Option<(String, Vec<String>)> {
    let leaving: Vec<String> = leaving(plan).iter().map(|job| job.id()).collect();
    (!left.is_empty() && !leaving.is_empty()).then(|| {
        (
            format!(
                "{} test(s) left out by {LIST}, of {}",
                left.len(),
                leaving.join(", ")
            ),
            numbered(left),
        )
    })
}

/// `summary` with the section of [`section`], where it has one.
pub fn summarise(summary: &mut Summary, plan: &Plan, left: &[Left]) {
    if let Some((title, lines)) = section(plan, left) {
        summary.section(title);
        for line in &lines {
            summary.line(line.trim());
        }
    }
}

/// A line of the run's events: a test a job leaves out.
#[derive(serde::Serialize)]
struct Event<'a> {
    #[serde(rename = "event")]
    what: &'static str,
    job: String,
    number: usize,
    program: &'a str,
    test: &'a str,
    name: &'a str,
    decision: &'a str,
    row: &'a str,
    until: String,
}

/// The lines of the run's events that say what each job of `plan` that
/// runs test programs leaves out: one a test, numbered from one in each.
#[must_use]
pub fn events(plan: &Plan, left: &[Left]) -> Vec<String> {
    let mut lines = Vec::new();
    for job in leaving(plan) {
        for (index, left) in left.iter().enumerate() {
            let event = Event {
                what: "left out",
                job: job.id(),
                number: index + 1,
                program: &left.program,
                test: &left.test,
                name: &left.name,
                decision: &left.decision,
                row: &left.row,
                until: left.until.to_string(),
            };
            // Strings and numbers alone, which serialise always.
            lines.extend(atomos_json::to_string(&event).ok());
        }
    }
    lines
}

/// The lines of [`events`] of `plan`, which leaves out `left`, added to the
/// run's events in `directory` after the jobs' own.
///
/// # Errors
///
/// What the file system said where the run's events could not be added to:
/// a run whose events are gone cannot say what it left out.
pub fn written(directory: &Path, plan: &Plan, left: &[Left]) -> Result<(), std::io::Error> {
    let text: String = events(plan, left)
        .iter()
        .flat_map(|line| [line.as_str(), "\n"])
        .collect();
    crate::evidence::appended(
        &directory.join("events.jsonl"),
        crate::evidence::Absent::Refused,
        &text,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_conformance::Day;
    use atomos_conformance::obsolete::{LIST, Left};

    use super::{
        Error, ROWS_VARIABLE, VARIABLE, entered, environment, events, for_run, handed, leaving,
        left_out, names, numbered, said, section, written,
    };
    use crate::machine::Machine;
    use crate::model::Tier;
    use crate::plan::{Asked, GIB, plan};
    use crate::run::Outcome;

    /// Git asked in `root`, which must agree; the author's day `day` where
    /// one is given.
    fn git(root: &Path, arguments: &[&str], day: Option<&str>) {
        let mut run = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@a")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@a");
        if let Some(day) = day {
            let moment = if day.contains('T') {
                day.to_owned()
            } else {
                format!("{day}T12:00:00Z")
            };
            run = run.env("GIT_AUTHOR_DATE", moment);
        }
        let said = run
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// `text` written to `path` under `root` and staged.
    fn staged(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        git(root, &["add", path], None);
    }

    /// The list's header.
    const HEADER: &str = "# The tests of what is on its way out.\n# kind: exceptions\n\
                          # columns:\tkind\tname\tdecision\twhy\n";

    /// A row of the list.
    fn row(name: &str, until: &str) -> String {
        format!("test\t{name}\tD-20261224-0210\tuntil: {until}\trow: M0.1\twhy\n")
    }

    /// The day `text` writes.
    fn day(text: &str) -> Day {
        Day::written(text).expect("a day")
    }

    /// A repository whose base holds a crate of two tests, one ordinary and
    /// one of security, the specification, the decision and the roadmap,
    /// and an empty list, committed on 2026-12-20.
    fn repository() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(
            root,
            "crates/a/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    /// Verifies: REQ-A-1.\n    #[test]\n    fn old_case() {}\n\n    \
             /// Verifies: REQ-A-2.\n    #[test]\n    fn old_secret() {}\n}\n",
        );
        staged(
            root,
            "docs/specification/a.md",
            "| REQ-A-1 | r | s | In force | Reliability: maturity | Major | t |\n\
             | REQ-A-2 | r | s | In force | Security: integrity | Major | t |\n",
        );
        staged(
            root,
            "docs/decisions/0279-the-rules-and-checks-of-the-test-strategy.md",
            "| D-20261224-0210 | the owner's rule: what M0.1 removes |\n",
        );
        staged(
            root,
            "docs/planning/roadmap.md",
            "| M0.1 | x | 1 | 0 | y |\n",
        );
        staged(root, LIST, HEADER);
        git(root, &["commit", "-q", "-m", "base"], Some("2026-12-20"));
        directory
    }

    /// Verifies: REQ-CI-616. Technique: state transition of a row from staged
    /// to committed and on through a later commit. Oracle: specification --
    /// a row's first day is its first commit's author's day, read from Git,
    /// and one no commit wrote yet is today's.
    #[test]
    fn a_row_s_first_day_is_the_author_s_day_of_the_first_commit_that_wrote_it() {
        let directory = repository();
        let root = directory.path();
        assert_eq!(entered(root).expect("read"), BTreeMap::<String, Day>::new());
        staged(
            root,
            LIST,
            &format!("{HEADER}{}", row("a/lib/a/tests::old_case", "2027-01-03")),
        );
        git(root, &["commit", "-q", "-m", "first"], Some("2026-12-21"));
        staged(
            root,
            LIST,
            &format!(
                "{HEADER}{}{}",
                row("a/lib/a/tests::old_case", "2027-01-04"),
                row("a/lib/a/tests::old_secret", "2027-01-04")
            ),
        );
        git(root, &["commit", "-q", "-m", "second"], Some("2026-12-23"));
        // The author's day is read in UTC, whatever zone the author wrote.
        staged(
            root,
            LIST,
            &format!(
                "{HEADER}{}{}{}",
                row("a/lib/a/tests::old_case", "2027-01-04"),
                row("a/lib/a/tests::old_secret", "2027-01-04"),
                row("a/lib/a/tests::later", "2027-01-04")
            ),
        );
        git(
            root,
            &["commit", "-q", "-m", "third"],
            Some("2026-12-25T02:00:00+05:00"),
        );
        assert_eq!(
            entered(root).expect("read"),
            [
                ("a/lib/a/tests::later".to_owned(), day("2026-12-24")),
                ("a/lib/a/tests::old_case".to_owned(), day("2026-12-21")),
                ("a/lib/a/tests::old_secret".to_owned(), day("2026-12-23")),
            ]
            .into()
        );
        // A cut history cannot say a row's first commit.
        let cut = tempfile::tempdir().expect("a directory");
        let from = format!("file://{}", root.display());
        let into = cut.path().join("clone");
        git(
            cut.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                &from,
                &into.to_string_lossy(),
            ],
            None,
        );
        assert!(matches!(entered(&into), Err(Error::Shallow)));
        assert_eq!(
            names("# x\n\nprogram\ta/lib/a\n\n"),
            ["a/lib/a"],
            "a row of any form names its second column"
        );
        let elsewhere = tempfile::tempdir().expect("a directory");
        atomos_testkit::repository::made(elsewhere.path(), &[]);
        assert_eq!(
            entered(elsewhere.path()).expect("no history"),
            BTreeMap::<String, Day>::new()
        );
    }

    /// Verifies: REQ-CI-616, REQ-CI-654. Technique: fault injection -- a
    /// list with rows in a repository whose develop is gone, no base named.
    /// Oracle: specification -- the rows are judged against the change's
    /// base, and without one the job fails saying how to give one, never
    /// against nothing; an empty list reads no base.
    #[test]
    fn a_list_with_rows_and_no_base_fails_saying_how_to_give_one() {
        let directory = repository();
        let root = directory.path();
        let today = day("2026-12-24");
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"], None);
        assert_eq!(said(root, None, today).1, Outcome::Passed);
        staged(
            root,
            LIST,
            &format!("{HEADER}{}", row("a/lib/a/tests::old_case", "2027-01-07")),
        );
        assert!(matches!(
            left_out(root, None, today),
            Err(Error::Baseless(_))
        ));
        let (lines, outcome) = said(root, None, today);
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[0].contains("the change has no base to compare with: ATOMOS_AFFECTED_BASE"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("git fetch <remote> develop:develop"),
            "{lines:?}"
        );
        assert!(left_out(root, Some("elsewhere"), today).is_ok());
    }

    /// Verifies: REQ-CI-616, REQ-CI-617. Technique: equivalence partitioning
    /// over the list's states -- empty, admitted, refused, absent. Oracle:
    /// specification -- the job passes an empty list and one the rule admits,
    /// says every test left out by its number, fails each refused row
    /// naming it, and fails a list that is not there; a run leaves out
    /// exactly what the job admits.
    #[test]
    fn the_job_judges_each_row_and_the_run_leaves_out_what_it_admits() {
        let directory = repository();
        let root = directory.path();
        let today = day("2026-12-24");
        let (lines, outcome) = said(root, None, today);
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            lines,
            [format!(
                "        0 row(s) of {LIST}, 0 refused; 0 test(s) left out of every stage that \
                 runs tests"
            )]
        );
        assert_eq!(
            left_out(root, None, today).expect("read"),
            Vec::<Left>::new()
        );
        staged(
            root,
            LIST,
            &format!(
                "{HEADER}{}{}",
                row("a/lib/a/tests::old_case", "2027-01-07"),
                row("a/lib/a/tests::old_secret", "2027-01-07")
            ),
        );
        let (lines, outcome) = said(root, Some("HEAD"), today);
        assert_eq!(
            outcome,
            Outcome::Failed(format!("1 row(s) of {LIST} refused"))
        );
        assert!(
            lines[0].starts_with(&format!(
                "  FAIL  {LIST}:5: names a/lib/a/tests::old_secret, which verifies REQ-A-2, a \
                 requirement of security"
            )),
            "{lines:?}"
        );
        assert_eq!(
            lines[2],
            "     1  a/lib/a tests::old_case -- D-20261224-0210, removed by M0.1, until 2027-01-07"
        );
        let left = left_out(root, Some("HEAD"), today).expect("read");
        assert_eq!(left.len(), 1);
        assert_eq!(handed(&left), "--skip\ntests::old_case");
        assert_eq!(numbered(&left), lines[2..]);
        // Past its day, nothing is left out and the job fails.
        let later = day("2027-01-08");
        assert_eq!(
            left_out(root, Some("HEAD"), later).expect("read"),
            Vec::<Left>::new()
        );
        let (lines, outcome) = said(root, Some("HEAD"), later);
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("FAIL") && line.contains("ended on 2027-01-07")),
            "{lines:?}"
        );
        // A decision the change registers itself is no fact on paper: the
        // base's register is read, never the index's.
        staged(
            root,
            "docs/decisions/0279-the-rules-and-checks-of-the-test-strategy.md",
            "| D-20261224-0210 | the owner's rule: what M0.1 removes |\n\
             | D-20261224-0300 | the change's own: what M0.1 removes |\n",
        );
        staged(
            root,
            LIST,
            &format!(
                "{HEADER}test\ta/lib/a/tests::old_case\tD-20261224-0300\tuntil: 2027-01-07\t\
                 row: M0.1\twhy\n"
            ),
        );
        let (lines, outcome) = said(root, Some("HEAD"), today);
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[0].contains("D-20261224-0300") && lines[0].contains("FAIL"),
            "{lines:?}"
        );
        // A row that does not read, and a list that is not there.
        staged(root, LIST, &format!("{HEADER}test\ta/lib/a/*\tQ-1\twhy\n"));
        let (lines, outcome) = said(root, None, today);
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(lines[0].contains(&format!("{LIST}:4:")), "{lines:?}");
        assert!(matches!(left_out(root, None, today), Err(Error::Unread(_))));
        git(root, &["rm", "-q", "--cached", LIST], None);
        assert!(matches!(left_out(root, None, today), Err(Error::Absent)));
        let (lines, _) = said(root, None, today);
        assert_eq!(
            lines,
            [format!(
                "  FAIL  {LIST} is not in the index: a list the run reads is never taken as empty"
            )]
        );
        let nowhere = tempfile::tempdir().expect("a directory");
        assert!(matches!(
            left_out(nowhere.path(), None, today),
            Err(Error::Repository(_))
        ));
    }

    /// Verifies: REQ-CI-616. Technique: boundary -- the history's start,
    /// where the run's base is nothing before (`base::resolved` says no
    /// commit). Oracle: specification -- a row is judged against the base,
    /// and nothing before holds no test, no requirement and no record, so
    /// no row of a list written in the first commit leaves a test out.
    #[test]
    fn at_the_history_s_start_a_row_is_judged_against_nothing_before() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(
            root,
            "crates/a/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    /// Verifies: REQ-A-1.\n    #[test]\n    fn old_case() {}\n}\n",
        );
        staged(
            root,
            LIST,
            &format!("{HEADER}{}", row("a/lib/a/tests::old_case", "2027-01-07")),
        );
        git(root, &["commit", "-q", "-m", "first"], Some("2026-12-20"));
        assert_eq!(
            left_out(root, None, day("2026-12-24")).expect("read"),
            Vec::<Left>::new()
        );
    }

    /// The plan of `tier` on a machine of 8 processors and 16 GiB.
    fn of(tier: Tier) -> crate::plan::Plan {
        let machine = Machine {
            cores: 8,
            memory: 16 * GIB,
            key: "builder".to_owned(),
        };
        plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &machine,
            crate::inputs::Inputs::default(),
        )
    }

    /// Two tests left out of program `a/lib/a`.
    fn two_left() -> Vec<Left> {
        ["tests::one", "tests::two"]
            .iter()
            .map(|test| Left {
                test: (*test).to_owned(),
                program: "a/lib/a".to_owned(),
                name: "a/lib/a".to_owned(),
                decision: "Q-1".to_owned(),
                row: "M0.1".to_owned(),
                until: day("2027-01-07"),
            })
            .collect()
    }

    /// Verifies: REQ-CI-617. Technique: equivalence partitioning over a
    /// run's directory, with its events and without. Oracle: specification
    /// -- each test the run leaves out is a line of its events after the
    /// jobs' own, for each job that runs tests; a run whose events are gone
    /// cannot say it, and says so.
    #[test]
    fn what_a_run_leaves_out_follows_its_jobs_in_its_events() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let events = directory.path().join("events.jsonl");
        std::fs::write(&events, "{\"event\":\"ended\"}\n").expect("written");
        let feature = of(Tier::Feature);
        let left = two_left();
        written(directory.path(), &feature, &left).expect("said");
        let said = std::fs::read_to_string(&events).expect("read");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 1 + 2 * leaving(&feature).len());
        assert_eq!(lines[0], "{\"event\":\"ended\"}");
        assert!(
            lines[1..]
                .iter()
                .all(|line| line.contains("\"event\":\"left out\"")),
            "{said}"
        );
        assert!(written(&directory.path().join("gone"), &feature, &left).is_err());
    }

    /// Verifies: REQ-CI-617. Technique: equivalence partitioning over the
    /// tiers' jobs and the list's states. Oracle: specification -- each job
    /// that runs test programs says each test it leaves out by its number,
    /// its name and its row, in the run's events and in its summary; a run
    /// that leaves out nothing, or runs no test, says nothing of it.
    #[test]
    fn each_job_that_runs_tests_says_each_test_it_leaves_out_by_number() {
        let (commit, feature) = (of(Tier::Commit), of(Tier::Feature));
        let ids: Vec<String> = leaving(&feature).iter().map(|job| job.id()).collect();
        assert_eq!(
            ids,
            [
                "contract/legacy",
                "docbuild/transcripts",
                "docbuild/manual-examples",
                "affected/tests",
                "coverage/legacy",
                "flakes/rounds"
            ]
        );
        let release = of(Tier::Release);
        let ids: Vec<String> = leaving(&release).iter().map(|job| job.id()).collect();
        assert_eq!(
            ids,
            [
                "contract/legacy",
                "docbuild/transcripts",
                "docbuild/manual-examples",
                "mechanism/tests",
                "coverage/legacy",
                "flakes/rounds"
            ]
        );
        assert_eq!(leaving(&commit), Vec::<&crate::plan::Job>::new());
        let left = two_left();
        let (title, lines) = section(&feature, &left).expect("said");
        assert_eq!(
            title,
            format!(
                "2 test(s) left out by {LIST}, of contract/legacy, docbuild/transcripts, \
                 docbuild/manual-examples, \
                 affected/tests, coverage/legacy, flakes/rounds"
            )
        );
        assert_eq!(
            lines,
            [
                "     1  a/lib/a tests::one -- Q-1, removed by M0.1, until 2027-01-07",
                "     2  a/lib/a tests::two -- Q-1, removed by M0.1, until 2027-01-07",
            ]
        );
        assert_eq!(section(&feature, &[]), None);
        assert_eq!(section(&commit, &left), None);
        let said = events(&feature, &left);
        assert_eq!(said.len(), 12, "two tests, six jobs");
        let first: atomos_json::Value = atomos_json::from_str(&said[0]).expect("JSON");
        assert_eq!(
            first,
            atomos_json::json!({
                "event": "left out",
                "job": "contract/legacy",
                "number": 1,
                "program": "a/lib/a",
                "test": "tests::one",
                "name": "a/lib/a",
                "decision": "Q-1",
                "row": "M0.1",
                "until": "2027-01-07",
            })
        );
        let last: atomos_json::Value = atomos_json::from_str(&said[11]).expect("JSON");
        assert_eq!(last["job"], "flakes/rounds");
        assert_eq!(last["number"], 2);
        assert_eq!(events(&commit, &left), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-617, REQ-CI-638. Technique: equivalence partitioning
    /// over the tiers. Oracle: specification -- the variable each job that runs
    /// tests is handed holds a `--skip` and a name a line, the rows' variable
    /// each left-out test by its row, which the coverage stage's pass of each
    /// row runs, and a run that leaves out nothing reads nothing: a run of the
    /// commit tier needs no repository the list could be read from, a feature
    /// run does.
    #[test]
    fn a_run_hands_its_skips_and_one_that_runs_no_test_reads_no_list() {
        let (commit, feature, left) = (of(Tier::Commit), of(Tier::Feature), two_left());
        assert_eq!(
            environment(&left),
            [
                (
                    VARIABLE.to_owned(),
                    "--skip\ntests::one\n--skip\ntests::two".to_owned()
                ),
                (
                    ROWS_VARIABLE.to_owned(),
                    "a/lib/a\ttests::one\na/lib/a\ttests::two".to_owned()
                )
            ]
        );
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(
            for_run(elsewhere.path(), &commit, None).expect("nothing read"),
            Vec::<Left>::new()
        );
        assert!(matches!(
            for_run(elsewhere.path(), &feature, None),
            Err(Error::Repository(_) | Error::Absent)
        ));
    }
}
