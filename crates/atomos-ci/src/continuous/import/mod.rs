// SPDX-License-Identifier: Apache-2.0

//! The return path of the router's finds (decision 0059: "every crash
//! becomes a regression test ... surviving mutants are listed per crate
//! and become tasks ... results are mirrored back continuously"): a
//! results directory ([`super::results`]) read against the repository and
//! made into the repository's own files.
//!
//! - **Crashes.** Each input a campaign saved as a crash is run through
//!   the repository's target, as it is now ([`Judge`]). One that still
//!   crashes it is a row of `ci/fuzz-crashes.tsv`, the task, its input kept
//!   where the router keeps it, `crashes/<target>/<input>` of the results:
//!   a regression test that fails is no regression test. One that no
//!   longer crashes it joins the target's corpus as `crash-<input>`, the
//!   regression stage 2 replays (CONTRIBUTING §7), and its row goes -- or,
//!   where the corpus cannot take it, a text beyond ASCII (§1) or with a
//!   conflict's marker (§9), or an input
//!   past a seed's budget (§7), its regression is a unit test: its row
//!   stays, a task, until the test `ci/fuzz-regressions.tsv` names for it
//!   is there ([`super::tables::regressions`]).
//! - **Seeds.** Of each target's corpus on the router, an input of an open
//!   row first, run through the target as a crash is; then of the inputs
//!   the committed corpus does not hold, and can, those that add coverage
//!   over it ([`Judge::select`], AFL's own minimisation): a committed
//!   corpus that grows only by what reaches more of the code, as fuzz/README
//!   asks of what is promoted. Each is held to §7's budget as the `fuzz`
//!   stage holds every seed, by the stage's own measurement; one that
//!   crashes the target is a row of the crashes' table as a saved crash is,
//!   its input `corpus/<target>/<input>` of the results. A text beyond
//!   ASCII is no candidate, but is run through the target all the same,
//!   and a row where it crashes it. An open row whose input a corpus of the
//!   results no longer holds goes: the `fuzz` stage fuzzes no target one
//!   of whose seeds fails it, so a campaign minimised it away only once it
//!   passed.
//! - **Survivors.** Each part's newest run whose baseline passed counts the
//!   instances of each mutation it tested, and a mutation's row sums the
//!   parts' counts: the code moves among the parts as it grows, so that an
//!   instance may count twice, in a part that ran before it moved and one
//!   that ran after, until the first runs again -- a count, then, that no
//!   rule sums. A mutation the table did not list is a find, and each row a
//!   task. A row no part tested stays -- it may sit in a part not yet run
//!   again -- until every part has run since the revision it was found at.
//!   A survivor whose file the checkout no longer has, or whose file no
//!   longer names the function it was made in
//!   ([`atomos_conformance::lists::subjects::mutated`]), is
//!   of code that is gone, and no row: a run at an older revision found
//!   it. A run of the changed code alone is no part: what it tested, its
//!   part's next run tests again.
//! - **The sanitizers' finds.** Each sanitizer's newest run that ran
//!   every unit and judged its reports ([`crate::sanitizers`]) says the
//!   rows of its sanitizer: a report the table did not list is a find
//!   where it is in Rust's code, said where it is in a C library's, which
//!   gets no verdict (decision 0259 §10); a row that run no longer reports
//!   goes, its fix in. A sanitizer with no such run keeps its rows.
//! - **The jobs' state.** Each job's last good run and its newest; a
//!   mutation run is good where it tested a mutant, so that a job whose
//!   runs test nothing reads as stopped.
//! - **The scores.** Each crate's mutation score from its newest pass of
//!   the continuous job ([`mutate::passes`]), which only ever rises: a
//!   lower one leaves the row and is a find ([`scores`]). The job's
//!   record they are read from is written by the runner as the same user
//!   every test it runs runs as: it guards against mistakes, not against
//!   a hostile test, which could write a row of it.
//!
//! No file of the results is read through a link, nor through a file put
//! in a plain file's place as it is read ([`results::plain`]): what an
//! import reads of them lands in tables mirrored in public. Of the
//! checkout, which its own commits make, a source file a row names is
//! refused where it is a link.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_conformance::Tree;
use atomos_conformance::lists::subjects::{mutated, names};
use atomos_conformance::specification::{Level, Levels};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use jiff::Timestamp;
use jiff::civil::Date;

use super::campaigns::{Campaign, Ended};
use super::mutants::Mutant;
use super::mutate::{self, Pass, Ran};
use super::results::{self, Input, Outcome, Run, SanitizerRun, Snapshot};
use super::runs::Tried;
use super::tables::crashes::{self, Crash, SAYS};
use super::tables::jobs::{self, Good, Job, State};
use super::tables::modules::{self, ModuleScore};
use super::tables::regressions;
use super::tables::sanitizers::{self as sanitizer_finds, Code, Find};
use super::tables::scores::{self, Score};
use super::tables::survivors::{self, Survivor};
use super::tables::{self, Second, field};
use crate::process;
use crate::sanitizers::selection::Sanitizer;

/// How far before a fuzzing job's last good campaign the targets it ran
/// are counted: a day.
const DAY: jiff::SignedDuration = jiff::SignedDuration::from_hours(24);

/// How an input ran through its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It crashed the target -- or hung it past the clock's ceiling -- and
    /// what the target said of why, the line that says it.
    Crashes(String),
    /// It ran through, but the `fuzz` stage's measurement takes it for no
    /// seed (CONTRIBUTING §7): past a seed's budget of the processor or of
    /// waiting, or failing a run of its own.
    NoSeed,
    /// It ran through within the budget.
    Passes,
}

/// Of a target's candidates for its corpus, by their index: those that add
/// coverage over the committed corpus, and those that crash the target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    /// Those that add coverage, in the order they were taken.
    pub adding: Vec<usize>,
    /// Those that crash the target.
    pub crashing: BTreeSet<usize>,
}

/// What runs inputs through a target.
pub trait Judge {
    /// How each of `inputs` -- files -- runs through `target`, in their
    /// order.
    ///
    /// # Errors
    ///
    /// The target, or the measurement, could not be run.
    fn judge(&mut self, target: &str, inputs: &[PathBuf]) -> Result<Vec<Verdict>, Error>;

    /// Of `candidates` -- files `target`'s committed corpus does not hold
    /// -- those that add coverage over it, and those set apart as crashing
    /// or hanging it.
    ///
    /// # Errors
    ///
    /// AFL's tools could not be run.
    fn select(&mut self, target: &str, candidates: &[PathBuf]) -> Result<Selection, Error>;
}

/// The unit test that holds a crash's regression, and whether it is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The test, as `ci/fuzz-regressions.tsv` names it.
    pub test: String,
    /// Whether its file is there and defines it as a test.
    pub there: bool,
}

/// What the repository holds that an import compares with.
#[derive(Debug, Clone, Default)]
pub struct Repository {
    /// The revision `HEAD` names.
    pub revision: String,
    /// The fuzz targets.
    pub targets: BTreeSet<String>,
    /// Each target's committed corpus: each seed's name and bytes.
    pub corpus: BTreeMap<String, Vec<(String, Vec<u8>)>>,
    /// `ci/mutants-survived.tsv`.
    pub survivors: Vec<Survivor>,
    /// Each file a survivor names -- a row of the table, or a mutant of the
    /// results -- and its text, none where the checkout does not have it.
    pub sources: BTreeMap<String, Option<String>>,
    /// `ci/fuzz-crashes.tsv`.
    pub crashes: Vec<Crash>,
    /// `ci/fuzz-regressions.tsv`: each input's test, by the input's file.
    pub regressions: BTreeMap<String, Held>,
    /// `ci/sanitizer-finds.tsv`.
    pub sanitizer_finds: Vec<Find>,
    /// `ci/sanitizer-regressions.tsv`: each find's test, by the find's key
    /// ([`Find::key`]).
    pub sanitizer_regressions: BTreeMap<(Sanitizer, String, String, String), Held>,
    /// `develop`'s line: each commit its first parents reach, newest first,
    /// with when it was committed -- what tells a campaign of the newest
    /// programs from one of programs the line replaced (`stale`).
    pub line: Vec<Landed>,
    /// `ci/mutation-scores.tsv`.
    pub scores: Vec<Score>,
    /// The workspace's crates, by their packages' names, as the commit
    /// holds their manifests: the only crates a mutation score is of.
    pub packages: BTreeSet<String>,
    /// The specification's table of levels: the depth each module's
    /// mutants are held to (section 7a rule 11; roadmap M0.133).
    pub levels: Levels,
    /// `ci/mutation-module-scores.tsv`.
    pub module_scores: Vec<ModuleScore>,
}

/// A commit of `develop`'s line, and when it was committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    /// Its whole name.
    pub commit: String,
    /// When it was committed.
    pub at: Timestamp,
}

/// Why Git's line of `develop` could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlined {
    /// An entry that is no commit's name and time: it, as Git said it.
    #[error("{0:?} is no commit's name and time")]
    Entry(String),
}

/// `develop`'s line as `git log --first-parent --format='%H %ct'` says it: a
/// commit's name and its committer's time in seconds, a line each, newest
/// first.
///
/// # Errors
///
/// [`Unlined::Entry`]: a line that is no name and time.
pub fn line(said: &str) -> Result<Vec<Landed>, Unlined> {
    said.lines()
        .map(|entry| {
            entry
                .split_once(' ')
                .and_then(|(commit, at)| {
                    let at = Timestamp::from_second(at.parse().ok()?).ok()?;
                    super::is_revision(commit).then(|| Landed {
                        commit: commit.to_owned(),
                        at,
                    })
                })
                .ok_or_else(|| Unlined::Entry(entry.to_owned()))
        })
        .collect()
}

/// Why a campaign that ran its time fuzzed programs older than the line's
/// newest by more than a day, where it did: its revision is on no commit
/// of `line`, or the line's next commit after it was committed more than
/// [`DAY`] before the campaign ended -- so a loop that stopped building
/// and fuzzes the programs it built days before is no good run, whatever
/// it finds (the router's fuzzing, 2026-12-23 to 2026-12-28).
fn stale(line: &[Landed], campaign: &Campaign) -> Option<String> {
    let Some(at) = line
        .iter()
        .position(|landed| landed.commit.starts_with(&campaign.revision))
    else {
        return Some(format!(
            "it fuzzed {}, which is no commit of develop's line",
            campaign.revision
        ));
    };
    let next = at.checked_sub(1).and_then(|newer| line.get(newer))?;
    let since = campaign.ended_at.instant().duration_since(next.at);
    (since > DAY).then(|| {
        format!(
            "it fuzzed {}, which {} replaced at {}, more than a day before it ended: its programs were old",
            campaign.revision,
            next.commit.get(..8).unwrap_or(&next.commit),
            Second::containing(next.at)
        )
    })
}

/// What an import makes of the repository.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// `ci/mutants-survived.tsv`'s rows.
    pub survivors: Vec<Survivor>,
    /// `ci/fuzz-crashes.tsv`'s rows.
    pub crashes: Vec<Crash>,
    /// `ci/continuous-jobs.tsv`'s rows.
    pub jobs: Vec<State>,
    /// `ci/sanitizer-finds.tsv`'s rows.
    pub sanitizer_finds: Vec<Find>,
    /// `ci/mutation-scores.tsv`'s rows.
    pub scores: Vec<Score>,
    /// `ci/mutation-module-scores.tsv`'s rows.
    pub module_scores: Vec<ModuleScore>,
    /// The files added to the corpora, each its path in the repository and
    /// its bytes.
    pub added: Vec<(String, Vec<u8>)>,
    /// What is new: each a find, said as loudly as a red test.
    pub found: Vec<String>,
    /// What else the import did, or passed over.
    pub said: Vec<String>,
}

/// Why an import could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The results could not be read.
    #[error("the results could not be read")]
    Results(#[from] results::Error),
    /// A file of the repository that could not be read or written.
    #[error("{} could not be read or written", path.display())]
    File {
        /// It.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// A table out of its form.
    #[error("{path} is out of its form")]
    Table {
        /// The table.
        path: &'static str,
        /// What is wrong with it.
        #[source]
        source: tables::Misread,
    },
    /// A row of a table that no line of it may hold.
    #[error("{path} could not be written: a row is no line of it")]
    Unwritable {
        /// The table.
        path: &'static str,
        /// The column no line may hold.
        #[source]
        source: atomos_tsv::Unwritable,
    },
    /// A file of the checkout that is a link, which an import reads no
    /// file through.
    #[error("{} is a link, which an import reads no file through", path.display())]
    Link {
        /// It.
        path: PathBuf,
    },
    /// A checkout's Cargo configuration out of its form.
    #[error("{} is out of its form", path.display())]
    Configured {
        /// It.
        path: PathBuf,
        /// What is wrong with it.
        #[source]
        source: atomos_cargo::configuration::Malformed,
    },
    /// A program that could not be run.
    #[error("a program could not be run")]
    Program(#[from] process::Error),
    /// A program that failed.
    #[error("{said} failed: {why}")]
    Failed {
        /// The program, as a person types it.
        said: String,
        /// The end of what it said.
        why: String,
    },
}

/// Whether the repository can hold `bytes` as a file of a corpus: bytes a
/// parser is fed -- holding a nought byte, or no UTF-8 -- or a text of
/// ASCII alone, and none of them a conflict's marker where the rules read
/// it as a text. §1 holds every text of the repository to English, a
/// corpus's too, and refuses a text in UTF-8 that holds a letter or an
/// invisible character beyond ASCII; one that holds any character beyond
/// ASCII is refused here. §9 refuses a line that is a conflict's marker in
/// any file without a nought byte (C-COMMIT-1), which a fuzzer of the
/// fold's merge or of the rules writes; it is refused here by that rule's
/// own reading ([`atomos_conformance::holds_a_marker`]), so that nothing
/// the import writes is refused there.
#[must_use]
pub fn holdable(bytes: &[u8]) -> bool {
    (bytes.contains(&0) || std::str::from_utf8(bytes).map_or(true, str::is_ascii))
        && !atomos_conformance::holds_a_marker(bytes)
}

/// What an import makes of `snapshot` against `repository`, on `today`.
///
/// # Errors
///
/// An input that could not be read, or a target the judge could not run.
pub fn plan(
    snapshot: &Snapshot,
    repository: &Repository,
    judge: &mut dyn Judge,
    today: Date,
) -> Result<Plan, Error> {
    let mut plan = Plan::default();
    let mut corpora = Corpora::of(repository);
    let mut rows = Rows {
        table: repository
            .crashes
            .iter()
            .map(|row| (row.input.as_str(), row))
            .collect(),
        tried: BTreeSet::new(),
    };
    let mut judged = Judged {
        repository,
        rows: &mut rows,
        corpora: &mut corpora,
        plan: &mut plan,
        today,
    };
    crashes(snapshot, judge, &mut judged)?;
    seeds(snapshot, judge, &mut judged)?;
    untried(snapshot, repository, &rows, &mut plan);
    survivors(snapshot, repository, &mut plan);
    sanitizer_rows(snapshot, repository, &mut plan);
    plan.jobs = vec![
        fuzzing(&snapshot.campaigns, &repository.line),
        mutation(&snapshot.runs),
        sanitizers(&snapshot.sanitizer_runs),
    ];
    scores(&snapshot.parts, repository, &mut plan);
    critical(repository, &mut plan);
    module_scores(snapshot, repository, &mut plan);
    plan.said.extend(
        snapshot
            .passed_over
            .iter()
            .map(|why| format!("passed over: {why}")),
    );
    Ok(plan)
}

/// A name for `wanted` among `taken` that none has: itself, or itself and
/// the first free number after it.
fn free(taken: &BTreeSet<String>, wanted: &str) -> String {
    let mut name = wanted.to_owned();
    let mut number = 1;
    while taken.contains(&name) {
        number += 1;
        name = format!("{wanted}-{number}");
    }
    name
}

/// The corpora as an import fills them, by target: the names they hold,
/// and every input they hold -- so that no input joins twice and no name
/// is written twice.
struct Corpora {
    /// The names of each target's corpus.
    names: BTreeMap<String, BTreeSet<String>>,
    /// Every input of a corpus, by its target.
    held: BTreeSet<(String, Vec<u8>)>,
}

impl Corpora {
    /// The corpora `repository` commits.
    fn of(repository: &Repository) -> Self {
        let mut corpora = Self {
            names: BTreeMap::new(),
            held: BTreeSet::new(),
        };
        for (target, seeds) in &repository.corpus {
            for (name, bytes) in seeds {
                corpora
                    .names
                    .entry(target.clone())
                    .or_default()
                    .insert(name.clone());
                corpora.held.insert((target.clone(), bytes.clone()));
            }
        }
        corpora
    }

    /// Whether `target`'s corpus holds `bytes`.
    fn holds(&self, target: &str, bytes: &[u8]) -> bool {
        self.held.contains(&(target.to_owned(), bytes.to_vec()))
    }

    /// `bytes` added to `target`'s corpus, as `wanted` or the first free
    /// name after it: the name.
    fn add(&mut self, plan: &mut Plan, target: &str, wanted: &str, bytes: Vec<u8>) -> String {
        let taken = self.names.entry(target.to_owned()).or_default();
        let name = free(taken, wanted);
        taken.insert(name.clone());
        self.held.insert((target.to_owned(), bytes.clone()));
        plan.added
            .push((format!("fuzz/corpus/{target}/{name}"), bytes));
        name
    }
}

/// `name` as a file of the repository may be named: each character but a
/// lower-case letter, a digit, `_`, `-` and `.` a `-` -- AFL names an
/// input of its queue `id:000001,src:000000,...`.
fn plain(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '_' | '-' | '.')
            {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// What keeps a crash its target no longer has out of the corpus: none
/// where it may join it, or why its regression is a unit test instead.
fn no_seed(verdict: &Verdict, bytes: &[u8]) -> Option<&'static str> {
    if *verdict == Verdict::NoSeed {
        Some("passes now, but the fuzz stage's measurement takes it for no seed (CONTRIBUTING 7)")
    } else if holdable(bytes) {
        None
    } else {
        Some(
            "passes now, but is a text no file may be: beyond ASCII (CONTRIBUTING 1), or with a conflict's marker (§9)",
        )
    }
}

/// The rows of the crashes' table, by their input's file, and the files
/// of those an import tried.
struct Rows<'a> {
    /// The table's rows, by their input's file.
    table: BTreeMap<&'a str, &'a Crash>,
    /// The files the import tried, or passed over by their target.
    tried: BTreeSet<String>,
}

impl Rows<'_> {
    /// `input`'s row: it crashes its target, or its regression is no file
    /// of the corpus, as `says` says -- a field of the table, of
    /// [`SAYS`] characters at most -- at `revision`; its day kept where the
    /// table has a row of it, and a find where it has none.
    fn crashing(&self, plan: &mut Plan, input: &Input, says: &str, today: Date, revision: &str) {
        let says = field(says, SAYS);
        let file = input.file();
        let row = self.table.get(file.as_str());
        if row.is_none() {
            plan.found.push(format!("{file}, at {revision}: {says}"));
        }
        plan.crashes.push(Crash {
            target: input.target.clone(),
            input: file,
            seen: row.map_or(today, |row| row.seen),
            revision: revision.to_owned(),
            says,
        });
    }
}

/// What an import makes of one input it ran through its target, in
/// `rows`, `corpora` and `plan`.
struct Judged<'a, 'b> {
    /// The repository.
    repository: &'a Repository,
    /// The crashes' table.
    rows: &'b mut Rows<'a>,
    /// The corpora.
    corpora: &'b mut Corpora,
    /// The import's plan.
    plan: &'b mut Plan,
    /// The day.
    today: Date,
}

impl Judged<'_, '_> {
    /// A crash, or an input of a crash's row, as its `verdict` says: still
    /// crashing, a row; fixed, a regression in its corpus -- or, where the
    /// corpus cannot take it, the unit test `ci/fuzz-regressions.tsv`
    /// names for it, and a row until that test is there.
    fn crash(&mut self, input: &Input, bytes: Vec<u8>, verdict: Verdict) {
        let revision = &self.repository.revision;
        if let Verdict::Crashes(says) = verdict {
            self.rows
                .crashing(self.plan, input, &says, self.today, revision);
            return;
        }
        let file = input.file();
        let Some(why) = no_seed(&verdict, &bytes) else {
            let name = self.corpora.add(
                self.plan,
                &input.target,
                &format!("crash-{}", plain(&input.name)),
                bytes,
            );
            self.plan.said.push(format!(
                "{file}: crashes its target no longer, and joins its corpus as {name}, a \
                 regression"
            ));
            return;
        };
        match self.repository.regressions.get(&file) {
            Some(held) if held.there => self
                .plan
                .said
                .push(format!("{file}: {why}, and is held by {}", held.test)),
            Some(held) => self.rows.crashing(
                self.plan,
                input,
                &format!(
                    "{why}: its test {} ({}) is not there",
                    held.test,
                    regressions::PATH
                ),
                self.today,
                revision,
            ),
            None => self.rows.crashing(
                self.plan,
                input,
                &format!(
                    "{why}: its regression is a unit test, its bytes escaped, named in {}",
                    regressions::PATH
                ),
                self.today,
                revision,
            ),
        }
    }
}

/// The inputs of `inputs` by their target, in order.
fn by_target(inputs: &[Input]) -> BTreeMap<&str, Vec<&Input>> {
    let mut found: BTreeMap<&str, Vec<&Input>> = BTreeMap::new();
    for input in inputs {
        found.entry(&input.target).or_default().push(input);
    }
    found
}

/// The paths of `inputs`.
fn paths(inputs: &[&Input]) -> Vec<PathBuf> {
    inputs.iter().map(|input| input.path.clone()).collect()
}

/// The crashes the results hold: each run through its target.
fn crashes(
    snapshot: &Snapshot,
    judge: &mut dyn Judge,
    judged: &mut Judged<'_, '_>,
) -> Result<(), Error> {
    for (target, inputs) in by_target(&snapshot.crashes) {
        let mut tried = Vec::new();
        for input in inputs {
            judged.rows.tried.insert(input.file());
            if !judged.repository.targets.contains(target) {
                judged.plan.said.push(format!(
                    "{}: a crash of a target the repository no longer has",
                    input.file()
                ));
                continue;
            }
            let bytes = input.bytes()?;
            if judged.corpora.holds(target, &bytes) {
                judged.plan.said.push(format!(
                    "{}: its target's corpus holds its bytes already",
                    input.file()
                ));
            } else {
                tried.push((input, bytes));
            }
        }
        tried_as_crashes(target, tried, judge, judged)?;
    }
    Ok(())
}

/// Each of `tried`, run through `target` and judged as a crash is.
fn tried_as_crashes(
    target: &str,
    tried: Vec<(&Input, Vec<u8>)>,
    judge: &mut dyn Judge,
    judged: &mut Judged<'_, '_>,
) -> Result<(), Error> {
    if tried.is_empty() {
        return Ok(());
    }
    let inputs: Vec<&Input> = tried.iter().map(|(input, _)| *input).collect();
    let verdicts = judge.judge(target, &paths(&inputs))?;
    for ((input, bytes), verdict) in tried.into_iter().zip(verdicts) {
        judged.crash(input, bytes, verdict);
    }
    Ok(())
}

/// Each row of the table whose input the import did not try: kept as it
/// is; gone with its target; or gone with its input from a corpus the
/// results hold of its target -- the `fuzz` stage fuzzes no target one of
/// whose seeds fails it, so that a campaign minimised the input away only
/// once it passed.
fn untried(snapshot: &Snapshot, repository: &Repository, rows: &Rows<'_>, plan: &mut Plan) {
    let corpora: BTreeSet<&str> = snapshot
        .corpus
        .iter()
        .map(|input| input.target.as_str())
        .collect();
    for row in &repository.crashes {
        if rows.tried.contains(&row.input) {
            continue;
        }
        if !repository.targets.contains(&row.target) {
            plan.said.push(format!(
                "{}: its target is gone, and the row with it",
                row.input
            ));
        } else if row.input.starts_with("corpus/") && corpora.contains(row.target.as_str()) {
            plan.said.push(format!(
                "{}: gone from its target's corpus, which a campaign minimised once it passed, \
                 and the row with it",
                row.input
            ));
        } else {
            plan.said.push(format!(
                "{}: not in the results, and kept as it was",
                row.input
            ));
            plan.crashes.push(row.clone());
        }
    }
}

/// The seeds: of each target's corpus on the router, first each input of
/// an open row, run through its target as a crash is; then of the inputs
/// the corpus does not hold and can hold, those that add coverage over it
/// ([`Judge::select`]) -- each within the budget a seed, each crashing the
/// target a row.
fn seeds(
    snapshot: &Snapshot,
    judge: &mut dyn Judge,
    judged: &mut Judged<'_, '_>,
) -> Result<(), Error> {
    for (target, inputs) in by_target(&snapshot.corpus) {
        if !judged.repository.targets.contains(target) {
            judged.plan.said.push(format!(
                "corpus/{target}: a corpus of a target the repository no longer has"
            ));
            continue;
        }
        let (mut open, mut candidates, mut beyond) = (Vec::new(), Vec::new(), Vec::new());
        for input in inputs {
            let bytes = input.bytes()?;
            if judged.rows.table.contains_key(input.file().as_str()) {
                judged.rows.tried.insert(input.file());
                open.push((input, bytes));
            } else if !judged.corpora.holds(target, &bytes) {
                if holdable(&bytes) {
                    candidates.push((input, bytes));
                } else {
                    beyond.push(input);
                }
            }
        }
        tried_as_crashes(target, open, judge, judged)?;
        if !beyond.is_empty() {
            beyond_ascii(target, &beyond, judge, judged)?;
        }
        if !candidates.is_empty() {
            selected(target, candidates, judge, judged)?;
        }
    }
    Ok(())
}

/// The inputs of a target's corpus that are texts no file of the
/// repository may be -- beyond ASCII (§1), or with a conflict's marker
/// (§9; [`holdable`]): no candidates, but each run through the target, and
/// one that crashes it a row as any crash is.
fn beyond_ascii(
    target: &str,
    beyond: &[&Input],
    judge: &mut dyn Judge,
    judged: &mut Judged<'_, '_>,
) -> Result<(), Error> {
    for (input, verdict) in beyond.iter().zip(judge.judge(target, &paths(beyond))?) {
        if let Verdict::Crashes(says) = verdict {
            judged.rows.crashing(
                judged.plan,
                input,
                &says,
                judged.today,
                &judged.repository.revision,
            );
        }
    }
    judged.plan.said.push(format!(
        "corpus/{target}: {} input(s) are texts no file of the repository may be -- beyond \
         ASCII (CONTRIBUTING 1), or with a conflict's marker (§9) -- and no candidates",
        beyond.len()
    ));
    Ok(())
}

/// What the rounds of a selection came to ([`rounds`]): the candidates
/// set apart as crashing or hanging the target, and each that added
/// coverage in a round, judged -- those that pass add it still in the
/// last, as a round without an input lets those after it add only more.
struct Chosen {
    /// Set apart by the selection, by their index.
    set_apart: BTreeSet<usize>,
    /// Each candidate that added coverage, by its index, and how it ran.
    verdicts: BTreeMap<usize, Verdict>,
}

/// Of `inputs`, by size, those that add coverage ([`Judge::select`]), each
/// judged: one that is no seed, or crashes the target, keeps no other
/// out, as the next round selects again without it -- until a round
/// judges none of those it takes refused.
fn rounds(target: &str, inputs: &[&Input], judge: &mut dyn Judge) -> Result<Chosen, Error> {
    let mut chosen = Chosen {
        set_apart: BTreeSet::new(),
        verdicts: BTreeMap::new(),
    };
    loop {
        let open: Vec<usize> = (0..inputs.len())
            .filter(|index| {
                chosen
                    .verdicts
                    .get(index)
                    .is_none_or(|verdict| *verdict == Verdict::Passes)
            })
            .collect();
        let given: Vec<&Input> = open.iter().map(|&index| inputs[index]).collect();
        let selection = judge.select(target, &paths(&given))?;
        let at = |picked: usize| open.get(picked).copied();
        chosen
            .set_apart
            .extend(selection.crashing.iter().filter_map(|&picked| at(picked)));
        let new: Vec<usize> = selection
            .adding
            .iter()
            .filter_map(|&picked| at(picked))
            .filter(|index| !chosen.verdicts.contains_key(index))
            .collect();
        let new_inputs: Vec<&Input> = new.iter().map(|&index| inputs[index]).collect();
        let mut refused = false;
        for (index, verdict) in new
            .into_iter()
            .zip(judge.judge(target, &paths(&new_inputs))?)
        {
            refused |= verdict != Verdict::Passes;
            chosen.verdicts.insert(index, verdict);
        }
        if !refused {
            return Ok(chosen);
        }
    }
}

/// Of a target's `candidates`, those that add coverage over its corpus
/// ([`rounds`]): each within the budget a seed, each crashing the target a
/// row; and those the selection set apart, each run as a crash is.
fn selected(
    target: &str,
    mut candidates: Vec<(&Input, Vec<u8>)>,
    judge: &mut dyn Judge,
    judged: &mut Judged<'_, '_>,
) -> Result<(), Error> {
    candidates.sort_by(|one, other| (one.0.size, &one.0.name).cmp(&(other.0.size, &other.0.name)));
    let inputs: Vec<&Input> = candidates.iter().map(|(input, _)| *input).collect();
    let chosen = rounds(target, &inputs, judge)?;
    let set_apart: Vec<&Input> = chosen
        .set_apart
        .iter()
        .map(|&index| inputs[index])
        .collect();
    for (input, verdict) in set_apart
        .iter()
        .zip(judge.judge(target, &paths(&set_apart))?)
    {
        match verdict {
            Verdict::Crashes(says) => judged.rows.crashing(
                judged.plan,
                input,
                &says,
                judged.today,
                &judged.repository.revision,
            ),
            Verdict::NoSeed | Verdict::Passes => judged.plan.said.push(format!(
                "{}: AFL's minimisation set it apart, a crash or a hang, and a run of it passes",
                input.file()
            )),
        }
    }
    let mut joined = 0;
    for (index, verdict) in &chosen.verdicts {
        let (input, bytes) = &candidates[*index];
        match verdict {
            Verdict::Passes => {
                judged.corpora.add(
                    judged.plan,
                    target,
                    &judged.today.to_string(),
                    bytes.clone(),
                );
                joined += 1;
            }
            Verdict::NoSeed => judged.plan.said.push(format!(
                "{}: adds coverage, but the fuzz stage's measurement takes it for no seed, and \
                 stays out",
                input.file()
            )),
            Verdict::Crashes(says) => judged.rows.crashing(
                judged.plan,
                input,
                says,
                judged.today,
                &judged.repository.revision,
            ),
        }
    }
    judged.plan.said.push(format!(
        "corpus/{target}: of {} new input(s), {} add coverage over the committed corpus, \
         {joined} joined it",
        candidates.len(),
        chosen.verdicts.len()
    ));
    Ok(())
}

/// A run that tested mutants, as the survivors are read from it.
struct Tested<'a> {
    /// The revision it tested.
    revision: &'a str,
    /// When it ended.
    ended: Timestamp,
    /// Every mutant it tested.
    all: &'a [Mutant],
    /// Those that survived.
    missed: &'a [Mutant],
}

/// The newest run of each part whose baseline passed: a shard of the
/// workspace's mutants, or a part of one crate's, each known by what it
/// tried. A crate's parts are those of its newest run's cut: a part of an
/// older cut -- the crate's mutants cut into more or fewer parts since --
/// tested mutants the newer cut's parts test again.
fn newest_tested(runs: &[Run]) -> BTreeMap<String, Tested<'_>> {
    // Each crate's newest cut, by the runs' order of their start.
    let mut cuts: BTreeMap<&str, usize> = BTreeMap::new();
    for run in runs {
        if let Tried::Part { package, part, .. } = &run.name.tried {
            cuts.insert(package, part.count);
        }
    }
    let mut newest = BTreeMap::new();
    for run in runs {
        if let Tried::Part { package, part, .. } = &run.name.tried
            && cuts.get(package.as_str()) != Some(&part.count)
        {
            continue;
        }
        let (part, revision) = match &run.name.tried {
            Tried::Shard { revision, .. } | Tried::Part { revision, .. } => {
                (run.name.said(), revision)
            }
            Tried::Changed { .. } => continue,
        };
        if let Outcome::Tested {
            ended,
            tested,
            missed,
            ..
        } = &run.outcome
        {
            // In order of their start: a later run of a part replaces it.
            newest.insert(
                part,
                Tested {
                    revision,
                    ended: *ended,
                    all: tested,
                    missed,
                },
            );
        }
    }
    newest
}

/// The survivors: each mutation judged by the parts that tested it, each
/// part's newest run counting the instances it tested, over the table's
/// rows.
fn survivors(snapshot: &Snapshot, repository: &Repository, plan: &mut Plan) {
    let mut parts: Vec<Tested<'_>> = newest_tested(&snapshot.runs).into_values().collect();
    parts.sort_by_key(|part| part.ended);
    let judged: BTreeSet<(String, String)> = parts
        .iter()
        .flat_map(|part| part.all.iter().map(key))
        .collect();
    let mut found: BTreeMap<(String, String), Survivor> = BTreeMap::new();
    for part in &parts {
        for mutant in part.missed {
            let key = key(mutant);
            let row = found.entry(key.clone()).or_insert_with(|| Survivor {
                path: key.0,
                mutation: key.1,
                count: 0,
                at: Vec::new(),
                seen: day_of(part.ended),
                revision: part.revision.to_owned(),
            });
            // In order of their end: the newest part's revision.
            part.revision.clone_into(&mut row.revision);
            row.count += 1;
            row.at.push((mutant.line, mutant.column));
        }
    }
    // When the runs at each revision last ended, and when the part run
    // longest ago ended: a row found at a revision every part has run
    // since, which no part tested, is of a mutation no part has any more.
    let mut last_at: BTreeMap<&str, Timestamp> = BTreeMap::new();
    for run in &snapshot.runs {
        if let Outcome::Tested { ended, .. } = run.outcome {
            let last = last_at.entry(run.name.revision()).or_insert(ended);
            *last = (*last).max(ended);
        }
    }
    let oldest = parts.first().map(|part| part.ended);
    let mut rows = Vec::new();
    let mut before: BTreeMap<(String, String), Date> = BTreeMap::new();
    // The survivors of code that is gone, by their file and why: said once
    // a file.
    let mut of_gone_code: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
    for row in &repository.survivors {
        let key = (row.path.clone(), row.mutation.clone());
        before.insert(key.clone(), row.seen);
        if judged.contains(&key) {
            continue;
        }
        if let Some(why) = gone(repository, &row.path, &row.mutation) {
            *of_gone_code.entry((row.path.clone(), why)).or_default() += 1;
        } else if let (Some(oldest), Some(last)) = (oldest, last_at.get(row.revision.as_str()))
            && oldest > *last
        {
            plan.said.push(format!(
                "{}: `{}` in {}, found at {}, is found by no part, and every part has run since: \
                 the row goes",
                survivors::PATH,
                row.mutation,
                row.path,
                row.revision
            ));
        } else {
            rows.push(row.clone());
        }
    }
    for (key, mut row) in found {
        if let Some(why) = gone(repository, &key.0, &key.1) {
            *of_gone_code.entry((key.0, why)).or_default() += 1;
            continue;
        }
        row.at.sort_unstable();
        if let Some(seen) = before.get(&key) {
            row.seen = row.seen.min(*seen);
        }
        rows.push(row);
    }
    for ((path, why), count) in of_gone_code {
        plan.said.push(format!(
            "{path}: {count} survivor(s) of code that is gone, no row: {why}"
        ));
    }
    // A mutation the table did not list survives: a find, said once a
    // crate. How many of a listed one survive moves as the parts run at
    // their revisions, the code moving among them, and is no find -- but
    // in critical code a listed row's distinct places that grow are a find
    // of their own (`critical`). A place the code moved between two parts'
    // revisions reads as one more there: a false find, which the next pass
    // at one revision clears, the cost accepted for critical code.
    let mut new: BTreeMap<String, (usize, &Survivor)> = BTreeMap::new();
    for row in &rows {
        if !before.contains_key(&(row.path.clone(), row.mutation.clone())) {
            new.entry(crate_of(&row.path)).or_insert((0, row)).0 += 1;
        }
    }
    for (krate, (count, first)) in new {
        plan.found.push(format!(
            "{krate}: {count} mutation(s) survive that the table did not list, the first `{}` \
             in {}",
            first.mutation, first.path
        ));
    }
    rows.sort();
    plan.survivors = rows;
}

/// The survivors' table with its rows of code that is gone struck, by the
/// import's own rule run without the router's results
/// (`cargo xtask continuous strike`): what the import's `survivors` does of a row no
/// part tested, where no part ran -- a row whose file the checkout no longer
/// has, or whose file no longer names the function it was made in, goes,
/// said once a file; every other row stays as it was. What the commit that
/// takes code away runs, so that the lists' rule C-LISTS-3 finds no row of
/// it (CONTRIBUTING §10).
#[must_use]
pub fn strike(repository: &Repository) -> (Vec<Survivor>, Vec<String>) {
    let mut plan = Plan::default();
    survivors(&Snapshot::default(), repository, &mut plan);
    (plan.survivors, plan.said)
}

/// Why the code a survivor names is no longer the checkout's -- its file
/// gone, or the function it was made in no longer named in it -- or none
/// where it still is.
fn gone(repository: &Repository, path: &str, mutation: &str) -> Option<&'static str> {
    let Some(Some(text)) = repository.sources.get(path) else {
        return Some("the checkout no longer has the file");
    };
    match mutated(mutation) {
        Some(name) if !names(text, name) => {
            Some("the file no longer names the function it was made in")
        }
        Some(_) | None => None,
    }
}

/// The most characters of a survivor's path or mutation a row keeps.
const MUTATION: usize = 1000;

/// A mutant's key, as a row of the table holds it ([`field`]): its path
/// and its mutation.
fn key(mutant: &Mutant) -> (String, String) {
    let (path, mutation) = mutant.key();
    (field(path, MUTATION), field(mutation, MUTATION))
}

/// The crate a path counts to: its crate's directory, `crates/<name>` or
/// `crates/<place>/<name>` after the move
/// ([`atomos_conformance::domains::in_crate`]), or its first part where it
/// is in no crate.
fn crate_of(path: &str) -> String {
    atomos_conformance::domains::in_crate(path).map_or_else(
        || path.split('/').next().unwrap_or_default().to_owned(),
        |krate| krate.directory.to_owned(),
    )
}

/// The survivors `plan` keeps held to the depth of critical code (section
/// 7a rule 11; decision 0259 section 6; roadmap M0.133; REQ-CI-441): none
/// survives. Each survivor of a file the table of levels `repository` holds
/// rates critical that the table before the import did not list is a find
/// of its own, by its place and mutation -- the next task, with the
/// priority of a red stage-3 run. So is a new one of a row the table
/// listed: a row holds every survivor of one mutation of one file, so a new
/// one of a standing row's mutation joins it. Its survivors are counted by
/// their distinct places, not by the row's count, which moves as the parts
/// run at their revisions (the coordinator, 2026-12-22) -- two parts that
/// test one place count it twice -- and a row of more distinct places than
/// it had is a find by the places it lacked: critical code's exception to
/// that ruling (integritydepth's interdiff 4, decision 1 (a)). Distinct
/// places count a survivor two parts tested once only where both saw it at
/// one place: one whose place the code moved between their revisions reads
/// at both, as one more -- a false find, which the next pass at one
/// revision clears, the cost accepted for critical code (interdiff 5,
/// decision 1 (a)). One survivor gone and another come keeps their number,
/// and is no find. Those it listed already, each a task, are said by their
/// file and count, so that a new one is never lost among them. A survivor
/// closes by a test that tells it from the code, or by its exclusion in
/// `.cargo/mutants.toml` with why no test can; nothing else takes a row
/// away. Its rule: section 7a rule 11, class T (decision 0279's draft
/// classes): a depth of the tests, judged survivor by survivor.
fn critical(repository: &Repository, plan: &mut Plan) {
    let before: BTreeMap<(&str, &str), &Survivor> = repository
        .survivors
        .iter()
        .map(|row| ((row.path.as_str(), row.mutation.as_str()), row))
        .collect();
    let mut standing: BTreeMap<&str, u64> = BTreeMap::new();
    for row in &plan.survivors {
        if repository.levels.of(&row.path) != Some(Level::Critical) {
            continue;
        }
        let place = match before.get(&(row.path.as_str(), row.mutation.as_str())) {
            Some(earlier) if distinct(row) <= distinct(earlier) => {
                *standing.entry(row.path.as_str()).or_default() += u64::from(row.count);
                continue;
            }
            Some(earlier) => {
                *standing.entry(row.path.as_str()).or_default() += u64::from(earlier.count);
                gained(row, earlier)
            }
            None => row
                .at
                .first()
                .map_or_else(String::new, |(line, column)| format!(":{line}:{column}")),
        };
        plan.found.push(format!(
            "{}{place}: `{}` survives in critical code (\u{a7}7a rule 11): the next task, with \
             the priority of a red stage-3 run -- a test that tells it from the code, or its \
             exclusion in .cargo/mutants.toml with why no test can",
            row.path, row.mutation
        ));
    }
    for (path, count) in standing {
        plan.said.push(format!(
            "{path}: {count} survivor(s) of critical code stand in {}, each the next task with \
             the priority of a red stage-3 run (\u{a7}7a rule 11)",
            survivors::PATH
        ));
    }
}

/// How many survivors `row` holds by their distinct places -- two parts
/// that tested one place, at one revision, count it once -- or by its
/// count where it names no place.
fn distinct(row: &Survivor) -> usize {
    if row.at.is_empty() {
        usize::try_from(row.count).unwrap_or(usize::MAX)
    } else {
        row.at.iter().collect::<BTreeSet<_>>().len()
    }
}

/// Where `row`, a standing row of the survivors with more distinct places
/// than it had, `earlier`, gained them: each distinct place of its own the
/// earlier row lacked, `:<line>:<column>` and the rest after a space --
/// none where it names no place -- and how many more it holds.
fn gained(row: &Survivor, earlier: &Survivor) -> String {
    let lacked: BTreeSet<&(u32, u32)> = row
        .at
        .iter()
        .filter(|place| !earlier.at.contains(place))
        .collect();
    let places: Vec<String> = lacked
        .into_iter()
        .map(|(line, column)| format!("{line}:{column}"))
        .collect();
    let said = match places.split_first() {
        Some((first, [])) => format!(":{first}"),
        Some((first, rest)) => format!(":{first} (and {})", rest.join(" ")),
        None => String::new(),
    };
    format!(
        "{said} ({} more than the {} the table held)",
        distinct(row).saturating_sub(distinct(earlier)),
        distinct(earlier)
    )
}

/// What a module's mutants came to in its crate's pass.
#[derive(Default)]
struct Counted {
    /// Caught, or timed out.
    killed: usize,
    /// Survived.
    missed: usize,
    /// Did not compile.
    unviable: usize,
}

/// The mutants `ran`, a part of a crate's pass, tested, from its run's
/// directory among `runs`: of those of its crate, part and revision whose
/// baseline passed, the newest that began by its end -- each mutant, the
/// survivors and the unviable; none where `runs` holds no such directory.
fn tested_by<'r>(ran: &Ran, runs: &'r [Run]) -> Option<[&'r [Mutant]; 3]> {
    runs.iter()
        .filter(|run| run.name.began <= ran.ended.instant())
        .filter(|run| {
            matches!(&run.name.tried, Tried::Part { package, part, revision }
                if *package == ran.package && *part == ran.part && *revision == ran.revision)
        })
        .max_by_key(|run| run.name.began)
        .and_then(|run| match &run.outcome {
            Outcome::Tested {
                tested,
                missed,
                unviable,
                ..
            } => Some([tested.as_slice(), missed, unviable]),
            Outcome::BaselineFailed { .. } | Outcome::Unfinished(_) => None,
        })
}

/// The mutants of `pass`, a crate's newest complete pass, counted by the
/// module `levels` names apart from its crate, with its level, each part
/// from its run's directory among `runs`; none where a part's directory is
/// not there to count -- a crate's own row its crate's score. Only the
/// mutants of the pass's own crate count: a run's directory is the job's
/// word, which names no other crate's module.
fn by_module<'l>(
    pass: &Pass,
    runs: &[Run],
    levels: &'l Levels,
) -> Option<BTreeMap<(&'l str, Level), Counted>> {
    let mut counted: BTreeMap<(&str, Level), Counted> = BTreeMap::new();
    for ran in &pass.parts {
        let [all, missed, unviable] = tested_by(ran, runs)?;
        let missed: BTreeSet<&Mutant> = missed.iter().collect();
        let unviable: BTreeSet<&Mutant> = unviable.iter().collect();
        for mutant in all {
            if atomos_conformance::domains::in_crate(&mutant.path)
                .is_none_or(|krate| krate.folder != pass.package)
            {
                continue;
            }
            let Some((module, level)) = levels.row(&mutant.path) else {
                continue;
            };
            if atomos_conformance::domains::in_crate(module)
                .is_some_and(|krate| krate.within.is_empty())
            {
                continue;
            }
            let kept = counted.entry((module, level)).or_default();
            if unviable.contains(mutant) {
                kept.unviable += 1;
            } else if missed.contains(mutant) {
                kept.missed += 1;
            } else {
                kept.killed += 1;
            }
        }
    }
    Some(counted)
}

/// Each module's score (section 7a rule 11; roadmap M0.133; REQ-CI-441),
/// for every module the table of levels `repository` holds names apart
/// from its crate: counted from its crate's newest complete pass among
/// `snapshot`'s records -- every part at one key -- each part's mutants
/// read from that part's run, over the table's rows. A major module's
/// score only ever rises: one that scores lower keeps its row, its fall a
/// find; a minor or critical module's is written as it comes. A row of a
/// module the table of levels no longer names apart goes, said; with no
/// table of levels at all -- a checkout without the book -- every row
/// stays. A pass of a crate the workspace does not hold, and a mutant of
/// another crate than its pass's, score nothing.
fn module_scores(snapshot: &Snapshot, repository: &Repository, plan: &mut Plan) {
    let mut rows: BTreeMap<String, ModuleScore> = BTreeMap::new();
    for row in &repository.module_scores {
        match repository.levels.row(&row.module) {
            Some((module, _)) if module == row.module => {
                rows.insert(row.module.clone(), row.clone());
            }
            _ if repository.levels.is_empty() => {
                rows.insert(row.module.clone(), row.clone());
            }
            _ => plan.said.push(format!(
                "{}: {} is no module the specification's table of levels names apart from its \
                 crate any more: its row goes",
                modules::PATH,
                row.module
            )),
        }
    }
    for pass in mutate::passes(&snapshot.parts) {
        // A pass of a crate the workspace does not hold scores no module:
        // the record is the job's word (`scores` finds it).
        if !repository.packages.contains(&pass.package) {
            plan.said.push(format!(
                "{}: the pass of {:?} is of no crate of the workspace: its modules are not scored",
                modules::PATH,
                pass.package
            ));
            continue;
        }
        let Some(counted) = by_module(&pass, &snapshot.runs, &repository.levels) else {
            plan.said.push(format!(
                "{}: a part of {}'s pass at {} has no run's outcomes to read: its modules are \
                 not scored",
                modules::PATH,
                pass.package,
                pass.revision
            ));
            continue;
        };
        scored(&pass, counted, &mut rows, plan);
    }
    plan.module_scores = rows.into_values().collect();
}

/// The modules of `pass` written into `rows` from what their mutants came
/// to, `counted`, each held to its level: a major module's score only
/// rises, its fall a find and its row kept. Its rule: section 7a rule 11,
/// class B (decision 0279's draft classes): a budget, a figure that never
/// falls -- which the lists' rule C-LISTS-2 holds in every commit too, the
/// row of a module levelled major neither lowered nor taken away by hand.
fn scored(
    pass: &Pass,
    counted: BTreeMap<(&str, Level), Counted>,
    rows: &mut BTreeMap<String, ModuleScore>,
    plan: &mut Plan,
) {
    let revision = pass.revision.as_str();
    for ((module, level), counted) in counted {
        let Some(hundredths) = scores::of(counted.killed, counted.missed, 0) else {
            continue;
        };
        let row = ModuleScore {
            module: module.to_owned(),
            level,
            hundredths,
            killed: counted.killed,
            missed: counted.missed,
            unviable: counted.unviable,
            revision: revision.to_owned(),
            ended: pass.ended,
        };
        match rows.get(module) {
            Some(kept) if kept.ended >= row.ended => {}
            Some(kept) if level == Level::Major && kept.hundredths > hundredths => {
                plan.found.push(format!(
                    "{module}: a major module's mutation score fell from {} % at {} to {} % at \
                     {}: its tests let through mutants they caught (\u{a7}7a rule 11; roadmap \
                     M0.133); its survivors are rows of {}",
                    scores::per_cent(kept.hundredths),
                    kept.revision,
                    scores::per_cent(hundredths),
                    revision,
                    survivors::PATH
                ));
            }
            kept => {
                plan.said.push(format!(
                    "{}: {module} ({}): {} % ({} killed, {} survived, {} unviable) at \
                     {revision}{}",
                    modules::PATH,
                    level.word(),
                    scores::per_cent(hundredths),
                    counted.killed,
                    counted.missed,
                    counted.unviable,
                    kept.map_or_else(String::new, |kept| format!(
                        ", from {} %",
                        scores::per_cent(kept.hundredths)
                    ))
                ));
                rows.insert(module.to_owned(), row);
            }
        }
    }
}

/// Each crate's score, from its newest complete pass among `parts`, over
/// the table's rows `repository` holds, of the crates it holds alone: a
/// crate new to the table, or one that scores
/// as high or higher, written anew; one that scores lower kept as it was,
/// its fall a find -- a score only ever rises (roadmap M0.220).
fn scores(parts: &[Ran], repository: &Repository, plan: &mut Plan) {
    let mut rows: BTreeMap<String, Score> = repository
        .scores
        .iter()
        .map(|row| (row.package.clone(), row.clone()))
        .collect();
    for pass in mutate::passes(parts) {
        // A row of the record is the job's word, read from a directory any
        // process of the job's user writes: a pass of a crate the
        // workspace does not hold is no crate's score, and is said.
        if !repository.packages.contains(&pass.package) {
            plan.found.push(format!(
                "{}: the mutation record holds a pass of {:?}, which is no crate of the \
                 workspace at {}: a crate since gone or renamed, or a wrong or forged row, written \
                 into no score",
                mutate::RECORD,
                pass.package,
                repository.revision
            ));
            continue;
        }
        let Some(hundredths) = pass.score() else {
            continue;
        };
        let row = Score {
            package: pass.package.clone(),
            hundredths,
            caught: pass.caught,
            missed: pass.missed,
            timeout: pass.timeout,
            unviable: pass.unviable,
            revision: pass.revision.clone(),
            ended: pass.ended,
        };
        match rows.get(&pass.package) {
            Some(kept) if kept.ended >= row.ended => {}
            Some(kept) if kept.hundredths > hundredths => plan.found.push(format!(
                "{}: its mutation score fell from {} % at {} to {} % at {}: its tests let \
                 through mutants they caught (roadmap M0.220); its survivors are rows of {}",
                pass.package,
                scores::per_cent(kept.hundredths),
                kept.revision,
                scores::per_cent(hundredths),
                pass.revision,
                survivors::PATH
            )),
            kept => {
                plan.said.push(format!(
                    "{}: {}: {} % ({} caught, {} survived, {} timed out, {} unviable) at {}{}",
                    scores::PATH,
                    pass.package,
                    scores::per_cent(hundredths),
                    pass.caught,
                    pass.missed,
                    pass.timeout,
                    pass.unviable,
                    pass.revision,
                    kept.map_or_else(String::new, |kept| format!(
                        ", from {} %",
                        scores::per_cent(kept.hundredths)
                    ))
                ));
                rows.insert(pass.package.clone(), row);
            }
        }
    }
    plan.scores = rows.into_values().collect();
}

/// The fuzzing job's state, from its campaigns, judged against the
/// checkout's `line`: its last good run the newest campaign that ran its
/// time over programs no more than a day older than the line's ([`stale`]).
fn fuzzing(campaigns: &[Campaign], line: &[Landed]) -> State {
    let newest = campaigns.iter().max_by_key(|campaign| campaign.ended_at);
    let good = campaigns
        .iter()
        .filter(|campaign| campaign.ended == Ended::Completed && stale(line, campaign).is_none())
        .max_by_key(|campaign| campaign.ended_at)
        .map(|last| {
            let since = last
                .ended_at
                .instant()
                .saturating_sub(DAY)
                .unwrap_or(Timestamp::MIN);
            let ran: BTreeSet<&str> = campaigns
                .iter()
                .filter(|campaign| {
                    campaign.ended == Ended::Completed
                        && campaign.ended_at.instant() >= since
                        && stale(line, campaign).is_none()
                })
                .map(|campaign| campaign.target.as_str())
                .collect();
            Good {
                ended: last.ended_at,
                revision: last.revision.clone(),
                done: format!("{} target(s) campaigned in the day before", ran.len()),
            }
        });
    State {
        job: Job::Fuzzing,
        good,
        newest: newest.map(|campaign| campaign.ended_at),
        why: newest.map_or_else(
            || "the results hold no campaign (fuzzing.tsv)".to_owned(),
            |campaign| match (campaign.ended, stale(line, campaign)) {
                (Ended::Completed, None) => format!("{}: ran its campaign", campaign.target),
                (Ended::Completed, Some(why)) => format!(
                    "{}: ran its campaign, and is no good run: {why}",
                    campaign.target
                ),
                (Ended::Failed, _) => {
                    format!("{}: its campaign did not run its time", campaign.target)
                }
            },
        ),
    }
}

/// When a run ended, where its outcomes say -- cargo-mutants to the
/// nanosecond, which the jobs' table holds as the second it fell in -- or
/// else when it began.
fn ended(run: &Run) -> Timestamp {
    match &run.outcome {
        Outcome::Tested { ended, .. } => *ended,
        Outcome::BaselineFailed { ended, .. } => ended.unwrap_or(run.name.began),
        Outcome::Unfinished(_) => run.name.began,
    }
}

/// The mutation job's state, from its runs.
fn mutation(runs: &[Run]) -> State {
    let newest = runs.iter().max_by_key(|run| ended(run));
    let good = runs
        .iter()
        // A run is good where it tested a mutant: one whose baseline passed
        // and that tested none did nothing (the owner, 2026-12-23: a run
        // that tests nothing fails loudly).
        .filter_map(|run| match &run.outcome {
            Outcome::Tested { tested, missed, .. } if !tested.is_empty() => {
                Some((run, tested.len(), missed.len()))
            }
            Outcome::Tested { .. } | Outcome::BaselineFailed { .. } | Outcome::Unfinished(_) => {
                None
            }
        })
        .max_by_key(|(run, ..)| ended(run))
        .map(|(run, tested, missed)| Good {
            ended: Second::containing(ended(run)),
            revision: run.name.revision().to_owned(),
            done: format!(
                "{}: {tested} mutant(s) tested, {missed} survived",
                run.name.said()
            ),
        });
    State {
        job: Job::Mutation,
        good,
        newest: newest.map(|run| Second::containing(ended(run))),
        why: newest.map_or_else(
            || "the results hold no mutation run".to_owned(),
            |run| {
                let why = match &run.outcome {
                    Outcome::Tested { tested, .. } if tested.is_empty() => {
                        "its baseline passed, and it tested no mutant".to_owned()
                    }
                    Outcome::Tested { .. } => "its baseline passed, and it tested".to_owned(),
                    Outcome::BaselineFailed { summary, .. } => format!(
                        "its baseline failed ({summary}): the unchanged workspace did not \
                         build or pass its tests, so it tested no mutant"
                    ),
                    Outcome::Unfinished(why) => {
                        format!("it has not ended, running or stopped before its end: {why}")
                    }
                };
                field(&format!("{}: {why}", run.name.said()), 400)
            },
        ),
    }
}

/// Whether the listed `row`, which a sanitizer's newest judged run reports
/// no more, stays, and why: a row of Rust's code goes once its regression
/// test is there -- a run that did not report it, a race that did not
/// happen, a line that moved, fixed nothing -- and a C library's goes.
fn unreported(row: &Find, repository: &Repository) -> (bool, String) {
    let (sanitizer, kind, place, unit) = row.key();
    let key = (
        sanitizer,
        kind.to_owned(),
        place.to_owned(),
        unit.to_owned(),
    );
    match (row.code, repository.sanitizer_regressions.get(&key)) {
        (Code::Foreign, _) => (false, "the row goes".to_owned()),
        (Code::Rust, Some(held)) if held.there => {
            (false, format!("held by {}, the row goes", held.test))
        }
        (Code::Rust, Some(held)) => (
            true,
            format!(
                "its test {} ({}) is not there: the row stays",
                held.test,
                sanitizer_finds::REGRESSIONS
            ),
        ),
        (Code::Rust, None) => (
            true,
            format!(
                "no test holds it in {}: the row stays",
                sanitizer_finds::REGRESSIONS
            ),
        ),
    }
}

/// Each sanitizer's newest run that ran every unit and judged its
/// reports, and its finds.
fn judging(runs: &[SanitizerRun]) -> BTreeMap<Sanitizer, (&SanitizerRun, &[Find])> {
    let mut newest: BTreeMap<Sanitizer, (&SanitizerRun, &[Find])> = BTreeMap::new();
    for run in runs {
        if let Ok(finds) = &run.finds {
            let held = newest
                .entry(run.record.sanitizer)
                .or_insert((run, finds.as_slice()));
            if run.record.ended_at >= held.0.record.ended_at {
                *held = (run, finds.as_slice());
            }
        }
    }
    newest
}

/// The sanitizers' finds: each sanitizer's newest run that ran every unit
/// and judged its reports says its rows, over the table's; a newer run
/// that ran every unit and left no finds to read is said.
fn sanitizer_rows(snapshot: &Snapshot, repository: &Repository, plan: &mut Plan) {
    let newest = judging(&snapshot.sanitizer_runs);
    for run in &snapshot.sanitizer_runs {
        let judged_since = newest
            .get(&run.record.sanitizer)
            .is_some_and(|(judging, _)| judging.record.ended_at >= run.record.ended_at);
        if let (Ended::Completed, Err(why), false) = (run.record.ended, &run.finds, judged_since) {
            plan.said.push(format!(
                "{}: {}; its sanitizer's rows are as its newest judged run left them",
                run.record.run,
                atomos_error::said(why)
            ));
        }
    }
    let before: BTreeMap<_, &Find> = repository
        .sanitizer_finds
        .iter()
        .map(|row| (row.key(), row))
        .collect();
    let mut rows = Vec::new();
    for row in &repository.sanitizer_finds {
        match newest.get(&row.sanitizer) {
            Some((run, finds)) => {
                if finds.iter().any(|find| find.key() == row.key()) {
                    continue;
                }
                let (stays, why) = unreported(row, repository);
                plan.said.push(format!(
                    "{}: {} {} at {} in {}, found at {}, is reported by {} no more; {why}",
                    sanitizer_finds::PATH,
                    row.sanitizer.word(),
                    row.kind,
                    row.place,
                    row.unit,
                    row.revision,
                    run.record.run
                ));
                if stays {
                    rows.push(row.clone());
                }
            }
            None => rows.push(row.clone()),
        }
    }
    for (run, finds) in newest.values() {
        for find in *finds {
            let mut row = find.clone();
            let listed = before.get(&find.key());
            if let Some(listed) = listed {
                row.seen = row.seen.min(listed.seen);
            }
            // A row listed as a C library's that a run judges Rust's is a
            // find, as a new one is.
            match (listed.map(|listed| listed.code), find.code) {
                (Some(Code::Rust), _) | (Some(Code::Foreign), Code::Foreign) => {}
                (_, Code::Rust) => plan.found.push(format!(
                    "{}Sanitizer: {} at {} in {}, reported by {}: {}",
                    capitalised(find.sanitizer),
                    find.kind,
                    find.place,
                    find.unit,
                    run.record.run,
                    find.says
                )),
                (None, Code::Foreign) => plan.said.push(format!(
                    "{}Sanitizer: {} at {} in {}, in a C library's code, no verdict (decision \
                     0259 §10)",
                    capitalised(find.sanitizer),
                    find.kind,
                    find.place,
                    find.unit
                )),
            }
            rows.push(row);
        }
    }
    // Once a key, whichever code a run's two reports of it were judged.
    let mut once = BTreeMap::new();
    for row in rows {
        let key = (
            row.sanitizer,
            row.kind.clone(),
            row.place.clone(),
            row.unit.clone(),
        );
        once.entry(key).or_insert(row);
    }
    let mut rows: Vec<Find> = once.into_values().collect();
    rows.sort();
    plan.sanitizer_finds = rows;
}

/// The sanitizer's name, as its runtime's begins: `Address`, `Thread`.
fn capitalised(sanitizer: Sanitizer) -> &'static str {
    match sanitizer {
        Sanitizer::Address => "Address",
        Sanitizer::Thread => "Thread",
    }
}

/// The sanitizers' job's state, from its runs: good as far as both
/// sanitizers are -- its last good run the older of their newest judged
/// runs, none while either has none -- so that one sanitizer that stopped
/// working reads as that, whatever the other does.
fn sanitizers(runs: &[SanitizerRun]) -> State {
    let judging = judging(runs);
    let both: Vec<&(&SanitizerRun, &[Find])> = Sanitizer::ALL
        .iter()
        .filter_map(|sanitizer| judging.get(sanitizer))
        .collect();
    let good = (both.len() == Sanitizer::ALL.len())
        .then(|| both.iter().min_by_key(|(run, _)| run.record.ended_at))
        .flatten()
        .map(|(oldest, _)| Good {
            ended: Second::containing(oldest.record.ended_at),
            revision: oldest.record.revision.clone(),
            done: both
                .iter()
                .map(|(run, finds)| format!("{}: {} report(s) judged", run.record.run, finds.len()))
                .collect::<Vec<_>>()
                .join("; "),
        });
    let newest = runs
        .iter()
        .map(|run| Second::containing(run.record.ended_at))
        .max();
    let why = if runs.is_empty() {
        format!(
            "the results hold no sanitizer's run ({})",
            crate::sanitizers::RECORD
        )
    } else {
        let each: Vec<String> = Sanitizer::ALL
            .iter()
            .map(|sanitizer| {
                let last = runs
                    .iter()
                    .filter(|run| run.record.sanitizer == *sanitizer)
                    .max_by_key(|run| run.record.ended_at);
                match last.map(|run| (run, &run.finds)) {
                    None => format!("no {} run", sanitizer.word()),
                    Some((run, Ok(_))) => {
                        format!("{}: ran every unit and judged its reports", run.record.run)
                    }
                    Some((run, Err(why))) => {
                        format!("{}: {}", run.record.run, atomos_error::said(why))
                    }
                }
            })
            .collect();
        field(&each.join("; "), 400)
    };
    State {
        job: Job::Sanitizers,
        good,
        newest,
        why,
    }
}

/// The table at `path` under `root`, read; none where it is not there.
fn table<T>(
    root: &Path,
    path: &'static str,
    read: fn(&str) -> Result<Vec<T>, tables::Misread>,
) -> Result<Vec<T>, Error> {
    let file = root.join(path);
    match std::fs::read_to_string(&file) {
        Ok(text) => read(&text).map_err(|source| Error::Table { path, source }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Error::File { path: file, source }),
    }
}

/// The text of the file at `path` under `root`: none where the checkout
/// has no such file -- or `path` is no path within it, or names no Rust
/// source. A survivor's path is the router's word, and whether a file
/// names a function decides a row of a table mirrored in public: only
/// what cargo-mutants mutates and a regression's test is, a `.rs` file, is
/// read, never another kind of file of the checkout. A `.rs` file Git
/// ignores -- a build script's output under `target/` -- a path could
/// still name: generated code, which holds no secret.
///
/// # Errors
///
/// The file is a link, or could not be read.
fn source(root: &Path, path: &str) -> Result<Option<String>, Error> {
    let path = Path::new(path);
    let within = path
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)));
    if !within || path.extension().is_none_or(|extension| extension != "rs") {
        return Ok(None);
    }
    let file = root.join(path);
    if std::fs::symlink_metadata(&file).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(Error::Link { path: file });
    }
    match std::fs::read(&file) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::NotADirectory
                    | std::io::ErrorKind::IsADirectory
            ) =>
        {
            Ok(None)
        }
        Err(source) => Err(Error::File { path: file, source }),
    }
}

/// The files the mutants of `snapshot`'s runs name.
#[must_use]
pub fn named(snapshot: &Snapshot) -> BTreeSet<&str> {
    snapshot
        .runs
        .iter()
        .filter_map(|run| match &run.outcome {
            Outcome::Tested { tested, .. } => Some(tested),
            Outcome::BaselineFailed { .. } | Outcome::Unfinished(_) => None,
        })
        .flatten()
        .map(|mutant| mutant.path.as_str())
        .collect()
}

/// Files by their directory's name: each file's name and bytes.
type Files = BTreeMap<String, Vec<(String, Vec<u8>)>>;

/// Every file of each directory under `directory`, by the directory's
/// name: each file's name and bytes.
fn files_by_directory(directory: &Path) -> Result<Files, Error> {
    let wrong = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::File { path, source }
    };
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(directory).map_err(wrong(directory))? {
        let entry = entry.map_err(wrong(directory))?;
        if !entry.file_type().map_err(wrong(directory))?.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        for file in std::fs::read_dir(entry.path()).map_err(wrong(&entry.path()))? {
            let file = file.map_err(wrong(&entry.path()))?;
            if file.file_type().map_err(wrong(&file.path()))?.is_file() {
                let bytes = std::fs::read(file.path()).map_err(wrong(&file.path()))?;
                files.push((file.file_name().to_string_lossy().into_owned(), bytes));
            }
        }
        files.sort();
        found.insert(entry.file_name().to_string_lossy().into_owned(), files);
    }
    Ok(found)
}

impl Repository {
    /// What the checkout at `root` holds, `revision` its `HEAD`'s.
    ///
    /// # Errors
    ///
    /// A file that could not be read, or a table out of its form.
    pub fn read(root: &Path, revision: String, named: &BTreeSet<&str>) -> Result<Self, Error> {
        let directory = root.join("fuzz/targets");
        let targets = std::fs::read_dir(&directory)
            .and_then(|listing| {
                listing
                    .map(|entry| {
                        entry.map(|entry| entry.file_name().to_string_lossy().into_owned())
                    })
                    .collect::<Result<Vec<String>, _>>()
            })
            .map_err(|source| Error::File {
                path: directory,
                source,
            })?
            .into_iter()
            .filter_map(|name| name.strip_suffix(".rs").map(str::to_owned))
            .collect();
        let survivors: Vec<Survivor> = table(root, survivors::PATH, survivors::read)?;
        let mut sources = BTreeMap::new();
        for path in named
            .iter()
            .copied()
            .chain(survivors.iter().map(|row| row.path.as_str()))
        {
            // Under the path as a row holds it ([`key`]).
            let held = field(path, MUTATION);
            if let std::collections::btree_map::Entry::Vacant(entry) = sources.entry(held) {
                entry.insert(source(root, path)?);
            }
        }
        let mut sanitizer_regressions = BTreeMap::new();
        for regression in table(
            root,
            sanitizer_finds::REGRESSIONS,
            sanitizer_finds::read_regressions,
        )? {
            let there = source(root, &regression.file)?
                .is_some_and(|text| regressions::defines(&text, &regression.function));
            let (sanitizer, kind, place, unit) = regression.key();
            sanitizer_regressions.insert(
                (
                    sanitizer,
                    kind.to_owned(),
                    place.to_owned(),
                    unit.to_owned(),
                ),
                Held {
                    test: regression.test(),
                    there,
                },
            );
        }
        let mut held = BTreeMap::new();
        for regression in table(root, regressions::PATH, regressions::read)? {
            let there = source(root, &regression.file)?
                .is_some_and(|text| regressions::defines(&text, &regression.function));
            held.insert(
                regression.input.clone(),
                Held {
                    test: regression.test(),
                    there,
                },
            );
        }
        let packages = packages(root)?;
        // The table of levels, which a checkout without the book lacks:
        // no module of it is critical.
        let mut book = Tree::new();
        let readme = root.join(Levels::PATH);
        if std::fs::symlink_metadata(&readme).is_ok_and(|metadata| metadata.is_symlink()) {
            return Err(Error::Link { path: readme });
        }
        match std::fs::read(&readme) {
            Ok(bytes) => {
                book.insert(Levels::PATH, bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(Error::File {
                    path: readme,
                    source,
                });
            }
        }
        Ok(Self {
            revision,
            targets,
            corpus: files_by_directory(&root.join("fuzz/corpus"))?,
            survivors,
            sources,
            crashes: table(root, crashes::PATH, crashes::read)?,
            regressions: held,
            sanitizer_finds: table(root, sanitizer_finds::PATH, sanitizer_finds::read)?,
            sanitizer_regressions,
            // The files alone: the line is Git's, read by the import that
            // has the checkout's repository (`run_import`).
            line: Vec::new(),
            scores: table(root, scores::PATH, scores::read)?,
            packages,
            levels: Levels::read(&book),
            module_scores: table(root, modules::PATH, modules::read)?,
        })
    }
}

/// The workspace's crates in the checkout at `root`, by their packages'
/// names: each directory under `crates/` a manifest is directly in, named
/// by its folder, its package's name
/// ([`atomos_conformance::domains::in_crate`]). A link is no directory of
/// the checkout's and is not followed.
///
/// # Errors
///
/// A directory under `crates/` could not be read.
fn packages(root: &Path) -> Result<BTreeSet<String>, Error> {
    let mut packages = BTreeSet::new();
    let mut waiting = vec![PathBuf::from("crates")];
    while let Some(directory) = waiting.pop() {
        let wrong = |source| Error::File {
            path: root.join(&directory),
            source,
        };
        let listing = match std::fs::read_dir(root.join(&directory)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            listing => listing.map_err(wrong)?,
        };
        for entry in listing {
            let entry = entry.map_err(wrong)?;
            let path = directory.join(entry.file_name());
            let text = path.to_string_lossy();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                waiting.push(path);
            } else if let Some(krate) = atomos_conformance::domains::in_crate(&text)
                .filter(|_| atomos_conformance::domains::is_crate_manifest(&text))
            {
                packages.insert(krate.folder.to_owned());
            }
        }
    }
    Ok(packages)
}

/// `plan` made in the checkout at `root`: its seeds and regressions added
/// to the corpora, its tables written -- each file whole by the one
/// replacement (CONTRIBUTING.md §5d rule 52), so that a run cut short
/// leaves no table or input cut short for the commit after it.
///
/// # Errors
///
/// A file that could not be written.
pub fn apply(root: &Path, plan: &Plan) -> Result<(), Error> {
    for (path, bytes) in &plan.added {
        let file = root.join(path);
        let parent = file.parent().unwrap_or(root);
        std::fs::create_dir_all(parent).map_err(|source| Error::File {
            path: parent.to_owned(),
            source,
        })?;
        written(&file, bytes)?;
    }
    for (path, text) in [
        (survivors::PATH, survivors::write(&plan.survivors)),
        (crashes::PATH, crashes::write(&plan.crashes)),
        (scores::PATH, scores::write(&plan.scores)),
        (modules::PATH, modules::write(&plan.module_scores)),
        (jobs::PATH, jobs::write(&plan.jobs)),
        (
            sanitizer_finds::PATH,
            sanitizer_finds::write(&plan.sanitizer_finds),
        ),
    ] {
        write_table(root, path, text)?;
    }
    Ok(())
}

/// The table at `path` of the checkout at `root` written as `text`, which
/// its writer made.
///
/// # Errors
///
/// A row no line may hold, or the file could not be written.
fn write_table(
    root: &Path,
    path: &'static str,
    text: Result<String, atomos_tsv::Unwritable>,
) -> Result<(), Error> {
    let text = text.map_err(|source| Error::Unwritable { path, source })?;
    written(&root.join(path), text.as_bytes())
}

/// `file` written as `bytes`, whole by the one replacement (CONTRIBUTING.md
/// §5d rule 52): a run cut short leaves the file as it was.
///
/// # Errors
///
/// The file could not be written.
fn written(file: &Path, bytes: &[u8]) -> Result<(), Error> {
    replace(
        file,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut written| written.write_all(bytes),
    )
    .map_err(|source| Error::File {
        path: file.to_owned(),
        source,
    })
}

/// The survivors' table of the checkout at `root` written as `rows` make
/// it.
///
/// # Errors
///
/// A row no line may hold, or the file could not be written.
pub fn write_survivors(root: &Path, rows: &[Survivor]) -> Result<(), Error> {
    write_table(root, survivors::PATH, survivors::write(rows))
}

/// The day `now` is, UTC.
#[must_use]
pub fn day_of(now: Timestamp) -> Date {
    jiff::tz::Offset::UTC.to_datetime(now).date()
}

#[cfg(test)]
mod tests;
