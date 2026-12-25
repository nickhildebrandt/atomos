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
//!   where the corpus cannot take it, a text beyond ASCII (§1) or an input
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
//!   longer names the function it was made in ([`mutants::function`]), is
//!   of code that is gone, and no row: a run at an older revision found
//!   it. A run of the changed code alone is no part: what it tested, its
//!   part's next run tests again.
//! - **The sanitizers' finds.** Each sanitizer's newest run that ran
//!   every unit and judged its reports ([`crate::sanitizers`]) says the
//!   rows of its sanitizer: a report the table did not list is a find
//!   where it is in Rust's code, said where it is in a C library's, which
//!   gets no verdict (decision 0259 §10); a row that run no longer reports
//!   goes, its fix in. A sanitizer with no such run keeps its rows.
//! - **The jobs' state.** Each job's last good run and its newest.
//!
//! No file of the results is read through a link, nor through a file put
//! in a plain file's place as it is read ([`results::plain`]): what an
//! import reads of them lands in tables mirrored in public. Of the
//! checkout, which its own commits make, a source file a row names is
//! refused where it is a link.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use jiff::civil::Date;

use super::campaigns::{Campaign, Ended};
use super::mutants::{self, Mutant};
use super::results::{self, Input, Outcome, Run, SanitizerRun, Snapshot};
use super::runs::Tried;
use super::tables::crashes::{self, Crash, SAYS};
use super::tables::jobs::{self, Good, Job, State};
use super::tables::regressions;
use super::tables::sanitizers::{self as sanitizer_finds, Code, Find};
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
/// ASCII alone. §1 holds every text of the repository to English, a
/// corpus's too, and refuses a text in UTF-8 that holds a letter or an
/// invisible character beyond ASCII; one that holds any character beyond
/// ASCII is refused here, so that nothing the import writes is refused
/// there.
#[must_use]
pub fn holdable(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).map_or(true, str::is_ascii)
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
        fuzzing(&snapshot.campaigns),
        mutation(&snapshot.runs),
        sanitizers(&snapshot.sanitizer_runs),
    ];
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
        Some("passes now, but is a text beyond ASCII, which no file may be (CONTRIBUTING 1)")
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

/// The inputs of a target's corpus that are texts beyond ASCII, which no
/// file of the repository may be (§1): no candidates, but each run through
/// the target, and one that crashes it a row as any crash is.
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
        "corpus/{target}: {} input(s) are texts beyond ASCII, which no file of the repository \
         may be (CONTRIBUTING 1), and no candidates",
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

/// The newest run of each shard whose baseline passed.
fn newest_tested(runs: &[Run]) -> BTreeMap<u16, Tested<'_>> {
    let mut newest = BTreeMap::new();
    for run in runs {
        if let (
            Tried::Shard { index, revision },
            Outcome::Tested {
                ended,
                tested,
                missed,
            },
        ) = (&run.name.tried, &run.outcome)
        {
            // In order of their start: a later run of a part replaces it.
            newest.insert(
                *index,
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
    // their revisions, the code moving among them, and is no find.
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

/// Why the code a survivor names is no longer the checkout's -- its file
/// gone, or the function it was made in no longer named in it -- or none
/// where it still is.
fn gone(repository: &Repository, path: &str, mutation: &str) -> Option<&'static str> {
    let Some(Some(text)) = repository.sources.get(path) else {
        return Some("the checkout no longer has the file");
    };
    match mutants::function(mutation) {
        Some(name) if !names(text, name) => {
            Some("the file no longer names the function it was made in")
        }
        Some(_) | None => None,
    }
}

/// Whether `text` holds `word` as a word of Rust: no letter, digit or `_`
/// on either side of it.
fn names(text: &str, word: &str) -> bool {
    let part =
        |byte: Option<&u8>| byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    text.match_indices(word).any(|(start, _)| {
        let bytes = text.as_bytes();
        !part(start.checked_sub(1).and_then(|before| bytes.get(before)))
            && !part(bytes.get(start + word.len()))
    })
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

/// The fuzzing job's state, from its campaigns.
fn fuzzing(campaigns: &[Campaign]) -> State {
    let newest = campaigns.iter().max_by_key(|campaign| campaign.ended_at);
    let good = campaigns
        .iter()
        .filter(|campaign| campaign.ended == Ended::Completed)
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
                    campaign.ended == Ended::Completed && campaign.ended_at.instant() >= since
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
            |campaign| match campaign.ended {
                Ended::Completed => format!("{}: ran its campaign", campaign.target),
                Ended::Failed => format!("{}: its campaign did not run its time", campaign.target),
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
        .filter_map(|run| match &run.outcome {
            Outcome::Tested { tested, missed, .. } => Some((run, tested.len(), missed.len())),
            Outcome::BaselineFailed { .. } | Outcome::Unfinished(_) => None,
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
        })
    }
}

/// `plan` made in the checkout at `root`: its seeds and regressions added
/// to the corpora, its tables written.
///
/// # Errors
///
/// A file that could not be written.
pub fn apply(root: &Path, plan: &Plan) -> Result<(), Error> {
    let wrong = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::File { path, source }
    };
    for (path, bytes) in &plan.added {
        let file = root.join(path);
        let parent = file.parent().unwrap_or(root);
        std::fs::create_dir_all(parent).map_err(wrong(parent))?;
        std::fs::write(&file, bytes).map_err(wrong(&file))?;
    }
    for (path, text) in [
        (survivors::PATH, survivors::write(&plan.survivors)),
        (crashes::PATH, crashes::write(&plan.crashes)),
        (jobs::PATH, jobs::write(&plan.jobs)),
        (
            sanitizer_finds::PATH,
            sanitizer_finds::write(&plan.sanitizer_finds),
        ),
    ] {
        let text = text.map_err(|source| Error::Unwritable { path, source })?;
        let file = root.join(path);
        std::fs::write(&file, text).map_err(wrong(&file))?;
    }
    Ok(())
}

/// The day `now` is, UTC.
#[must_use]
pub fn day_of(now: Timestamp) -> Date {
    jiff::tz::Offset::UTC.to_datetime(now).date()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    use super::{Error, Held, Judge, Plan, Repository, Selection, Verdict, apply, holdable, plan};
    use crate::continuous::campaigns::{Campaign, Ended};
    use crate::continuous::results::{self, SanitizerRun, Snapshot, Unjudged};
    use crate::continuous::sanitizer_record::Recorded;
    use crate::continuous::tables::Second;
    use crate::continuous::tables::crashes::{self, Crash};
    use crate::continuous::tables::jobs::{self, Job};
    use crate::continuous::tables::sanitizers::{Code, Find};
    use crate::continuous::tables::survivors::{self, Survivor};
    use crate::sanitizers::selection::Sanitizer;

    /// A stand-in for the targets (an oracle by construction): an input
    /// crashes its target where it holds `crash` -- or `breaks`, which AFL's
    /// minimisation does not see, as a run that crashes only now and then
    /// --, is past the budget where
    /// it holds `slow`, and adds no coverage where it holds `same`; AFL's
    /// minimisation sets apart one that holds `crash` or `timeout`, as AFL
    /// sets apart a hang that a run within the import's longer ceiling
    /// passes; each word `edge:<n>` of an input is an edge it reaches, and
    /// one that names edges adds coverage, as AFL's selection takes them in
    /// the order given, only where it reaches an edge those before it did
    /// not. Every input it is given is kept, to be asked what it was given.
    #[derive(Default)]
    struct Stand {
        /// Every input it was given, judged or to select among.
        given: Vec<Vec<u8>>,
    }

    /// Whether `bytes` hold `word`.
    fn holds(bytes: &[u8], word: &[u8]) -> bool {
        bytes.windows(word.len()).any(|window| window == word)
    }

    impl Stand {
        /// The bytes of `inputs`, kept as given.
        fn read(&mut self, inputs: &[PathBuf]) -> Vec<Vec<u8>> {
            let read: Vec<Vec<u8>> = inputs
                .iter()
                .map(|input| std::fs::read(input).expect("an input"))
                .collect();
            self.given.extend(read.iter().cloned());
            read
        }
    }

    impl Judge for Stand {
        fn judge(&mut self, target: &str, inputs: &[PathBuf]) -> Result<Vec<Verdict>, Error> {
            Ok(self
                .read(inputs)
                .iter()
                .map(|bytes| {
                    if holds(bytes, b"crash") || holds(bytes, b"breaks") {
                        Verdict::Crashes(format!("panicked at {target}.rs:1:1:\tboom"))
                    } else if holds(bytes, b"slow") {
                        Verdict::NoSeed
                    } else {
                        Verdict::Passes
                    }
                })
                .collect())
        }

        fn select(&mut self, _: &str, candidates: &[PathBuf]) -> Result<Selection, Error> {
            let mut selection = Selection::default();
            let mut reached: BTreeSet<String> = BTreeSet::new();
            for (index, bytes) in self.read(candidates).iter().enumerate() {
                let text = String::from_utf8_lossy(bytes);
                let edges: BTreeSet<String> = text
                    .split_whitespace()
                    .filter(|word| word.starts_with("edge:"))
                    .map(str::to_owned)
                    .collect();
                if holds(bytes, b"crash") || holds(bytes, b"timeout") {
                    selection.crashing.insert(index);
                } else if edges.is_empty() && !holds(bytes, b"same") || !edges.is_subset(&reached) {
                    reached.extend(edges);
                    selection.adding.push(index);
                }
            }
            Ok(selection)
        }
    }

    fn put(root: &Path, path: &str, bytes: &[u8]) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, bytes).expect("written");
    }

    fn day(text: &str) -> jiff::civil::Date {
        text.parse().expect("a day")
    }

    fn second(text: &str) -> Second {
        Second::read(text).expect("a second")
    }

    fn crash(target: &str, input: &str) -> Crash {
        Crash {
            target: target.to_owned(),
            input: format!("crashes/{target}/{input}"),
            seen: day("2026-12-18"),
            revision: "d6f42adc".to_owned(),
            says: "panicked".to_owned(),
        }
    }

    /// The repository of the crash and seed tests: two targets, a seed,
    /// and four open crashes -- one still crashing, one fixed, one of a
    /// target gone, one the results no longer hold.
    fn repository() -> Repository {
        let mut corpus = BTreeMap::new();
        corpus.insert("edit".to_owned(), vec![("a".to_owned(), b"seed".to_vec())]);
        Repository {
            revision: "73472ece".to_owned(),
            targets: ["edit".to_owned(), "read_tar".to_owned()].into(),
            corpus,
            crashes: vec![
                crash("edit", "x"),
                crash("edit", "y"),
                crash("gone", "z"),
                crash("edit", "lost"),
            ],
            ..Repository::default()
        }
    }

    fn planned(snapshot: &Snapshot, repository: &Repository) -> Plan {
        plan(
            snapshot,
            repository,
            &mut Stand::default(),
            day("2026-12-22"),
        )
        .expect("planned")
    }

    fn added(plan: &Plan) -> Vec<&str> {
        plan.added.iter().map(|(path, _)| path.as_str()).collect()
    }

    /// A crash's row as the tests compare it: its input, revision, what it
    /// says and its day.
    fn row(crash: &Crash) -> (String, String, String, String) {
        (
            crash.input.clone(),
            crash.revision.clone(),
            crash.says.clone(),
            crash.seen.to_string(),
        )
    }

    /// The same, from its parts.
    fn parts(
        input: &str,
        revision: &str,
        says: &str,
        seen: &str,
    ) -> (String, String, String, String) {
        (
            input.to_owned(),
            revision.to_owned(),
            says.to_owned(),
            seen.to_owned(),
        )
    }

    /// Partition of what the repository can hold as a corpus's file: bytes
    /// with a nought byte, bytes that are no UTF-8, and ASCII text, yes; a
    /// UTF-8 text with any character beyond ASCII, no (§1).
    #[test]
    fn a_corpus_holds_bytes_and_ascii_text_alone() {
        assert!(holdable(b"seed"));
        assert!(holdable(b""));
        assert!(holdable(b"\xc3\xa4\x00"));
        assert!(holdable(b"\xff\xfe"));
        assert!(!holdable("Gr\u{fc}\u{df}e".as_bytes()));
        assert!(!holdable("\u{200b}".as_bytes()));
        assert_eq!(super::plain("id:000001,src:000000"), "id-000001-src-000000");
        assert_eq!(super::plain("f5347270daaa0ccb"), "f5347270daaa0ccb");
    }

    /// Requirement (decision 0059: every crash becomes a regression test
    /// and the next task; §7: replayed in stage 2): state transitions of a
    /// crash -- new and crashing (a row and a find), open and crashing (its
    /// row kept, its day too, at the new revision), open and fixed (a
    /// regression, its row gone), of a target gone (said), open and not in
    /// the results (kept) -- and an input the corpus holds is not taken
    /// again.
    #[test]
    fn each_crash_becomes_a_task_or_a_regression() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "crashes/edit/x", b"crash still");
        put(root, "crashes/edit/y", b"fixed now");
        put(root, "crashes/edit/new1", b"crash new");
        put(root, "crashes/edit/dup", b"seed");
        put(root, "crashes/removed/q", b"crash");
        put(root, "crashes/open.tsv", b"a list of the router's own");
        let snapshot = results::read(root).expect("read");
        let plan = planned(&snapshot, &repository());
        let rows: Vec<_> = plan.crashes.iter().map(row).collect();
        assert_eq!(
            rows,
            [
                parts(
                    "crashes/edit/new1",
                    "73472ece",
                    "panicked at edit.rs:1:1: boom",
                    "2026-12-22"
                ),
                parts(
                    "crashes/edit/x",
                    "73472ece",
                    "panicked at edit.rs:1:1: boom",
                    "2026-12-18"
                ),
                parts("crashes/edit/lost", "d6f42adc", "panicked", "2026-12-18"),
            ]
        );
        assert_eq!(added(&plan), ["fuzz/corpus/edit/crash-y"]);
        assert_eq!(
            plan.found,
            ["crashes/edit/new1, at 73472ece: panicked at edit.rs:1:1: boom"]
        );
        let said = plan.said.join("\n");
        for line in [
            "crashes/edit/lost: not in the results, and kept as it was",
            "crashes/gone/z: its target is gone",
            "crashes/removed/q: a crash of a target the repository no longer has",
            "passed over: ",
            "crashes/edit/y: crashes its target no longer, and joins its corpus as crash-y",
            "crashes/edit/dup: its target's corpus holds its bytes already",
        ] {
            assert!(said.contains(line), "{line} in {said}");
        }
    }

    /// Requirement (archreview, the coordinator 2026-12-22: a crash whose
    /// regression is a unit test closes only once that test is there):
    /// state transitions of a fixed crash the corpus cannot take -- a text
    /// beyond ASCII (§1), an input past a seed's budget (§7) -- named in
    /// `ci/fuzz-regressions.tsv` by no test (a row and a find), by a test
    /// not there (a row), by a test there (closed, no row).
    #[test]
    fn a_crash_whose_regression_is_a_unit_test_closes_once_its_test_is_there() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(
            root,
            "crashes/edit/text",
            "fixed, Gr\u{fc}\u{df}e".as_bytes(),
        );
        put(root, "crashes/edit/slow2", b"slow");
        put(root, "crashes/edit/text3", "fixed, \u{3c0}".as_bytes());
        let snapshot = results::read(root).expect("read");
        let mut repository = repository();
        repository.crashes.clear();
        let plan = planned(&snapshot, &repository);
        assert_eq!(added(&plan), Vec::<&str>::new());
        let inputs: Vec<&str> = plan.crashes.iter().map(|row| row.input.as_str()).collect();
        assert_eq!(
            inputs,
            [
                "crashes/edit/slow2",
                "crashes/edit/text",
                "crashes/edit/text3"
            ]
        );
        assert!(plan.crashes[0].says.starts_with(
            "passes now, but the fuzz stage's measurement takes it for no seed (CONTRIBUTING 7)"
        ));
        assert!(plan.crashes[1].says.ends_with(
            "its regression is a unit test, its bytes escaped, named in ci/fuzz-regressions.tsv"
        ));
        assert_eq!(plan.found.len(), 3, "{:?}", plan.found);

        let held = |test: &str, there: bool| Held {
            test: test.to_owned(),
            there,
        };
        repository.regressions = [
            (
                "crashes/edit/text".to_owned(),
                held("crates/a/src/b.rs::gross", true),
            ),
            (
                "crashes/edit/slow2".to_owned(),
                held("crates/a/src/b.rs::slow", false),
            ),
            (
                "crashes/edit/text3".to_owned(),
                held(
                    "crates/atomos-update/src/push.rs::a_writer_s_refusal_with_a_control_\
                     character_in_other_scripts_is_relayed_to_no_one",
                    false,
                ),
            ),
        ]
        .into();
        let plan = planned(&snapshot, &repository);
        let inputs: Vec<&str> = plan.crashes.iter().map(|row| row.input.as_str()).collect();
        assert_eq!(inputs, ["crashes/edit/slow2", "crashes/edit/text3"]);
        assert!(
            plan.crashes[0].says.ends_with(
                "its test crates/a/src/b.rs::slow (ci/fuzz-regressions.tsv) is not there"
            )
        );
        // Boundary: what a row says is a field of the table, 200 characters
        // at most, however long the test's name.
        assert_eq!(plan.crashes[1].says.chars().count(), crashes::SAYS);
        let said = plan.said.join("\n");
        assert!(
            said.contains(
                "crashes/edit/text: passes now, but is a text beyond ASCII, which no file \
                 may be (CONTRIBUTING 1), and is held by crates/a/src/b.rs::gross"
            ),
            "{said}"
        );
    }

    /// Requirement (fuzz/README: promote only what found something; §7:
    /// each seed within the budget; archreview: no target starves):
    /// partitions of a target's new inputs -- held already (no candidate),
    /// a text beyond ASCII (no candidate, said, and never run), adding no
    /// coverage (out), adding coverage and within the budget (a seed),
    /// adding coverage past it (said, out), crashing (a row and a find) --
    /// with no bound on how many, so that what is out never keeps another
    /// out; and a corpus of a target gone.
    #[test]
    fn only_inputs_that_add_coverage_join_the_corpus() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "corpus/read_tar/a-dup", b"seed");
        put(root, "corpus/read_tar/b-slow", b"slow");
        put(root, "corpus/read_tar/c-same", b"the same edges");
        put(root, "corpus/read_tar/f-timeout", b"timeout");
        put(
            root,
            "corpus/read_tar/text-crash",
            "crash \u{2212}".as_bytes(),
        );
        for index in 0..70 {
            put(
                root,
                &format!("corpus/read_tar/text{index:02}"),
                format!("{index} \u{2212}").as_bytes(),
            );
        }
        for index in 0..12 {
            put(
                root,
                &format!("corpus/read_tar/id:{index:06},src:000000"),
                &vec![b'x'; 20 + index],
            );
        }
        put(root, "corpus/edit/c", b"crash in a corpus");
        put(root, "corpus/edit/d", b"new for edit");
        put(root, "corpus/removed/e", b"anything");
        let snapshot = results::read(root).expect("read");
        let mut repository = repository();
        repository.crashes.clear();
        repository.corpus.insert(
            "read_tar".to_owned(),
            vec![("2026-12-22".to_owned(), b"seed".to_vec())],
        );
        let mut stand = Stand::default();
        let plan = plan(&snapshot, &repository, &mut stand, day("2026-12-22")).expect("planned");
        // A text beyond ASCII is run through its target, and never given to
        // select among.
        assert_eq!(
            stand.given.iter().filter(|bytes| !holdable(bytes)).count(),
            71
        );
        let read_tar: Vec<(&str, usize)> = plan
            .added
            .iter()
            .filter(|(path, _)| path.starts_with("fuzz/corpus/read_tar/"))
            .map(|(path, bytes)| (path.as_str(), bytes.len()))
            .collect();
        assert_eq!(read_tar.len(), 12, "every one that adds coverage");
        assert_eq!(read_tar[0], ("fuzz/corpus/read_tar/2026-12-22-2", 20));
        assert_eq!(read_tar[11], ("fuzz/corpus/read_tar/2026-12-22-13", 31));
        assert_eq!(added(&plan)[0], "fuzz/corpus/edit/2026-12-22");
        assert_eq!(
            plan.found,
            [
                "corpus/edit/c, at 73472ece: panicked at edit.rs:1:1: boom",
                "corpus/read_tar/text-crash, at 73472ece: panicked at read_tar.rs:1:1: boom",
            ]
        );
        assert_eq!(plan.crashes.len(), 2, "a crash of the corpus is a row");
        let said = plan.said.join("\n");
        for line in [
            "corpus/read_tar/b-slow: adds coverage, but the fuzz stage's measurement takes it \
             for no seed, and stays out",
            "corpus/read_tar: 71 input(s) are texts beyond ASCII",
            "corpus/read_tar: of 15 new input(s), 13 add coverage over the committed corpus, 12 \
             joined it",
            "corpus/read_tar/f-timeout: AFL's minimisation set it apart, a crash or a hang, and a \
             run of it passes",
            "corpus/removed: a corpus of a target the repository no longer has",
        ] {
            assert!(said.contains(line), "{line} in {said}");
        }
    }

    /// Requirement (the second review of 2026-12-22: what is out keeps no
    /// other out): of three inputs reaching one edge, the smallest past
    /// the budget, the selection takes the smallest first; refused, a round
    /// without it takes the next, which joins, and not the third -- each
    /// judged once. Without the rounds the edge would have no seed. So for
    /// an input that crashes the target only as it is judged: a row.
    #[test]
    fn a_candidate_the_stage_refuses_keeps_no_other_out() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "corpus/read_tar/a", b"slow edge:9");
        put(root, "corpus/read_tar/c", b"fine edge:9 xy");
        put(root, "corpus/read_tar/d", b"late edge:9 xyz");
        put(root, "corpus/edit/a", b"breaks edge:7");
        put(root, "corpus/edit/b", b"fine edge:7 xy");
        let snapshot = results::read(root).expect("read");
        let mut repository = repository();
        repository.crashes.clear();
        let mut stand = Stand::default();
        let plan = plan(&snapshot, &repository, &mut stand, day("2026-12-22")).expect("planned");
        assert_eq!(
            plan.added,
            [
                (
                    "fuzz/corpus/edit/2026-12-22".to_owned(),
                    b"fine edge:7 xy".to_vec()
                ),
                (
                    "fuzz/corpus/read_tar/2026-12-22".to_owned(),
                    b"fine edge:9 xy".to_vec()
                ),
            ]
        );
        // One that crashes the target as it is judged is a row and a find,
        // and keeps no other out either.
        assert_eq!(
            plan.found,
            ["corpus/edit/a, at 73472ece: panicked at edit.rs:1:1: boom"]
        );
        let said = plan.said.join("\n");
        for line in [
            "corpus/read_tar/a: adds coverage, but the fuzz stage's measurement takes it for no \
             seed, and stays out",
            "corpus/read_tar: of 3 new input(s), 2 add coverage over the committed corpus, 1 \
             joined it",
        ] {
            assert!(said.contains(line), "{line} in {said}");
        }
    }

    /// Requirement (archreview: an open row closes once its input passes,
    /// however full the corpus): an input of an open row is run through
    /// its target first, whether or not it would be a candidate --
    /// crashing still, its row stays at the new revision; past the budget,
    /// a row whose regression is a unit test; passing, a regression named
    /// for it -- and is never a candidate besides. An open row whose input
    /// is gone from a corpus the results hold goes (a campaign minimised it
    /// away, which the `fuzz` stage runs only once every seed passed); one
    /// of a target whose corpus they do not hold is kept.
    #[test]
    fn an_open_row_s_input_is_tried_first_and_closes_when_it_passes() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "corpus/read_tar/still", b"crash still");
        put(root, "corpus/read_tar/b-slow", b"slow");
        put(root, "corpus/read_tar/id:000007,src:000001", b"fixed");
        put(root, "corpus/read_tar/same", b"the same edges");
        let snapshot = results::read(root).expect("read");
        let mut repository = repository();
        repository.crashes = ["still", "b-slow", "id:000007,src:000001", "minimised"]
            .into_iter()
            .map(|name| Crash {
                input: format!("corpus/read_tar/{name}"),
                ..crash("read_tar", "x")
            })
            .collect();
        // A row of a target whose corpus the results do not hold: kept.
        repository.crashes.push(Crash {
            input: "corpus/edit/kept".to_owned(),
            ..crash("edit", "x")
        });
        let plan = planned(&snapshot, &repository);
        let rows: Vec<_> = plan.crashes.iter().map(row).collect();
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[2].0, "corpus/edit/kept");
        assert_eq!(rows[0].0, "corpus/read_tar/b-slow");
        assert_eq!(
            rows[1],
            parts(
                "corpus/read_tar/still",
                "73472ece",
                "panicked at read_tar.rs:1:1: boom",
                "2026-12-18"
            )
        );
        assert_eq!(
            added(&plan),
            ["fuzz/corpus/read_tar/crash-id-000007-src-000001"]
        );
        assert_eq!(plan.found, Vec::<String>::new());
        let said = plan.said.join("\n");
        for line in [
            "corpus/read_tar: of 1 new input(s), 0 add coverage",
            "corpus/read_tar/minimised: gone from its target's corpus, which a campaign \
             minimised once it passed, and the row with it",
            "corpus/edit/kept: not in the results, and kept as it was",
        ] {
            assert!(said.contains(line), "{line} in {said}");
        }
    }

    /// Partition of where a word stands in a text: alone, at either end,
    /// or as a part of a longer word, which is no mention of it.
    #[test]
    fn a_word_is_named_only_as_a_word_of_its_own() {
        assert!(super::names("fn get() {}", "get"));
        assert!(super::names("get", "get"));
        assert!(super::names("x.get", "get"));
        assert!(!super::names("fn get_all() {}", "get"));
        assert!(!super::names("forget", "get"));
        assert!(!super::names("getter forget", "get"));
        assert!(!super::names("", "get"));
    }

    /// A mutation run's directory of the fixtures.
    fn run(root: &Path, name: &str, baseline: &str, ended: &str, missed: &str, caught: &str) {
        put(
            root,
            &format!("mutants/{name}/outcomes.json"),
            format!(
                r#"{{"outcomes":[{{"scenario":"Baseline","summary":"{baseline}"}}],"end_time":"{ended}"}}"#
            )
            .as_bytes(),
        );
        put(
            root,
            &format!("mutants/{name}/missed.txt"),
            missed.as_bytes(),
        );
        put(
            root,
            &format!("mutants/{name}/caught.txt"),
            caught.as_bytes(),
        );
    }

    /// The sources of a repository: each file's text, none where it is gone.
    fn sources(files: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), text.map(str::to_owned)))
            .collect()
    }

    fn survivor(path: &str, mutation: &str, count: u32, seen: &str) -> Survivor {
        Survivor {
            path: path.to_owned(),
            mutation: mutation.to_owned(),
            count,
            at: (1..=count).map(|line| (line, 1)).collect(),
            seen: day(seen),
            revision: "0349a0d1".to_owned(),
        }
    }

    /// The runs of the survivors' test: part 0 at two revisions, the newer
    /// catching what the older found; part 1 at a baseline that failed;
    /// and a run of the changed code alone.
    fn four_runs(root: &Path) {
        run(
            root,
            "00-d3e45266-20261209T0606",
            "Success",
            "2026-12-09T07:00:00Z",
            "crates/a/src/x.rs:1:1: replace + with -\n",
            "",
        );
        run(
            root,
            "00-0349a0d1-20261212T0606",
            "Success",
            "2026-12-12T07:00:00Z",
            "crates/a/src/x.rs:9:2: replace * with /\ncrates/a/src/x.rs:3:1: replace * with /\ncrates/b/src/y.rs:2:2: replace f -> bool with true\ncrates/g/src/old.rs:1:1: replace + with -\n",
            "crates/a/src/x.rs:1:1: replace + with -\n",
        );
        run(
            root,
            "01-73472ece-20261222T0921",
            "Failure",
            "2026-12-22T09:30:00Z",
            "crates/c/src/z.rs:1:1: replace a with b\n",
            "",
        );
        run(
            root,
            "diff-0349a0d1-73472ece-20261222T1000",
            "Success",
            "2026-12-22T10:30:00Z",
            "crates/d/src/w.rs:1:1: replace a with b\n",
            "crates/a/src/x.rs:3:1: replace * with /\n",
        );
    }

    /// Requirement (decision 0059: surviving mutants listed per crate;
    /// the coordinator, 2026-12-22: a new row is the find, each row a
    /// task): state transitions of a row -- caught
    /// by its part's newer run, it goes; new, it comes; found again, it
    /// keeps its first day; untested since a part ran last, it stays;
    /// untested though every part has run since it was found, its file
    /// gone from the checkout, or its function gone from its file, it goes,
    /// and a survivor a run finds of code that is gone is no row -- a run
    /// whose baseline failed and a run of the changed code alone count for
    /// nothing.
    #[test]
    fn each_part_s_newest_tested_run_decides_its_survivors() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        four_runs(root);
        let snapshot = results::read(root).expect("read");
        let repository = Repository {
            survivors: vec![
                survivor("crates/a/src/x.rs", "replace + with -", 1, "2026-12-01"),
                Survivor {
                    revision: "d3e45266".to_owned(),
                    ..survivor(
                        "crates/a/src/x.rs",
                        "replace < with > in renamed",
                        1,
                        "2026-12-01",
                    )
                },
                survivor(
                    "crates/b/src/y.rs",
                    "replace f -> bool with true",
                    1,
                    "2026-12-02",
                ),
                survivor("crates/e/src/v.rs", "replace a with b", 2, "2026-12-03"),
                survivor(
                    "crates/e/src/u.rs",
                    "replace g -> u8 with 0",
                    1,
                    "2026-12-03",
                ),
                survivor(
                    "crates/f/src/removed.rs",
                    "replace a with b",
                    1,
                    "2026-12-03",
                ),
            ],
            sources: sources(&[
                ("crates/a/src/x.rs", Some("fn renamed() {}")),
                ("crates/b/src/y.rs", Some("fn f() -> bool { true }")),
                ("crates/e/src/u.rs", Some("fn g_renamed() -> u8 { 1 }")),
                ("crates/e/src/v.rs", Some("fn a() {}")),
                ("crates/f/src/removed.rs", None),
                ("crates/g/src/old.rs", None),
            ]),
            ..Repository::default()
        };
        let plan = planned(&snapshot, &repository);
        let rows: Vec<(&str, u32, &str, &str)> = plan
            .survivors
            .iter()
            .map(|row| {
                (
                    row.path.as_str(),
                    row.count,
                    row.revision.as_str(),
                    row.mutation.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("crates/a/src/x.rs", 2, "0349a0d1", "replace * with /"),
                (
                    "crates/b/src/y.rs",
                    1,
                    "0349a0d1",
                    "replace f -> bool with true"
                ),
                ("crates/e/src/v.rs", 2, "0349a0d1", "replace a with b"),
            ]
        );
        assert_eq!(plan.survivors[0].at, [(3, 1), (9, 2)]);
        assert_eq!(plan.survivors[0].seen, day("2026-12-12"));
        assert_eq!(
            plan.survivors[1].seen,
            day("2026-12-02"),
            "found again: its first day"
        );
        // `*` in crates/a is new; `f` in crates/b was listed.
        assert_eq!(
            plan.found,
            [
                "crates/a: 1 mutation(s) survive that the table did not list, the first \
                 `replace * with /` in crates/a/src/x.rs"
            ]
        );
        let said = plan.said.join("\n");
        for line in [
            "`replace < with > in renamed` in crates/a/src/x.rs, found at d3e45266, is found by no part, and every part has run since",
            "crates/f/src/removed.rs: 1 survivor(s) of code that is gone, no row: the checkout no longer has the file",
            "crates/g/src/old.rs: 1 survivor(s) of code that is gone, no row: the checkout no longer has the file",
            "crates/e/src/u.rs: 1 survivor(s) of code that is gone, no row: the file no longer names the function it was made in",
        ] {
            assert!(said.contains(line), "{line} in {said}");
        }
    }

    /// Requirement (decision 0059: a new find as loud as a red test): a
    /// mutation the table did not list is a find, said once its crate; one
    /// more instance of a listed one is none.
    #[test]
    fn a_mutation_the_table_did_not_list_is_a_find() {
        assert_eq!(super::crate_of("crates/a/src/x.rs"), "crates/a");
        // After the move, a crate's directory under its place.
        assert_eq!(
            super::crate_of("crates/foundation/atomos-a/src/x.rs"),
            "crates/foundation/atomos-a"
        );
        assert_eq!(
            super::crate_of("crates/desktop/apps/clocks/atomos-clocks/src/x.rs"),
            "crates/desktop/apps/clocks/atomos-clocks"
        );
        assert_eq!(super::crate_of("xtask/src/main.rs"), "xtask");
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        run(
            root,
            "00-d3e45266-20261209T0606",
            "Success",
            "2026-12-09T07:00:00Z",
            "crates/a/src/x.rs:1:1: replace + with -\ncrates/a/src/x.rs:4:1: replace + with -\ncrates/a/src/x.rs:2:1: replace - with +\n",
            "",
        );
        let snapshot = results::read(root).expect("read");
        let repository = Repository {
            survivors: vec![survivor(
                "crates/a/src/x.rs",
                "replace + with -",
                1,
                "2026-12-01",
            )],
            sources: sources(&[("crates/a/src/x.rs", Some(""))]),
            ..Repository::default()
        };
        assert_eq!(
            planned(&snapshot, &repository).found,
            [
                "crates/a: 1 mutation(s) survive that the table did not list, the first \
                 `replace - with +` in crates/a/src/x.rs"
            ]
        );
    }

    /// State transitions across parts: each part's newest run counts the
    /// instances of a mutation it tested -- at two revisions, the one that
    /// moved between the parts counting twice until its older part runs
    /// again; at one revision, each part its own -- the row at the newest
    /// part's revision; and a part that catches its instances takes them
    /// off.
    #[test]
    fn a_mutation_s_instances_are_counted_by_each_part_that_tested_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let mutation = "crates/a/src/x.rs:{}:1: replace + with -\n";
        run(
            root,
            "01-0349a0d1-20261212T0606",
            "Success",
            "2026-12-12T07:00:00Z",
            &(mutation.replace("{}", "8") + &mutation.replace("{}", "5")),
            "",
        );
        run(
            root,
            "00-d3e45266-20261209T0606",
            "Success",
            "2026-12-09T07:00:00Z",
            &mutation.replace("{}", "2"),
            "",
        );
        let snapshot = results::read(root).expect("read");
        let repository = Repository {
            sources: sources(&[("crates/a/src/x.rs", Some(""))]),
            ..Repository::default()
        };
        let plan = planned(&snapshot, &repository);
        assert_eq!(plan.survivors.len(), 1);
        assert_eq!(plan.survivors[0].count, 3);
        assert_eq!(plan.survivors[0].at, [(2, 1), (5, 1), (8, 1)]);
        assert_eq!(plan.survivors[0].revision, "0349a0d1");
        assert_eq!(plan.survivors[0].seen, day("2026-12-09"));

        // Part 0 runs at part 1's revision: its run counts for it.
        run(
            root,
            "00-0349a0d1-20261212T0506",
            "Success",
            "2026-12-12T06:00:00Z",
            &mutation.replace("{}", "12"),
            "",
        );
        let snapshot = results::read(root).expect("read");
        let plan = planned(&snapshot, &repository);
        assert_eq!(plan.survivors[0].count, 3);
        assert_eq!(plan.survivors[0].at, [(5, 1), (8, 1), (12, 1)]);

        // Part 1 runs again and catches its two: part 0's one stays.
        run(
            root,
            "01-0349a0d1-20261212T0606",
            "Success",
            "2026-12-12T07:00:00Z",
            "",
            &(mutation.replace("{}", "8") + &mutation.replace("{}", "5")),
        );
        let snapshot = results::read(root).expect("read");
        let plan = planned(&snapshot, &repository);
        assert_eq!(plan.survivors.len(), 1);
        assert_eq!(plan.survivors[0].at, [(12, 1)]);
    }

    /// Requirement (archreview r6, R6-1: a job's state said positively):
    /// state transitions of each job -- no run at all, a good run then
    /// failing ones, a good run newest -- each said with why.
    #[test]
    fn each_job_s_last_good_run_and_newest_are_said() {
        let empty = planned(&Snapshot::default(), &Repository::default());
        assert_eq!(empty.jobs[0].job, Job::Fuzzing);
        assert_eq!(empty.jobs[0].good, None);
        assert_eq!(
            empty.jobs[0].why,
            "the results hold no campaign (fuzzing.tsv)"
        );
        assert_eq!(empty.jobs[1].why, "the results hold no mutation run");

        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        run(
            root,
            "00-d3e45266-20261209T0606",
            "Success",
            "2026-12-09T07:00:00.999999999Z",
            "a.rs:1:1: x\n",
            "a.rs:2:1: y\n",
        );
        run(
            root,
            "01-73472ece-20261222T0921",
            "Failure",
            "2026-12-22T09:30:00Z",
            "",
            "",
        );
        std::fs::create_dir_all(root.join("mutants/02-73472ece-20261222T1021")).expect("made");
        let campaign = |ended: &str, target: &str, end: Ended| Campaign {
            ended_at: second(ended),
            revision: "73472ece".to_owned(),
            target: target.to_owned(),
            ended: end,
        };
        let mut snapshot = results::read(root).expect("read");
        // The files of the run that tested, not of those that did not.
        assert_eq!(super::named(&snapshot), ["a.rs"].into());
        snapshot.campaigns = vec![
            campaign("2026-12-20T10:00:00Z", "read_old", Ended::Completed),
            campaign("2026-12-21T10:00:00Z", "edit", Ended::Completed),
            campaign("2026-12-22T09:00:00Z", "read_tar", Ended::Completed),
            campaign("2026-12-22T09:00:00Z", "read_tar", Ended::Completed),
            campaign("2026-12-22T11:00:00Z", "lex_sql", Ended::Failed),
        ];
        let plan = planned(&snapshot, &Repository::default());
        let fuzzing = &plan.jobs[0];
        let good = fuzzing.good.as_ref().expect("a good campaign");
        assert_eq!(good.ended, second("2026-12-22T09:00:00Z"));
        assert_eq!(good.done, "2 target(s) campaigned in the day before");
        assert_eq!(fuzzing.newest, Some(second("2026-12-22T11:00:00Z")));
        assert_eq!(fuzzing.why, "lex_sql: its campaign did not run its time");
        let mutation = &plan.jobs[1];
        let good = mutation.good.as_ref().expect("a good run");
        // cargo-mutants' end to the nanosecond, as the second it fell in.
        assert_eq!(good.ended, second("2026-12-09T07:00:00Z"));
        assert_eq!(good.revision, "d3e45266");
        assert_eq!(good.done, "shard 0: 2 mutant(s) tested, 1 survived");
        assert_eq!(mutation.newest, Some(second("2026-12-22T10:21:00Z")));
        assert_eq!(
            mutation.why,
            "shard 2: it has not ended, running or stopped before its end: it left no outcomes.json"
        );

        snapshot.runs.truncate(2);
        snapshot.campaigns.truncate(3);
        let plan = planned(&snapshot, &Repository::default());
        assert_eq!(plan.jobs[0].why, "read_tar: ran its campaign");
        assert!(
            plan.jobs[1]
                .why
                .starts_with("shard 1: its baseline failed (Failure)")
        );
        assert_eq!(
            plan.jobs[1].newest,
            Some(second("2026-12-22T09:30:00Z")),
            "its outcomes' end"
        );
        snapshot.runs.truncate(1);
        let plan = planned(&snapshot, &Repository::default());
        assert_eq!(
            plan.jobs[1].why,
            "shard 0: its baseline passed, and it tested"
        );
    }

    /// Property (metamorphic): an import of results the checkout already
    /// holds -- the same results imported twice -- finds nothing, adds
    /// nothing, and writes the same tables.
    #[test]
    fn the_same_results_imported_twice_change_nothing_the_second_time() {
        let directory = tempfile::tempdir().expect("a directory");
        let checkout = directory.path().join("checkout");
        let results = directory.path().join("results");
        put(&checkout, "fuzz/targets/edit.rs", b"");
        put(&checkout, "fuzz/corpus/edit/a", b"seed");
        std::fs::create_dir_all(checkout.join("ci")).expect("made");
        put(&results, "crashes/edit/c1", b"crash one");
        put(&results, "crashes/edit/c2", b"passes now");
        put(&results, "corpus/edit/s1", b"new seed");
        put(
            &results,
            "corpus/edit/id:000002,src:000001",
            b"a crash in the corpus",
        );
        run(
            &results,
            "00-d3e45266-20261209T0606",
            "Success",
            "2026-12-09T07:00:00Z",
            "crates/a/src/x.rs:1:1: replace + with -\n",
            "crates/a/src/x.rs:2:1: replace - with +\n",
        );
        put(&checkout, "crates/a/src/x.rs", b"");
        let snapshot = results::read(&results).expect("read");
        let named = super::named(&snapshot);
        let read = || Repository::read(&checkout, "73472ece".to_owned(), &named).expect("read");
        let first = planned(&snapshot, &read());
        assert_eq!(first.found.len(), 3, "{:?}", first.found);
        apply(&checkout, &first).expect("applied");
        let second = planned(&snapshot, &read());
        assert_eq!(second.found, Vec::<String>::new());
        assert_eq!(second.added, []);
        assert_eq!(second.survivors, first.survivors);
        assert_eq!(second.crashes, first.crashes);
        assert_eq!(second.jobs, first.jobs);
    }

    /// Verifies: REQ-CI-792. Technique: equivalence partitioning of a row
    /// of `ci/sanitizer-regressions.tsv` -- its test there, its test not
    /// there. Oracle: the list's form: each find's key, and whether the
    /// test it names is defined under `#[test]` in its file.
    #[test]
    fn the_sanitizers_regressions_are_read_with_whether_their_tests_are_there() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "fuzz/targets/edit.rs", b"");
        put(root, "fuzz/corpus/edit/a", b"seed");
        put(root, "crates/a/tests/t.rs", b"#[test]\nfn held() {}\n");
        put(
            root,
            "ci/sanitizer-regressions.tsv",
            b"# kind: data\n\
              thread\tdata race\tcrates/a/src/x.rs:3\tatomos-a\tcrates/a/tests/t.rs::held\ta race\n\
              address\tSEGV\tcrates/a/src/x.rs:4\tatomos-a\tcrates/a/tests/t.rs::gone\ta read\n",
        );
        let repository =
            Repository::read(root, "73472ece".to_owned(), &BTreeSet::new()).expect("read");
        let held = |test: &str, there| Held {
            test: test.to_owned(),
            there,
        };
        assert_eq!(
            repository.sanitizer_regressions,
            [
                (
                    (
                        Sanitizer::Thread,
                        "data race".to_owned(),
                        "crates/a/src/x.rs:3".to_owned(),
                        "atomos-a".to_owned()
                    ),
                    held("crates/a/tests/t.rs::held", true)
                ),
                (
                    (
                        Sanitizer::Address,
                        "SEGV".to_owned(),
                        "crates/a/src/x.rs:4".to_owned(),
                        "atomos-a".to_owned()
                    ),
                    held("crates/a/tests/t.rs::gone", false)
                ),
            ]
            .into()
        );
    }

    /// Writes the checkout the read-back specification reads under `root`:
    /// a target beside a file that is none, its corpus with a nested file
    /// and a stray one, a source file and a test, the fuzz regressions
    /// naming a held, a gone and a missing test, the survivors naming a
    /// present and a gone source, the crashes, and a manifest.
    fn put_checkout(root: &Path) {
        put(root, "fuzz/targets/edit.rs", b"");
        put(root, "fuzz/targets/README", b"");
        put(root, "fuzz/corpus/edit/a", b"seed");
        put(root, "fuzz/corpus/edit/sub/deeper", b"no seed");
        put(root, "fuzz/corpus/stray", b"no target's");
        put(root, "crates/a/src/x.rs", b"");
        put(root, "crates/a/tests/t.rs", b"#[test]\nfn held() {}\n");
        put(
            root,
            "ci/fuzz-regressions.tsv",
            b"# kind: data\n\
              crashes/edit/a1\tcrates/a/tests/t.rs::held\tbeyond ASCII\n\
              crashes/edit/a2\tcrates/a/tests/t.rs::gone\tbeyond ASCII\n\
              crashes/edit/a3\tcrates/a/tests/none.rs::held\tbeyond ASCII\n",
        );
        put(
            root,
            survivors::PATH,
            survivors::write(&[
                survivor("crates/a/src/x.rs", "replace + with -", 1, "2026-12-01"),
                survivor("crates/a/src/gone.rs", "replace + with -", 1, "2026-12-01"),
            ])
            .expect("written")
            .as_bytes(),
        );
        put(
            root,
            crashes::PATH,
            crashes::write(&[crash("edit", "x")])
                .expect("written")
                .as_bytes(),
        );
        put(root, "crates/a/Cargo.toml", b"replace");
    }

    /// Specification of the checkout's side: the repository read from its
    /// files -- its targets, its corpora, its tables, the files its rows
    /// name that it no longer has -- and a plan applied, read back as the
    /// plan.
    #[test]
    fn a_plan_applied_reads_back_from_the_checkout() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put_checkout(root);
        let named = [
            "../outside",
            "crates",
            "crates/a/src/x.rs/y",
            "crates/a/Cargo.toml",
        ]
        .into();
        let long = format!("{}.rs", "x".repeat(300));
        let refused = Repository::read(root, String::new(), &[long.as_str()].into())
            .expect_err("a name no file system takes");
        assert!(atomos_error::said(&refused).contains(" could not be read or written"));
        let repository = Repository::read(root, "73472ece".to_owned(), &named).expect("read");
        assert_eq!(repository.targets, ["edit".to_owned()].into());
        assert_eq!(
            repository.corpus["edit"],
            [("a".to_owned(), b"seed".to_vec())]
        );
        assert_eq!(repository.crashes, [crash("edit", "x")]);
        let held = |test: &str, there| Held {
            test: test.to_owned(),
            there,
        };
        assert_eq!(
            repository.regressions,
            [
                (
                    "crashes/edit/a1".to_owned(),
                    held("crates/a/tests/t.rs::held", true)
                ),
                (
                    "crashes/edit/a2".to_owned(),
                    held("crates/a/tests/t.rs::gone", false)
                ),
                (
                    "crashes/edit/a3".to_owned(),
                    held("crates/a/tests/none.rs::held", false)
                ),
            ]
            .into()
        );
        assert_eq!(
            repository.sources,
            sources(&[
                ("../outside", None),
                ("crates", None),
                ("crates/a/Cargo.toml", None),
                ("crates/a/src/gone.rs", None),
                ("crates/a/src/x.rs", Some("")),
                ("crates/a/src/x.rs/y", None),
            ])
        );

        let mut plan = planned(&Snapshot::default(), &repository);
        plan.added
            .push(("fuzz/corpus/read_tar/new".to_owned(), b"new".to_vec()));
        apply(root, &plan).expect("applied");
        assert_eq!(
            std::fs::read(root.join("fuzz/corpus/read_tar/new")).expect("written"),
            b"new"
        );
        let again = Repository::read(root, "73472ece".to_owned(), &named).expect("read");
        assert_eq!(again.crashes, plan.crashes);
        assert_eq!(again.survivors, plan.survivors);
        assert_eq!(again.sanitizer_finds, plan.sanitizer_finds);
        let jobs = jobs::read(&std::fs::read_to_string(root.join(jobs::PATH)).expect("written"))
            .expect("read");
        assert_eq!(jobs, plan.jobs);
    }

    fn sanitizer_find(sanitizer: Sanitizer, place: &str, code: Code, seen: &str) -> Find {
        Find {
            sanitizer,
            kind: "heap-use-after-free".to_owned(),
            place: place.to_owned(),
            code,
            unit: "atomos-syscall".to_owned(),
            seen: day(seen),
            revision: "46b25c9926".to_owned(),
            says: "heap-use-after-free in f".to_owned(),
        }
    }

    fn sanitizer_run(
        sanitizer: Sanitizer,
        run: &str,
        ended: &str,
        finds: Result<Vec<Find>, Unjudged>,
    ) -> SanitizerRun {
        SanitizerRun {
            record: Recorded {
                ended_at: second(ended).instant(),
                revision: "46b25c9926".to_owned(),
                sanitizer,
                run: run.to_owned(),
                ended: if finds == Err(Unjudged::Stopped) {
                    Ended::Failed
                } else {
                    Ended::Completed
                },
            },
            finds,
        }
    }

    /// The sanitizers' runs of the import's tests, and the table they are
    /// imported over: AddressSanitizer's older run that completed, its
    /// newest that completed and a newer that failed; ThreadSanitizer's
    /// older run that judged its reports and a newer that left no finds;
    /// and a row the newest reports again, one it reports no more, and one
    /// of ThreadSanitizer's.
    fn sanitizers_runs() -> (Snapshot, Repository) {
        let (address, thread) = (Sanitizer::Address, Sanitizer::Thread);
        let snapshot = Snapshot {
            sanitizer_runs: vec![
                sanitizer_run(
                    address,
                    "address-new",
                    "2026-12-25T03:00:00Z",
                    Ok(vec![
                        sanitizer_find(address, "again.rs:1", Code::Rust, "2026-12-25"),
                        sanitizer_find(address, "new.rs:2", Code::Rust, "2026-12-25"),
                        sanitizer_find(address, "libgiac.so.0", Code::Foreign, "2026-12-25"),
                    ]),
                ),
                // Older, though read after: the newer says the rows.
                sanitizer_run(
                    address,
                    "address-old",
                    "2026-12-24T01:00:00Z",
                    Ok(vec![sanitizer_find(
                        address,
                        "old.rs:1",
                        Code::Rust,
                        "2026-12-24",
                    )]),
                ),
                sanitizer_run(
                    address,
                    "address-stopped",
                    "2026-12-25T04:00:00Z",
                    Err(Unjudged::Stopped),
                ),
                sanitizer_run(
                    thread,
                    "thread-old",
                    "2026-12-24T02:00:00Z",
                    Ok(vec![
                        sanitizer_find(thread, "kept.rs:4", Code::Rust, "2026-12-24"),
                        sanitizer_find(thread, "race.rs:7", Code::Rust, "2026-12-24"),
                        sanitizer_find(thread, "turned.rs:5", Code::Rust, "2026-12-24"),
                    ]),
                ),
                sanitizer_run(
                    thread,
                    "thread-unjudged",
                    "2026-12-25T02:00:00Z",
                    Err(Unjudged::Unwritten),
                ),
            ],
            ..Snapshot::default()
        };
        let repository = Repository {
            sanitizer_finds: vec![
                sanitizer_find(address, "again.rs:1", Code::Rust, "2026-12-20"),
                sanitizer_find(address, "fixed.rs:3", Code::Rust, "2026-12-20"),
                sanitizer_find(address, "unheld.rs:5", Code::Rust, "2026-12-20"),
                sanitizer_find(address, "untested.rs:6", Code::Rust, "2026-12-20"),
                sanitizer_find(address, "libgone.so.1", Code::Foreign, "2026-12-20"),
                sanitizer_find(thread, "kept.rs:4", Code::Rust, "2026-12-21"),
                sanitizer_find(thread, "turned.rs:5", Code::Foreign, "2026-12-20"),
            ],
            sanitizer_regressions: [("fixed.rs:3", true), ("untested.rs:6", false)]
                .into_iter()
                .map(|(place, there)| {
                    (
                        (
                            address,
                            "heap-use-after-free".to_owned(),
                            place.to_owned(),
                            "atomos-syscall".to_owned(),
                        ),
                        Held {
                            test: format!("crates/atomos-syscall/src/lib.rs::{}", &place[..5]),
                            there,
                        },
                    )
                })
                .collect(),
            ..Repository::default()
        };
        (snapshot, repository)
    }

    /// Verifies: REQ-CI-792. Technique: state transition of a row of
    /// `ci/sanitizer-finds.tsv` -- listed and reported again, listed as a C
    /// library's and reported as Rust's, listed and reported no more (of
    /// Rust's code held by a test that is there, by one that is not, by
    /// none; of a C library's), listed and reported by an older run where the
    /// newest left no finds, listed of a sanitizer with no run, new in
    /// Rust's code, new in a C library's -- over each sanitizer's runs
    /// (`sanitizers_runs`). Oracle: the module's rules --
    /// the newest judged run says its sanitizer's rows, a new row of Rust's
    /// code a find and one of a C library's said, a row of Rust's code
    /// reported no more gone only once its regression test is there, a row
    /// reported again keeping its first day.
    #[test]
    fn a_sanitizer_s_newest_judged_run_says_its_rows_and_a_new_one_of_rust_is_a_find() {
        let (snapshot, repository) = sanitizers_runs();
        let plan = planned(&snapshot, &repository);
        let rows: Vec<(&str, &str, String)> = plan
            .sanitizer_finds
            .iter()
            .map(|row| {
                (
                    row.sanitizer.word(),
                    row.place.as_str(),
                    row.seen.to_string(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("address", "again.rs:1", "2026-12-20".to_owned()),
                ("address", "libgiac.so.0", "2026-12-25".to_owned()),
                ("address", "new.rs:2", "2026-12-25".to_owned()),
                ("address", "unheld.rs:5", "2026-12-20".to_owned()),
                ("address", "untested.rs:6", "2026-12-20".to_owned()),
                ("thread", "kept.rs:4", "2026-12-21".to_owned()),
                ("thread", "race.rs:7", "2026-12-24".to_owned()),
                ("thread", "turned.rs:5", "2026-12-20".to_owned()),
            ]
        );
        assert_eq!(
            plan.found,
            [
                "AddressSanitizer: heap-use-after-free at new.rs:2 in atomos-syscall, reported by \
                 address-new: heap-use-after-free in f",
                "ThreadSanitizer: heap-use-after-free at race.rs:7 in atomos-syscall, reported by \
                 thread-old: heap-use-after-free in f",
                "ThreadSanitizer: heap-use-after-free at turned.rs:5 in atomos-syscall, reported by \
                 thread-old: heap-use-after-free in f"
            ]
        );
        let said = plan.said.join("\n");
        assert!(
            said.contains(
                "ci/sanitizer-finds.tsv: address heap-use-after-free at fixed.rs:3 in \
                 atomos-syscall, found at 46b25c9926, is reported by address-new no more; held \
                 by crates/atomos-syscall/src/lib.rs::fixed, the row goes"
            ),
            "{said}"
        );
        // Of Rust's code and reported no more, a row stays until the test
        // that holds it is there; a C library's goes.
        for (place, why) in [
            (
                "unheld.rs:5",
                "no test holds it in ci/sanitizer-regressions.tsv: the row stays",
            ),
            (
                "untested.rs:6",
                "its test crates/atomos-syscall/src/lib.rs::untes \
                 (ci/sanitizer-regressions.tsv) is not there: the row stays",
            ),
            ("libgone.so.1", "the row goes"),
        ] {
            assert!(
                said.contains(&format!(
                    "address heap-use-after-free at {place} in atomos-syscall, found at \
                     46b25c9926, is reported by address-new no more; {why}"
                )),
                "{said}"
            );
        }
        assert!(
            said.contains(
                "AddressSanitizer: heap-use-after-free at libgiac.so.0 in atomos-syscall, in a C \
                 library's code, no verdict (decision 0259 §10)"
            ),
            "{said}"
        );
        assert!(
            said.contains(
                "thread-unjudged: it left no finds.tsv; its sanitizer's rows are as its newest \
                 judged run left them"
            ),
            "{said}"
        );

        // Imported again: nothing new, the rows as they were.
        let again = Repository {
            sanitizer_finds: plan.sanitizer_finds.clone(),
            ..Repository::default()
        };
        let second = planned(&snapshot, &again);
        assert_eq!(second.found, Vec::<String>::new());
        assert_eq!(second.sanitizer_finds, plan.sanitizer_finds);

        // No run at all: the rows stay.
        let none = planned(&Snapshot::default(), &again);
        assert_eq!(none.sanitizer_finds, plan.sanitizer_finds);
    }

    /// Verifies: REQ-CI-792. Technique: equivalence partitioning of the
    /// sanitizers' job's state by its newest run -- one that failed, one
    /// that judged its reports, none. Oracle: `ci/continuous-jobs.tsv`'s
    /// rules: the last good run the newest that judged its reports, and why
    /// the newest is or is not good.
    #[test]
    fn the_sanitizers_job_s_state_is_its_newest_run_and_its_newest_judged() {
        let (snapshot, repository) = sanitizers_runs();
        let plan = planned(&snapshot, &repository);
        let state = &plan.jobs[2];
        assert_eq!(state.job, Job::Sanitizers);
        assert_eq!(state.newest, Some(second("2026-12-25T04:00:00Z")));
        assert_eq!(
            state.why,
            "address-stopped: it did not run every unit; thread-unjudged: it left no finds.tsv"
        );
        // Both judged: the older of the two is the job's last good run.
        let good = state.good.as_ref().expect("a good run");
        assert_eq!(
            (good.ended, good.revision.as_str(), good.done.as_str()),
            (
                second("2026-12-24T02:00:00Z"),
                "46b25c9926",
                "address-new: 3 report(s) judged; thread-old: 3 report(s) judged"
            )
        );
        let none = planned(&Snapshot::default(), &repository);
        assert_eq!(none.jobs[2].good, None);
        assert_eq!(
            none.jobs[2].why,
            "the results hold no sanitizer's run (sanitizers.tsv)"
        );
        // One sanitizer judged, the other never run: no good run, as the
        // job is good only as far as both are.
        let judged = Snapshot {
            sanitizer_runs: vec![sanitizer_run(
                Sanitizer::Thread,
                "thread-judged",
                "2026-12-25T05:00:00Z",
                Ok(Vec::new()),
            )],
            ..Snapshot::default()
        };
        let state = planned(&judged, &Repository::default()).jobs.remove(2);
        assert_eq!(state.good, None);
        assert_eq!(
            state.why,
            "no address run; thread-judged: ran every unit and judged its reports"
        );
    }

    /// Partition of what keeps a checkout from being read or a plan from
    /// being applied: no targets, a table out of form or unreadable, no
    /// corpora, a file where a directory belongs.
    #[test]
    fn what_cannot_be_read_or_written_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let said = |error: Error| atomos_error::said(&error);
        assert!(
            said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("no targets"))
                .contains("fuzz/targets could not be read")
        );
        put(root, "fuzz/targets/edit.rs", b"");
        put(root, survivors::PATH, b"x\n");
        assert!(
            said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("a bad table"))
                .contains("ci/mutants-survived.tsv is out of its form: line 1")
        );
        std::fs::remove_file(root.join(survivors::PATH)).expect("removed");
        std::fs::create_dir_all(root.join(survivors::PATH)).expect("made");
        assert!(
            said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("a directory"))
                .contains("ci/mutants-survived.tsv could not be read")
        );
        std::fs::remove_dir(root.join(survivors::PATH)).expect("removed");
        // A file a row names, a link: refused, the file it points at
        // read by no part (review of 2026-12-22, finding 8).
        put(root, "elsewhere", b"a host's secret");
        put(root, "crates/a/src/x.rs", b"");
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("crates/a/src/link.rs"))
            .expect("linked");
        let error = Repository::read(root, String::new(), &["crates/a/src/link.rs"].into())
            .expect_err("a link");
        assert!(
            said(error)
                .ends_with("crates/a/src/link.rs is a link, which an import reads no file through")
        );
        assert!(
            said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("no corpora"))
                .contains("fuzz/corpus could not be read")
        );
        put(root, "fuzz/corpus", b"a file");
        let blocked = Plan {
            added: vec![("fuzz/corpus/edit/a".to_owned(), b"seed".to_vec())],
            ..Plan::default()
        };
        assert!(
            said(apply(root, &blocked).expect_err("a file in the way"))
                .contains("fuzz/corpus/edit could not be read or written")
        );
        assert!(
            said(apply(&root.join("absent"), &Plan::default()).expect_err("no ci"))
                .contains("ci/mutants-survived.tsv could not be read or written")
        );
        // A row no line of its table may hold is refused, never written.
        let unwritable = Plan {
            jobs: vec![jobs::State {
                job: Job::Fuzzing,
                good: None,
                newest: None,
                why: "a\tb".to_owned(),
            }],
            ..Plan::default()
        };
        assert!(
            said(apply(root, &unwritable).expect_err("a tab in a column"))
                .contains("ci/continuous-jobs.tsv could not be written: a row is no line of it")
        );
    }
}
