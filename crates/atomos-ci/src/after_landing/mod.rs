// SPDX-License-Identifier: Apache-2.0

//! The tier after landing, `after-landing`: what no single change
//! decides, judged on `develop` after each move (the study landingdesign's
//! tier P, §3.2; decision 0358 point 2's
//! whole-tree coverage placed in it; the owner's "landing until 1.0",
//! D-20261229-0221 point 2: coverage, replay and flakes run on develop
//! right after the landing).
//!
//! **What it runs** is the driver's plan of the `after-landing` tier, like
//! every tier's ([`crate::plan::plan`]): the docs whole, the doc build,
//! every fuzz corpus replayed, the tests of the crates the landed range
//! changed and their flakes' rounds -- the range beginning after the tree
//! the last run judged ([`crate::base::VARIABLE`]) -- and the whole tree's
//! coverage, its gaps lowered from its measure into the run's directory
//! and a loss failed with its file named ([`crate::coverage::LOWERED`]).
//! Where the range puts every crate in scope, the tests are judged once,
//! by coverage's instrumented run, and `affected` is not run beside it
//! (the coordinator's ruling of 2026-12-29, point 1; `ci/legacy.sh`,
//! `stage_affected`). Its wall is [`WALL`]; the compositor's long soak
//! runs before the landing, never here.
//!
//! **When**: on each move of `develop`, coalesced, one run at a time
//! ([`run`]). The landing writes each move into a spool directory, a file
//! a move ([`Move`]); the coordinator's user unit is started by it --
//! systemd's `DirectoryNotEmpty=`, which starts the unit again after a run
//! while the directory holds a move -- so a move during a run is taken by
//! the next, never lost and never run beside it. Each run takes every
//! move in the spool into the record's list of batches, and judges the
//! newest `develop`. A move no judging run started after within
//! [`OVERDUE`] is said ([`overdue`]).
//!
//! **Every run in a fresh tree** of the commit it judges, removed after
//! ([`GitTrees`]); its builds in a target directory of the runner's own,
//! outside the tree; the crates fetched once, `--locked`, before any
//! stage, and every stage then offline (`CARGO_NET_OFFLINE`), so that a
//! download that fails is the run's cause, said, never a stage's red
//! (archreview-r98 R98-6). A run in which no stage started, or whose
//! crates could not be fetched, is `unjudged` -- never red -- and its
//! tree is judged again by the next start; a run past its wall is `cut`,
//! its driver's log kept and said, its ended jobs recorded, and its tree
//! never the start of the next range ([`Outcome`]).
//!
//! **What it keeps** is develop's record ([`record`]): every test and job
//! the run ran, how it came out, its signature, its time and its level;
//! each level that moved ([`events`]). **A red new since the run before**
//! -- a test that passed then, or a job: a build that broke, the docs, a
//! corpus's replay -- is queued for the one bisect engine ([`bisect`]),
//! which a unit of its own runs one at a time, below the judging run and
//! never while a move waits to be judged ([`bisect_next`]), each bisect
//! within [`BISECT_WITHIN`]; its culprit's revert is
//! prepared as a commit, written for the queue's head or proposed to the
//! duty, and said. A red no bisect can look for -- a coverage loss, a
//! program that ended naming no test -- is said with its log.

pub mod bisect;
pub mod events;
pub mod probe;
pub mod record;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::{
    Argument, Command, Exit, Flag, Invocation, Kind as Typed, Operand, Relation,
};
use atomos_conformance::lists::identity::TestIdentity;
use atomos_output::Output;
use atomos_tsv::{Fields, Form, Refused};

use self::bisect::{Batch, Block, Found, Predicate, Reverts, Trees};
use self::probe::{BuildPredicate, StagePredicate, TestPredicate, UNCOMPILED, fetched_all};
use self::record::{Record, RunRow, TestRow, UNSAID, parsed, rows_of, table_written};
use crate::evidence::{self, Absent};
use crate::process::Program;
use crate::task::{Misread, grammar, operand, optional, required};
use crate::verdict::log::Came;

/// The tier's word, which names the runner's own directory beneath its
/// target and every line it writes for the duty.
pub const TASK: &str = "after-landing";

/// `--develop`: develop's record, the directory the runs after landing
/// keep it in.
pub static DEVELOP: Flag = Flag::long(
    "develop",
    "develop's record: the directory the runs after landing keep it in",
)
.takes(Argument::new("DIRECTORY", Typed::Path));

/// `--spool`: the spool the landing writes each move of `develop` into.
pub static SPOOL: Flag = Flag::long(
    "spool",
    "the spool directory the landing writes each move of develop into",
)
.takes(Argument::new("DIRECTORY", Typed::Path));

/// `--attention`: the file a line for the duty is appended to, beside
/// what is said.
pub static ATTENTION: Flag = Flag::long(
    "attention",
    "append each line for the duty to FILE too, beside saying it",
)
.takes(Argument::new("FILE", Typed::Path));

/// `--good`: the revision a test passed on, where a bisect begins.
pub static GOOD: Flag = Flag::long("good", "the revision the test passed on, as Git names it")
    .takes(Argument::new("REVISION", Typed::Text).read_as::<String>());

/// `--bad`: the revision a test failed on, where a bisect ends.
pub static BAD: Flag = Flag::long("bad", "the revision the test failed on, as Git names it")
    .takes(Argument::new("REVISION", Typed::Text).read_as::<String>());

/// A run cut at its wall ([`Outcome::Cut`]).
pub static CUT: Exit = Exit {
    status: 124,
    meaning: "if the run was cut at its wall: its ended jobs recorded, its log kept and said",
};

/// What a run of the runner, or its bisect's unit, is given: the
/// repository, develop's record, the spool, the runner's target, and the
/// duty's file.
static PLACED: &[&Flag] = &[
    &grammar::REPOSITORY,
    &DEVELOP,
    &SPOOL,
    &grammar::INTO,
    &ATTENTION,
];

/// What a run of the runner, or its bisect's unit, must be given.
static PLACED_RELATIONS: &[Relation] = &[
    Relation::AtLeastOne(&[&grammar::REPOSITORY]),
    Relation::AtLeastOne(&[&DEVELOP]),
    Relation::AtLeastOne(&[&SPOOL]),
    Relation::AtLeastOne(&[&grammar::INTO]),
];

/// `__after-landing run`: one start of the runner.
pub static RUN: Command = Command {
    description: "Takes every move of develop in the spool into develop's record and judges the \
                  newest develop by the tier after landing, in a fresh tree of it, its builds \
                  in the target --into names, unless the record judged it already.",
    flags: PLACED,
    relations: PLACED_RELATIONS,
    exits: &[
        &grammar::DONE,
        &grammar::FAILED,
        &grammar::USAGE,
        &grammar::AGAIN,
        &CUT,
    ],
    ..Command::named("run", "Judge the newest develop by the tier after landing")
};

/// `__after-landing bisect`: the bisect's unit.
pub static BISECT: Command = Command {
    description: "Bisects each red queued in develop's record, one after another, until none is \
                  left or a move of develop waits in the spool to be judged first.",
    flags: PLACED,
    relations: PLACED_RELATIONS,
    exits: &[
        &grammar::DONE,
        &grammar::FAILED,
        &grammar::USAGE,
        &grammar::AGAIN,
    ],
    ..Command::named("bisect", "Bisect every red queued, one after another")
};

/// `__after-landing overdue`: a move no judging run started after in
/// time, said.
pub static OVERDUE_COMMAND: Command = Command {
    description: "Says a move of develop no judging run started after within three hours.",
    flags: &[&DEVELOP, &SPOOL, &ATTENTION],
    relations: &[
        Relation::AtLeastOne(&[&DEVELOP]),
        Relation::AtLeastOne(&[&SPOOL]),
    ],
    exits: &[
        &grammar::DONE,
        &grammar::FAILED,
        &grammar::USAGE,
        &grammar::FOUND,
    ],
    ..Command::named("overdue", "Say a move of develop no run judged in time")
};

/// `__after-landing`: the runner's units' steps, which no person types.
pub static AFTER_LANDING: Command = Command {
    shown: false,
    commands: &[&RUN, &BISECT, &OVERDUE_COMMAND],
    ..Command::named("__after-landing", "The runner of the tier after landing")
};

/// `__bisect`: the one bisect engine, asked of one test by a person or a
/// lane; what it finds is said, never written for the queue.
pub static BISECT_TEST: Command = Command {
    shown: false,
    description: "Bisects the batches develop's record lists between the revision the test \
                  passed on and the one it failed on, in fresh trees, and says the culprit; \
                  nothing is written into the record.",
    flags: &[&GOOD, &BAD, &grammar::REPOSITORY, &DEVELOP, &grammar::INTO],
    operands: &[Operand::new(
        Argument::new("TEST", Typed::Text).read_as::<String>(),
        atomos_arguments::Arity::One,
        "the test, by its identity: crate/kind/target/test",
    )],
    relations: &[
        Relation::AtLeastOne(&[&GOOD]),
        Relation::AtLeastOne(&[&BAD]),
        Relation::AtLeastOne(&[&grammar::REPOSITORY]),
        Relation::AtLeastOne(&[&DEVELOP]),
        Relation::AtLeastOne(&[&grammar::INTO]),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named("__bisect", "Find the batch that broke a test")
};

/// How long a run of the tier may take of the clock: ninety minutes
/// (landingdesign §3.2), past which it is ended and recorded `cut`.
pub const WALL: Duration = Duration::from_mins(90);

/// How long a move of `develop` may wait for a judging run to start after
/// it was taken: three hours (landingdesign §3.2, "the duty's").
pub const OVERDUE: Duration = Duration::from_hours(3);

/// How many new reds a run queues for bisecting, the first in its record's
/// order: the rest are said, and queued by the next run that still finds
/// them new to a tree that passed them.
pub const BISECTED_A_RUN: usize = 3;

/// How long one bisect may take, its probes together: four hours -- a
/// halving of eight batches of eight is twelve probes and its proof ten,
/// each a fresh tree whose test program builds cold -- past which every
/// probe left is unjudged and the bisect says so for the duty.
pub const BISECT_WITHIN: Duration = Duration::from_hours(4);

/// How long Git may take for a tree laid or removed.
const GIT_WITHIN: Duration = Duration::from_mins(10);

/// The record's table of the landed batches.
pub const BATCHES: &str = "batches.tsv";

/// Its form.
pub const BATCHES_FORM: Form<4> = Form::new(["when", "top", "lane", "commits"]);

/// The form of a move's lines after its top in the spool: each block's lane
/// and its commits, a space between two.
pub const MOVE_FORM: Form<2> = Form::new(["lane", "commits"]);

/// The record's directory of the bisects queued, a file a red.
pub const QUEUE: &str = "bisects";

/// The form of a queued bisect: what kind of red, the red, the tree it
/// passed on and the tree it failed on, and the log that said it.
pub const QUEUED_FORM: Form<5> = Form::new(["kind", "red", "good", "bad", "log"]);

/// What a job is named in the record: `job:<stage>/<name>`.
pub const JOB: &str = "job:";

/// The namespace the prepared reverts are kept under in the repository:
/// refs, never a branch -- QA alone moves a branch.
pub const REVERTS_REFS: &str = "refs/after-landing/reverts/";

/// The stages whose red is a deterministic predicate of the tree: run
/// once each way by the bisect (the coordinator's ruling of 2026-12-29,
/// point 5).
const DETERMINISTIC: [&str; 3] = ["docs", "docbuild", "replay"];

/// How a run of the tier came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every job passed.
    Passed,
    /// A job failed.
    Failed,
    /// It ran past [`WALL`] and was ended: what its ended jobs found is
    /// recorded, but it judged its tree not whole, and is never the start
    /// of a range.
    Cut,
    /// Nothing was judged: no stage started, or the crates could not be
    /// fetched, or the tree could not be laid. Never red; judged again.
    Unjudged,
}

impl Outcome {
    /// Its word in the record.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Cut => "cut",
            Self::Unjudged => "unjudged",
        }
    }

    /// What the runner exits with: 0, 1, 124 for a run past its wall, as
    /// `timeout(1)` says one, and 75 (`EX_TEMPFAIL`) for a run that judged
    /// nothing, which its unit starts again.
    #[must_use]
    pub fn exit(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Failed => 1,
            Self::Cut => 124,
            Self::Unjudged => 75,
        }
    }
}

/// One move of `develop`, as the landing writes it into the spool: its
/// top on the first line, then each block it landed, `<lane>\t<commit>
/// <commit>...` a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    /// The commit `develop` moved to.
    pub top: String,
    /// Each block it landed.
    pub blocks: Vec<Block>,
}

impl Move {
    /// The move `text` says: its top on its first line that is not
    /// blank, then each block a row of [`MOVE_FORM`]; none for a text
    /// without a top.
    ///
    /// # Errors
    ///
    /// A line after the top that is no row of [`MOVE_FORM`], by its line
    /// in `text`: refused, never passed over (coretech-r65 K13).
    pub fn read(text: &str) -> Result<Option<Self>, Refused> {
        let Some((index, top)) = text
            .lines()
            .enumerate()
            .find(|(_, line)| !line.trim().is_empty())
        else {
            return Ok(None);
        };
        let top = top.trim();
        if top.contains(char::is_whitespace) {
            return Ok(None);
        }
        let after: String = text.split_inclusive('\n').skip(index + 1).collect();
        let blocks = MOVE_FORM
            .rows(&after)
            .map(|row| {
                row.map(
                    |Fields {
                         values: [lane, commits],
                         ..
                     }| Block {
                        lane: lane.trim().to_owned(),
                        commits: commits.split_whitespace().map(str::to_owned).collect(),
                    },
                )
                .map_err(|refused| Refused {
                    line: refused.line + index + 1,
                    misfit: refused.misfit,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Some(Self {
            top: top.to_owned(),
            blocks,
        }))
    }

    /// Its rows in [`BATCHES`], taken at `when`: a block a row, or one
    /// row of no block.
    #[must_use]
    pub fn rows(&self, when: u64) -> Vec<[String; 4]> {
        if self.blocks.is_empty() {
            return vec![[
                when.to_string(),
                self.top.clone(),
                UNSAID.to_owned(),
                UNSAID.to_owned(),
            ]];
        }
        self.blocks
            .iter()
            .map(|block| {
                [
                    when.to_string(),
                    self.top.clone(),
                    block.lane.clone(),
                    if block.commits.is_empty() {
                        UNSAID.to_owned()
                    } else {
                        block.commits.join(" ")
                    },
                ]
            })
            .collect()
    }
}

/// The batches the record's [`BATCHES`] in `record` holds, by their tops:
/// when each was taken, and its blocks.
///
/// # Errors
///
/// The table could not be read, or holds a line that is no row: refused,
/// the line named, never passed over.
pub fn batches_listed(record: &Path) -> Result<BTreeMap<String, (u64, Vec<Block>)>, Error> {
    let path = record.join(BATCHES);
    let mut listed: BTreeMap<String, (u64, Vec<Block>)> = BTreeMap::new();
    for (line, [when, top, lane, commits]) in rows_of(&path, &BATCHES_FORM)? {
        let when: u64 = parsed(&path, line, "when", &when)?;
        let entry = listed.entry(top).or_insert((when, Vec::new()));
        if lane != UNSAID {
            entry.1.push(Block {
                lane,
                commits: commits
                    .split_whitespace()
                    .filter(|commit| *commit != UNSAID)
                    .map(str::to_owned)
                    .collect(),
            });
        }
    }
    Ok(listed)
}

/// Why a run or a bisect could not go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The record could not be read or written.
    #[error(transparent)]
    Record(#[from] record::Error),
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// A place of the runner's could not be read or written.
    #[error("{} could not be read or written", path.display())]
    Place {
        /// The place.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A queued bisect names a kind of red no predicate judges.
    #[error("{} queues a red of the kind {kind:?}, which no bisect judges", path.display())]
    Kind {
        /// The queued file.
        path: PathBuf,
        /// Its kind.
        kind: String,
    },
}

/// A place's error, named.
fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Place {
        path: path.to_owned(),
        source,
    }
}

/// Fresh trees of a repository's commits, each a Git worktree laid
/// detached in a directory of its own below `within`, and removed --
/// with Git's note of it -- as the probe ends.
#[derive(Debug)]
pub struct GitTrees {
    /// The repository.
    repository: PathBuf,
    /// Where the trees are laid.
    within: tempfile::TempDir,
    /// How many were laid: each tree's name.
    laid: usize,
}

impl GitTrees {
    /// Trees of `repository`, laid below a directory made in `scratch`.
    ///
    /// # Errors
    ///
    /// The directory could not be made.
    pub fn of(repository: &Path, scratch: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(scratch).map_err(at(scratch))?;
        Ok(Self {
            repository: repository.to_owned(),
            within: tempfile::Builder::new()
                .prefix("after-landing-trees-")
                .tempdir_in(scratch)
                .map_err(at(scratch))?,
            laid: 0,
        })
    }
}

/// Git asked in `directory`, its answer or why it refused.
fn git_in(directory: &Path, arguments: &[&str]) -> Result<String, bisect::Error> {
    let said = Program::new("git")
        .args(arguments)
        .current_dir(directory)
        .output(GIT_WITHIN)?;
    said.exit
        .success()
        .then(|| String::from_utf8_lossy(&said.output).trim().to_owned())
        .ok_or_else(|| bisect::Error::Refused {
            asked: arguments.join(" "),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
}

impl Trees for GitTrees {
    fn laid(&mut self, commit: &str) -> Result<PathBuf, bisect::Error> {
        self.laid += 1;
        let tree = self.within.path().join(self.laid.to_string());
        let path = tree.display().to_string();
        git_in(
            &self.repository,
            &["worktree", "add", "--detach", "--quiet", &path, commit],
        )?;
        Ok(tree)
    }

    fn removed(&mut self, tree: &Path) {
        let path = tree.display().to_string();
        // Removed whatever a probe left in it; Git's note of it with it.
        if git_in(
            &self.repository,
            &["worktree", "remove", "--force", "--force", &path],
        )
        .is_err()
        {
            let note = note_of(&self.repository, tree);
            let _ = std::fs::remove_dir_all(tree);
            // This tree's note alone: a prune of the whole repository
            // would take the note of every other worktree whose folder
            // is away at that moment.
            if let Some(note) = note {
                let _ = std::fs::remove_dir_all(note);
            }
        }
    }
}

/// Git's note of the worktree `tree` of `repository`: the directory
/// below the common directory's `worktrees/` whose `gitdir` names the
/// tree's `.git`, as Git writes it (the real path). None where no note
/// names it, or the common directory cannot be asked.
fn note_of(repository: &Path, tree: &Path) -> Option<PathBuf> {
    let common = repository.join(git_in(repository, &["rev-parse", "--git-common-dir"]).ok()?);
    let wanted = tree
        .parent()?
        .canonicalize()
        .ok()?
        .join(tree.file_name()?)
        .join(".git");
    std::fs::read_dir(common.join("worktrees"))
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|note| {
            std::fs::read_to_string(note.join("gitdir"))
                .is_ok_and(|said| Path::new(said.trim()) == wanted)
        })
}

/// Where a runner works.
#[derive(Debug, Clone)]
pub struct Places {
    /// The repository whose `develop` is judged.
    pub repository: PathBuf,
    /// develop's record.
    pub record: PathBuf,
    /// The spool the landing writes each move into.
    pub spool: PathBuf,
    /// Where the runner builds: its own target directory.
    pub target: PathBuf,
    /// The file each line for the duty is appended to.
    pub attention: Option<PathBuf>,
    /// The machine's history of times, every table of which a run's timed
    /// rows are read from ([`crate::history`]).
    pub history: PathBuf,
    /// How long a run may take: [`WALL`].
    pub wall: Duration,
}

/// Seconds since the epoch now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// This machine's key, as its history is kept under it; `-` where its
/// name is none a key is made of.
fn host() -> String {
    host_of(std::fs::read_to_string(crate::machine::Kernel::this().hostname).ok())
}

/// The key of the machine named `name`; `-` where it names none.
fn host_of(name: Option<String>) -> String {
    name.and_then(|name| crate::machine::key(&name))
        .unwrap_or_else(|| UNSAID.to_owned())
}

/// Every move in the spool taken into the record's batches, each move's
/// file removed by its name once its rows are written.
///
/// # Errors
///
/// The spool or the batches could not be read or written, or a row of
/// the batches, or a line of a move, is none its form reads -- the move
/// left in the spool.
pub fn taken(spool: &Path, record: &Path, when: u64) -> Result<usize, Error> {
    std::fs::metadata(spool).map_err(at(spool))?;
    let files = spool_files(spool);
    let path = record.join(BATCHES);
    // The rows kept as they are read, each one the list's form holds: a
    // row the list cannot read refuses the start, never written over.
    let mut rows = Vec::new();
    for (line, row) in rows_of(&path, &BATCHES_FORM)? {
        let [listed, ..] = &row;
        parsed::<u64>(&path, line, "when", listed)?;
        rows.push(row);
    }
    for file in &files {
        let said = std::fs::read_to_string(file).map_err(at(file))?;
        let moved = Move::read(&said).map_err(|refused| record::Error::Refused {
            path: file.clone(),
            refused,
        })?;
        if let Some(moved) = moved {
            rows.extend(moved.rows(when));
        }
    }
    table_written(&path, &BATCHES_FORM, &rows)?;
    for file in &files {
        std::fs::remove_file(file).map_err(at(file))?;
    }
    Ok(files.len())
}

/// The batches landed after `good` up to `bad`, the oldest first, as the
/// record lists them and Git orders them: each with its commits; `bad` a
/// batch of its own where the record names it not.
///
/// # Errors
///
/// The record's batches could not be read, or Git could not say the
/// commits.
pub fn batches_between(
    repository: &Path,
    record: &Path,
    good: &str,
    bad: &str,
) -> Result<Vec<Batch>, Error> {
    let listed = batches_listed(record)?;
    let range = format!("{good}..{bad}");
    let commits: Vec<String> = String::from_utf8_lossy(&crate::repository::asked(
        repository,
        &["rev-list", "--first-parent", "--reverse", &range],
        None,
    )?)
    .lines()
    .map(str::to_owned)
    .collect();
    let mut batches = Vec::new();
    let mut since = 0;
    for (index, commit) in commits.iter().enumerate() {
        let last = index + 1 == commits.len();
        if listed.contains_key(commit) || last {
            batches.push(Batch {
                top: commit.clone(),
                commits: commits[since..=index].to_vec(),
                blocks: listed
                    .get(commit)
                    .map_or_else(Vec::new, |(_, blocks)| blocks.clone()),
            });
            since = index + 1;
        }
    }
    Ok(batches)
}

/// What the run's directory names: every test and job, as rows, and the
/// log each row was found worst in.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Named {
    /// The rows.
    pub rows: Vec<TestRow>,
    /// Each row's log, by its name.
    pub logs: BTreeMap<String, PathBuf>,
}

/// Every test the run's directory `run` names in its jobs' logs, and every
/// job its events say ended, as rows of the tree `tree` on `host` at
/// `when`.
#[must_use]
pub fn tests_of(run: &Path, tree: &str, host: &str, when: u64) -> Named {
    let starts = crate::verdict::starts(run);
    let mut logs: Vec<PathBuf> = std::fs::read_dir(run)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .collect();
    logs.sort();
    let mut found = Named::default();
    let row = |test: String, outcome: &str, signature: Option<String>| TestRow {
        tree: tree.to_owned(),
        test,
        outcome: outcome.to_owned(),
        signature,
        seconds: None,
        level: None,
        when,
        host: host.to_owned(),
    };
    for log in logs {
        let Ok(text) = std::fs::read_to_string(&log) else {
            continue;
        };
        let read = crate::verdict::log::read(&text);
        let named = |program: usize, test: &str| {
            let path = read
                .programs
                .get(program)
                .map(|program| program.path.as_str());
            path.and_then(|path| starts.get(path))
                .and_then(|start| start.identity(test))
                .map_or_else(
                    || {
                        let file = path
                            .and_then(|path| path.rsplit('/').next())
                            .unwrap_or(UNSAID);
                        format!("{UNSAID}/{file}/{test}")
                    },
                    |identity| identity.to_string(),
                )
        };
        for test in &read.tests {
            let (outcome, signature) = match &test.came {
                Came::Passed => ("passed", None),
                Came::Ignored => ("ignored", None),
                Came::Failed { site, message } => (
                    "failed",
                    site.as_deref().map(|site| {
                        atomos_conformance::quarantine::signature(
                            site,
                            message.as_deref().unwrap_or_default(),
                        )
                    }),
                ),
            };
            let name = named(test.program, &test.name);
            kept_worst(&mut found, row(name, outcome, signature), &log);
        }
        for (program, how) in read.unnamed() {
            let name = named(program, "");
            let name = name.trim_end_matches('/').to_owned();
            let signature = atomos_conformance::quarantine::normalised(how);
            kept_worst(
                &mut found,
                row(
                    name,
                    "unnamed",
                    Some(signature).filter(|said| !said.is_empty()),
                ),
                &log,
            );
        }
    }
    for (job, outcome) in jobs_ended(run) {
        let log = crate::run::named(run, &job, "log");
        kept_worst(&mut found, row(format!("{JOB}{job}"), &outcome, None), &log);
    }
    found
}

/// Each job the run's events say ended, and its outcome, in their order.
fn jobs_ended(run: &Path) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(run.join("events.jsonl")).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let value = atomos_json::from_str::<atomos_json::Value>(line).ok()?;
            let field = |name: &str| value.get(name)?.as_str().map(str::to_owned);
            (field("event")?.as_str() == "ended").then_some(())?;
            Some((field("job")?, field("outcome")?))
        })
        .collect()
}

/// How bad an outcome is: a test several jobs ran keeps its worst.
fn badness(outcome: &str) -> u8 {
    match outcome {
        "failed" | "overran" => 3,
        "unnamed" => 2,
        "passed" | "skipped" => 1,
        _ => 0,
    }
}

/// `row` kept in `found`, with its `log`, unless the row its test holds
/// came out worse: a test that failed in one job and passed in another
/// failed.
fn kept_worst(found: &mut Named, row: TestRow, log: &Path) {
    let at = found.rows.iter().position(|kept| kept.test == row.test);
    let worse = at.is_none_or(|at| badness(&row.outcome) > badness(&found.rows[at].outcome));
    if !worse {
        return;
    }
    found.logs.insert(row.test.clone(), log.to_owned());
    match at {
        Some(at) => found.rows[at] = row,
        None => found.rows.push(row),
    }
}

/// The timed rows of the run of the tier that started at `started`, from
/// the machine's history `history` (every table of it), each with the
/// level the runs before it held it to.
#[must_use]
pub fn timed_of(
    history: &[crate::history::Row],
    tree: &str,
    host: &str,
    started: u64,
) -> Vec<TestRow> {
    let tier = crate::model::Tier::AfterLanding.word();
    let mut rows = Vec::new();
    for (index, row) in history.iter().enumerate() {
        let Ok(when) = row.when.parse::<u64>() else {
            continue;
        };
        if row.tier != tier || when < started {
            continue;
        }
        let runs =
            crate::judge::runs_of(&history[..index], tier, &row.name, crate::judge::Time::Wall);
        rows.push(TestRow {
            tree: tree.to_owned(),
            test: row.name.clone(),
            outcome: row.result.clone(),
            signature: None,
            seconds: Some(row.seconds),
            level: crate::judge::level(&runs),
            when,
            host: host.to_owned(),
        });
    }
    rows
}

/// Whether `outcome` is a red: a test or a job that failed, or a job past
/// its deadline.
fn red(outcome: &str) -> bool {
    matches!(outcome, "failed" | "overran" | "unnamed")
}

/// Whether `outcome` is a pass: a test or a job that passed, or a job that
/// passed saying what it skipped.
fn green(outcome: &str) -> bool {
    matches!(outcome, "passed" | "skipped")
}

/// Each test or job red on `tree` whose row on `before` passed: the new
/// reds, in the record's order.
#[must_use]
pub fn new_reds(record: &Record, before: &str, tree: &str) -> Vec<String> {
    let passed = record.of_tree(before);
    record
        .tests
        .iter()
        .filter(|row| row.tree == tree && red(&row.outcome))
        .filter(|row| {
            passed
                .get(row.test.as_str())
                .is_some_and(|row| green(&row.outcome))
        })
        .map(|row| row.test.clone())
        .collect()
}

/// A line for the duty, appended to `attention` where it is named -- by
/// the CI's one append to a record of its own ([`evidence::appended`]),
/// for people on the landing pool, no state of a machine -- and said.
fn attention(places: &Places, output: &Output, line: &str) {
    output.note(line);
    if let Some(path) = &places.attention {
        let _ = evidence::appended(
            path,
            Absent::Made,
            &format!("{} {TASK}: {line}\n", jiff::Timestamp::now()),
        );
    }
}

/// One start of the runner: every move in the spool taken, and the newest
/// `develop` judged unless the record judged it already. What it came to.
///
/// # Errors
///
/// A place could not be read or written.
pub fn run(places: &Places, output: &Output) -> Result<Option<Outcome>, Error> {
    let mut trees = GitTrees::of(&places.repository, &places.target.join(TASK))?;
    run_in(places, &mut trees, output)
}

/// [`run`], each tree laid by `trees`.
///
/// # Errors
///
/// A place could not be read or written.
pub fn run_in(
    places: &Places,
    trees: &mut dyn Trees,
    output: &Output,
) -> Result<Option<Outcome>, Error> {
    let started = now();
    std::fs::create_dir_all(&places.record).map_err(at(&places.record))?;
    let mut record = record::read(&places.record)?.kept_at(started);
    let moves = taken(&places.spool, &places.record, started)?;
    output.note(&format!("{moves} move(s) of develop taken from the spool"));
    let develop = String::from_utf8_lossy(&crate::repository::asked(
        &places.repository,
        &["rev-parse", "--verify", "refs/heads/develop^{commit}"],
        None,
    )?)
    .trim()
    .to_owned();
    let base = record.last_judged().map(|run| run.tree.clone());
    if base.as_deref() == Some(develop.as_str()) {
        output.note(&format!("develop {develop} is judged already"));
        return Ok(None);
    }
    let judging = match trees.laid(&develop) {
        Ok(tree) => {
            let judging = judged(places, &tree, base.as_deref(), started, output);
            trees.removed(&tree);
            judging
        }
        Err(error) => {
            output.error(&format!(
                "no tree of {develop} could be laid: {}",
                atomos_error::said(&error)
            ));
            Judging {
                outcome: Outcome::Unjudged,
                run: None,
                log: None,
            }
        }
    };
    let ended = now();
    let host = host();
    let found = judging.run.as_deref().map(|run| {
        let at = Kept {
            tree: &develop,
            host: &host,
            started,
            ended,
        };
        recorded(places, output, &mut record, run, &at)
    });
    record.runs.push(RunRow {
        tree: develop.clone(),
        base: base.clone(),
        started,
        ended,
        outcome: judging.outcome.word().to_owned(),
    });
    record.write(&places.record)?;
    output.note(&format!("develop {develop}: {}", judging.outcome.word()));
    let judged = Judged {
        develop: &develop,
        base: base.as_deref(),
        found: found.as_ref(),
        run: judging.run.as_deref(),
    };
    match judging.outcome {
        Outcome::Cut => attention(
            places,
            output,
            &format!(
                "develop {develop}: the run was cut at its wall of {} minutes and judged it not \
                 whole; the jobs that ended are recorded, the next run judges its range again \
                 from {}; the driver's log: {}",
                places.wall.as_secs() / 60,
                base.as_deref().unwrap_or("the start"),
                judging
                    .log
                    .as_deref()
                    .map_or_else(|| UNSAID.to_owned(), |log| log.display().to_string())
            ),
        ),
        Outcome::Failed => queued_reds(places, output, &record, &judged, started)?,
        Outcome::Passed | Outcome::Unjudged => {}
    }
    if let Some(run) = judging.run.as_deref() {
        let log = run.join("coverage-legacy.log");
        if let Ok(text) = std::fs::read_to_string(&log) {
            lost(places, output, &text, &judged, &log);
        }
    }
    Ok(Some(judging.outcome))
}

/// What a run judged, as its reds are sorted.
#[derive(Debug, Clone, Copy)]
struct Judged<'a> {
    /// The tree.
    develop: &'a str,
    /// The tree the last judging run judged.
    base: Option<&'a str>,
    /// What its directory names.
    found: Option<&'a Named>,
    /// Its directory.
    run: Option<&'a Path>,
}

/// The kind of a red's bisect: the predicate that judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A named test: five runs each way.
    Test,
    /// A deterministic stage -- the docs, the doc build, a replay: one.
    Stage,
    /// The workspace's tests that do not build: one.
    Build,
}

impl Kind {
    /// Its word in the queue.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Stage => "stage",
            Self::Build => "build",
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        [Self::Test, Self::Stage, Self::Build]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// How a new red is looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sorted {
    /// By a bisect of its kind.
    Bisected(Kind),
    /// By its failed tests' bisects: a job whose log names them.
    ByItsTests,
    /// By the duty, told why no bisect can look for it.
    Said(&'static str),
}

/// How the new red `red` is looked for, its log `log` read where it is a
/// job's.
fn sorted(red: &str, log: Option<&Path>) -> Sorted {
    let Some(job) = red.strip_prefix(JOB) else {
        return if TestIdentity::of(red).is_some() {
            Sorted::Bisected(Kind::Test)
        } else {
            Sorted::Said("it names no test a bisect can run: a program that ended naming none")
        };
    };
    let stage = job.split('/').next().unwrap_or(job);
    if DETERMINISTIC.contains(&stage) {
        return Sorted::Bisected(Kind::Stage);
    }
    let text = log
        .and_then(|log| std::fs::read_to_string(log).ok())
        .unwrap_or_default();
    if text.contains(UNCOMPILED) {
        Sorted::Bisected(Kind::Build)
    } else if crate::verdict::log::read(&text)
        .tests
        .iter()
        .any(|test| matches!(test.came, Came::Failed { .. }))
    {
        Sorted::ByItsTests
    } else {
        Sorted::Said("it names no failed test and no build that broke")
    }
}

/// The new reds of a failed run, each queued for a bisect -- the first
/// [`BISECTED_A_RUN`] -- or said for the duty with its log.
fn queued_reds(
    places: &Places,
    output: &Output,
    record: &Record,
    judged: &Judged<'_>,
    when: u64,
) -> Result<(), Error> {
    let Some(before) = judged.base else {
        return Ok(());
    };
    let develop = judged.develop;
    let log_of = |red: &str| {
        judged
            .found
            .and_then(|found| found.logs.get(red))
            .cloned()
            .or_else(|| judged.run.map(Path::to_owned))
    };
    let mut queued = 0;
    for red in new_reds(record, before, develop) {
        let log = log_of(&red);
        let said_log = log
            .as_deref()
            .map_or_else(|| UNSAID.to_owned(), |log| log.display().to_string());
        match sorted(&red, log.as_deref()) {
            Sorted::ByItsTests => {}
            Sorted::Said(why) => attention(
                places,
                output,
                &format!(
                    "{red} is red on develop {develop}, new since {before}: {why} -- the duty's, \
                     its log: {said_log}"
                ),
            ),
            Sorted::Bisected(_) if queued >= BISECTED_A_RUN => attention(
                places,
                output,
                &format!(
                    "{red} is red on develop {develop}, new since {before}, beyond the run's \
                     {BISECTED_A_RUN} bisects: the duty's, by cargo xtask __bisect; its log: \
                     {said_log}"
                ),
            ),
            Sorted::Bisected(kind) => {
                let row = [
                    kind.word().to_owned(),
                    red.clone(),
                    before.to_owned(),
                    develop.to_owned(),
                    said_log,
                ];
                let queue = places.record.join(QUEUE);
                std::fs::create_dir_all(&queue).map_err(at(&queue))?;
                let path = queue.join(format!("{when}-{queued:02}"));
                table_written(&path, &QUEUED_FORM, &[row])?;
                attention(
                    places,
                    output,
                    &format!(
                        "{red} is red on develop {develop}, new since {before}: queued for the \
                         bisect ({})",
                        kind.word()
                    ),
                );
                queued += 1;
            }
        }
    }
    Ok(())
}

/// The tree a run judged, on which machine, and when it started and ended.
#[derive(Debug, Clone, Copy)]
struct Kept<'a> {
    /// The commit of `develop`.
    tree: &'a str,
    /// The machine's key.
    host: &'a str,
    /// When it started, in seconds since the epoch.
    started: u64,
    /// When it ended.
    ended: u64,
}

/// The run's directory `run` kept in `record`: every test and job its
/// logs and events name, every time the machine's history kept of it, and
/// each level that moved with it, said for the duty. What it named.
fn recorded(
    places: &Places,
    output: &Output,
    record: &mut Record,
    run: &Path,
    at: &Kept<'_>,
) -> Named {
    let found = tests_of(run, at.tree, at.host, at.ended);
    record.tests.extend(found.rows.iter().cloned());
    let mut kept = Vec::new();
    for entry in std::fs::read_dir(&places.history)
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Ok(read) = crate::history::read_file(&entry.path()) {
            kept.extend(read.kept);
        }
    }
    kept.sort_by_key(|row| row.when.parse::<u64>().unwrap_or(0));
    record
        .tests
        .extend(timed_of(&kept, at.tree, at.host, at.started));
    let events = events::found(
        &record.tests,
        at.tree,
        crate::model::Tier::AfterLanding.word(),
        at.ended,
    );
    for event in &events {
        attention(
            places,
            output,
            &format!(
                "the level of {} moved ({}) on {}, {:.1} s to {:.1} s, x{:.2}, between {} and {} \
                 -- a mend, a revert or a row of the accepted list within its deadline",
                event.name,
                event.kind,
                event.host,
                event.old,
                event.new,
                event.factor(),
                event.from,
                event.to
            ),
        );
    }
    record.events.extend(events);
    found
}

/// How a run of the tier went: its outcome, its run's directory where a
/// run began, and its driver's log where it was kept.
#[derive(Debug, Clone, PartialEq)]
struct Judging {
    /// How it came out.
    outcome: Outcome,
    /// Its run's directory.
    run: Option<PathBuf>,
    /// What its driver said, kept whole.
    log: Option<PathBuf>,
}

/// The tier run in the fresh tree `tree`, its range after `base`, started
/// at `started`: its driver's words kept in a log of the runner's own,
/// whole even where the run is cut at its wall, and relayed.
fn judged(
    places: &Places,
    tree: &Path,
    base: Option<&str>,
    started: u64,
    output: &Output,
) -> Judging {
    let unjudged = Judging {
        outcome: Outcome::Unjudged,
        run: None,
        log: None,
    };
    if let Err(error) = fetched_all(tree) {
        output.error(&atomos_error::said(&error));
        return unjudged;
    }
    let logs = places.target.join(TASK);
    let log = logs.join(format!("run-{started}.log"));
    let file = match std::fs::create_dir_all(&logs).and_then(|()| std::fs::File::create(&log)) {
        Ok(file) => file,
        Err(error) => {
            output.error(&format!(
                "{} could not be written: {}",
                log.display(),
                atomos_error::said(&error)
            ));
            return unjudged;
        }
    };
    let runs = places.target.join("ci");
    let before: Vec<PathBuf> = listed_runs(&runs);
    let mut program = Program::new("cargo")
        .args(["--locked", "xtask"])
        .args(crate::model::Tier::AfterLanding.words())
        .current_dir(tree)
        .env("CARGO_TARGET_DIR", &places.target)
        .env("CARGO_NET_OFFLINE", "true");
    if let Some(base) = base {
        program = program.env(crate::base::VARIABLE, base);
    }
    let ended = program
        .start(&file, None)
        .and_then(|mut started| started.finished(places.wall, None));
    output.relayed(std::fs::read(&log).unwrap_or_default());
    let run = listed_runs(&runs)
        .into_iter()
        .find(|run| !before.contains(run));
    let jobs = run.as_deref().is_some_and(any_started);
    let (status, cut) = match ended {
        Ok(exit) => (Some(exit.status()), false),
        Err(crate::process::Error::Overran { .. }) => (None, true),
        Err(error) => {
            output.error(&format!("the tier's run: {}", atomos_error::said(&error)));
            (None, false)
        }
    };
    Judging {
        outcome: outcome_of(status, jobs, cut),
        run,
        log: Some(log),
    }
}

/// How a run of the tier came out, by the status its driver ended with --
/// none where it could not be waited for, or ran past [`WALL`] (`cut`) --
/// and whether any of its jobs started: passed with 0, or 2 (skips said);
/// unjudged where no job started, never red for what no stage judged (the
/// coordinator's addendum of 2026-12-28 05:19, point 2); cut where it ran
/// past its wall; otherwise failed.
#[must_use]
pub fn outcome_of(status: Option<i32>, started: bool, cut: bool) -> Outcome {
    match status {
        Some(0 | 2) => Outcome::Passed,
        _ if !started => Outcome::Unjudged,
        _ if cut => Outcome::Cut,
        _ => Outcome::Failed,
    }
}

/// The runs' directories under `runs`.
fn listed_runs(runs: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(runs)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect()
}

/// Whether the run's directory `run` says a job started.
#[must_use]
pub fn any_started(run: &Path) -> bool {
    std::fs::read_to_string(run.join("events.jsonl")).is_ok_and(|events| {
        events.lines().any(|line| {
            atomos_json::from_str::<atomos_json::Value>(line)
                .ok()
                .and_then(|value| {
                    value
                        .get("event")
                        .and_then(|event| event.as_str().map(str::to_owned))
                })
                .as_deref()
                == Some("started")
        })
    })
}

/// A bisect asked: of which kind, the red, the tree it passed on and the
/// tree it failed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The predicate's kind.
    pub kind: Kind,
    /// The red: a test's identity, or a job's name.
    pub red: String,
    /// The tree it passed on.
    pub good: String,
    /// The tree it failed on.
    pub bad: String,
}

/// The predicate that judges `asked`, building into `target` within
/// `until`: none for a test whose name is no test's identity.
fn predicate_of(asked: &Asked, target: &Path, until: Instant) -> Option<Box<dyn Predicate>> {
    let target = target.to_owned();
    match asked.kind {
        Kind::Test => TestIdentity::of(&asked.red).map(|test| {
            Box::new(TestPredicate {
                test,
                target,
                until,
            }) as Box<dyn Predicate>
        }),
        Kind::Stage => {
            let job = asked.red.strip_prefix(JOB).unwrap_or(&asked.red);
            let stage = job.split('/').next().unwrap_or(job).to_owned();
            Some(Box::new(StagePredicate {
                stage,
                target,
                until,
            }))
        }
        Kind::Build => Some(Box::new(BuildPredicate { target, until })),
    }
}

/// The culprit of the red `asked`, bisected and said for the duty -- and,
/// where `written`, its revert prepared as a commit under
/// [`REVERTS_REFS`] and written into the record's reverts. A `good` that
/// `bad` does not descend from -- develop refolded between them -- is
/// said, and nothing bisected: its batches are no longer develop's.
fn culprit_of(
    places: &Places,
    trees: &mut dyn Trees,
    asked: &Asked,
    written: bool,
    output: &Output,
) -> Result<(), Error> {
    let (red, good, bad) = (&asked.red, &asked.good, &asked.bad);
    let Some(mut predicate) = predicate_of(
        asked,
        &places.target.join("bisect"),
        Instant::now() + BISECT_WITHIN,
    ) else {
        attention(
            places,
            output,
            &format!("{red} is red on develop {bad} and names no test a bisect can run"),
        );
        return Ok(());
    };
    let after = crate::repository::asked(
        &places.repository,
        &["rev-list", "-n", "1", &format!("{bad}..{good}")],
        None,
    )?;
    if !after.trim_ascii().is_empty() {
        attention(
            places,
            output,
            &format!(
                "{red} is red on develop {bad}, which does not descend from {good}, the tree it \
                 passed on: develop was refolded between them, and nothing is bisected"
            ),
        );
        return Ok(());
    }
    let batches = batches_between(&places.repository, &places.record, good, bad)?;
    let found = bisect::bisect(trees, predicate.as_mut(), good, &batches);
    attention(places, output, &bisect::said(&found, red));
    if let (Found::Culprit(culprit), true) = (&found, written) {
        let revert = prepared(trees, bad, culprit.reverted());
        let path = places.record.join(Reverts::TABLE);
        let mut rows: Vec<[String; 10]> = rows_of(&path, &Reverts::FORM)?
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        let when = now();
        let standing = Reverts::standing(culprit, &rows, when);
        rows.push(Reverts::row(
            culprit,
            red,
            standing,
            when,
            revert.as_ref().ok().map(String::as_str),
        ));
        table_written(&path, &Reverts::FORM, &rows)?;
        attention(
            places,
            output,
            &format!(
                "{red}: the revert of {} is {}, {} -- QA lands it; nothing moved a branch",
                culprit.reverted().join(" "),
                standing.said(),
                revert_said(&revert)
            ),
        );
    }
    Ok(())
}

/// What became of a revert's preparing, as the duty reads it.
fn revert_said(revert: &Result<String, bisect::Error>) -> String {
    match revert {
        Ok(commit) => format!("prepared as the commit {commit}"),
        Err(error) => format!("not prepared: {}", atomos_error::said(error)),
    }
}

/// The revert of `commits` on `bad` prepared as a commit in a fresh tree,
/// newest first, and kept under [`REVERTS_REFS`] by the newest's name: the
/// commit, or why it could not be.
fn prepared(trees: &mut dyn Trees, bad: &str, commits: &[String]) -> Result<String, bisect::Error> {
    let Some(newest) = commits.last() else {
        return Err(bisect::Error::Refused {
            asked: "revert".to_owned(),
            said: "no commit to revert".to_owned(),
        });
    };
    let tree = trees.laid(bad)?;
    let mut asked = vec![
        "-c",
        "user.name=after-landing",
        "-c",
        "user.email=",
        "-c",
        "commit.gpgsign=false",
        "revert",
        "--no-edit",
    ];
    asked.extend(commits.iter().rev().map(String::as_str));
    let made = git_in(&tree, &asked)
        .and_then(|_| git_in(&tree, &["rev-parse", "HEAD"]))
        .and_then(|commit| {
            git_in(
                &tree,
                &["update-ref", &format!("{REVERTS_REFS}{newest}"), &commit],
            )
            .map(|_| commit)
        });
    trees.removed(&tree);
    made
}

/// Each loss the coverage stage's log `text` -- at `log` -- names, said
/// with the lanes whose landed commits since the base touched its file, a
/// day to mend it (decision 0358 point 2), and the log.
fn lost(places: &Places, output: &Output, text: &str, judged: &Judged<'_>, log: &Path) {
    let due = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_hours(24))
        .map_or_else(|_| "tomorrow".to_owned(), |due| due.to_string());
    for line in text.lines() {
        let Some(rest) = line.split_once("FAIL").map(|(_, rest)| rest.trim()) else {
            continue;
        };
        if !rest.contains("a loss of the whole tree") {
            continue;
        }
        let file = rest.split_whitespace().next().unwrap_or(UNSAID);
        let lanes = judged.base.map_or_else(Vec::new, |base| {
            lanes_touching(places, base, judged.develop, file)
        });
        attention(
            places,
            output,
            &format!(
                "coverage loss on develop {}: {file}; owner {}; mended by {due}; its log: {}",
                judged.develop,
                if lanes.is_empty() {
                    "the duty's to name".to_owned()
                } else {
                    lanes.join(", ")
                },
                log.display()
            ),
        );
    }
}

/// The lanes of the record's batches whose commits since `base` up to
/// `develop` touched `file`.
fn lanes_touching(places: &Places, base: &str, develop: &str, file: &str) -> Vec<String> {
    let range = format!("{base}..{develop}");
    // Git that cannot say them names no lane: the duty's to name.
    let touching = String::from_utf8_lossy(
        &crate::repository::asked(
            &places.repository,
            &["log", "--format=%H", &range, "--", file],
            None,
        )
        .unwrap_or_default(),
    )
    .into_owned();
    let mut lanes: Vec<String> = batches_listed(&places.record)
        .unwrap_or_default()
        .into_values()
        .flat_map(|(_, blocks)| blocks)
        .filter(|block| {
            block
                .commits
                .iter()
                .any(|commit| touching.lines().any(|line| line == commit))
        })
        .map(|block| block.lane)
        .collect();
    lanes.sort();
    lanes.dedup();
    lanes
}

/// The move the duty is told of at `now`, if any: the oldest still in the
/// spool past [`OVERDUE`] -- no run started to take it -- or else the
/// oldest the record took that no judging run started at or after its
/// taking, past [`OVERDUE`] since. A move is judged once a run that passed
/// or failed started after it was taken, whatever order the batches'
/// rows are in.
#[must_use]
pub fn overdue(
    record: &Record,
    batches: &BTreeMap<String, (u64, Vec<Block>)>,
    spooled: &[(String, u64)],
    now: u64,
) -> Option<String> {
    let late = |when: u64| now.saturating_sub(when) > OVERDUE.as_secs();
    if let Some((top, when)) = spooled.iter().min_by_key(|(_, when)| *when)
        && late(*when)
    {
        return Some(format!(
            "develop moved to {top} {} minutes ago and no run of the after-landing tier took it \
             from the spool: the runner's unit is the duty's (landingdesign §3.2)",
            now.saturating_sub(*when) / 60
        ));
    }
    let judged_after = |when: u64| {
        record
            .runs
            .iter()
            .any(|run| run.judged() && run.started >= when)
    };
    let (top, when) = batches
        .iter()
        .map(|(top, (when, _))| (top, *when))
        .filter(|(_, when)| late(*when) && !judged_after(*when))
        .min_by_key(|(_, when)| *when)?;
    Some(format!(
        "develop moved to {top} {} minutes ago and no run of the after-landing tier judged it: \
         the duty's (landingdesign §3.2)",
        now.saturating_sub(when) / 60
    ))
}

/// Each move the spool holds, its top and when it was written, in seconds
/// since the epoch; a file that names no move -- one the runner refuses,
/// said as its start fails -- or whose time cannot be read, passed over.
fn spooled(spool: &Path) -> Vec<(String, u64)> {
    spool_files(spool)
        .into_iter()
        .filter_map(|file| {
            let moved = Move::read(&std::fs::read_to_string(&file).ok()?).ok()??;
            let written = std::fs::metadata(&file).ok()?.modified().ok()?;
            let when = written
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs();
            Some((moved.top, when))
        })
        .collect()
}

/// The files of a directory another writes, by name -- the spool, the
/// queue: every regular file but one whose name starts with a dot -- a
/// file still being written under a name of its own, renamed into place
/// once whole.
fn spool_files(spool: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(spool)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && !path
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."))
        })
        .collect();
    files.sort();
    files
}

/// What a start of the bisect's unit came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// No bisect was queued.
    Idle,
    /// One was bisected, and taken from the queue.
    Bisected,
    /// A move of `develop` waits in the spool: nothing was bisected, so
    /// that the move is judged first. Its unit's timer starts it again.
    Waited,
}

/// The oldest bisect queued in the record, run -- unless a move waits in
/// the spool, which is judged first -- and taken from the queue. Its
/// culprit's revert is prepared as a commit and written into the
/// record's reverts.
///
/// # Errors
///
/// A place could not be read or written, or the queued file is no bisect.
pub fn bisect_next(places: &Places, trees: &mut dyn Trees, output: &Output) -> Result<Next, Error> {
    let queue = places.record.join(QUEUE);
    let Some(path) = spool_files(&queue).into_iter().next() else {
        return Ok(Next::Idle);
    };
    if !spool_files(&places.spool).is_empty() {
        output.note("a move of develop waits in the spool: it is judged first");
        return Ok(Next::Waited);
    }
    let Some((_, [kind, red, good, bad, _log])) = rows_of(&path, &QUEUED_FORM)?.into_iter().next()
    else {
        std::fs::remove_file(&path).map_err(at(&path))?;
        return Ok(Next::Bisected);
    };
    let asked = Asked {
        kind: Kind::of(&kind).ok_or_else(|| Error::Kind {
            path: path.clone(),
            kind,
        })?,
        red,
        good,
        bad,
    };
    culprit_of(places, trees, &asked, true, output)?;
    std::fs::remove_file(&path).map_err(at(&path))?;
    Ok(Next::Bisected)
}

/// `cargo xtask __after-landing run|bisect --repository <DIRECTORY>
/// --develop <DIRECTORY> --spool <DIRECTORY> --into <DIRECTORY>
/// [--attention <FILE>]` -- the bisect's unit: each queued, one after
/// another, until none is left or a move waits (exit 75) -- and
/// `... overdue --develop <DIRECTORY> --spool <DIRECTORY> [--attention
/// <FILE>]`. A run and a bisect fix the mask and the descriptors' limit
/// every job of its driver starts with, as a run of the pipeline does, so
/// that a probe judges as a stage does.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn commanded(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let failed = |error: Error| {
        output.error(&atomos_error::said(&error));
        ExitCode::FAILURE
    };
    let verb = invocation.command().name;
    let record: PathBuf = required(invocation, &DEVELOP)?;
    let spool: PathBuf = required(invocation, &SPOOL)?;
    let duty: Option<PathBuf> = optional(invocation, &ATTENTION)?;
    if verb == OVERDUE_COMMAND.name {
        let read = record::read(&record)
            .map_err(Error::from)
            .and_then(|read| batches_listed(&record).map(|batches| (read, batches)));
        return Ok(match read {
            Ok((read, batches)) => {
                let Some(line) = overdue(&read, &batches, &spooled(&spool), now()) else {
                    return Ok(ExitCode::SUCCESS);
                };
                let places = Places {
                    repository: PathBuf::new(),
                    record,
                    spool,
                    target: PathBuf::new(),
                    attention: duty,
                    history: PathBuf::new(),
                    wall: WALL,
                };
                attention(&places, output, &line);
                ExitCode::from(grammar::FOUND.status)
            }
            Err(error) => failed(error),
        });
    }
    let places = Places {
        repository: required(invocation, &grammar::REPOSITORY)?,
        record,
        spool,
        target: required(invocation, &grammar::INTO)?,
        attention: duty,
        history: crate::history::Places::from_environment()
            .directory(&host())
            .unwrap_or_default(),
        wall: WALL,
    };
    crate::process::fixed_mask();
    crate::process::fixed_descriptors();
    if verb == RUN.name {
        return Ok(run(&places, output).map_or_else(failed, |outcome| {
            ExitCode::from(outcome.map_or(0, Outcome::exit))
        }));
    }
    // Each queued, one after another, until none is left or a move
    // waits to be judged first.
    Ok(GitTrees::of(&places.repository, &places.target.join(TASK))
        .and_then(|mut trees| {
            loop {
                match bisect_next(&places, &mut trees, output)? {
                    Next::Bisected => {}
                    next => break Ok(next),
                }
            }
        })
        .map_or_else(failed, |next| match next {
            Next::Waited => ExitCode::from(Outcome::Unjudged.exit()),
            Next::Idle | Next::Bisected => ExitCode::SUCCESS,
        }))
}

/// `cargo xtask __bisect <TEST> --good <REVISION> --bad <REVISION>
/// --repository <DIRECTORY> --develop <DIRECTORY> --into <DIRECTORY>`: the
/// culprit of the test, red on the bad revision and green on the good,
/// over the batches the record lists between them; said, and never
/// written into the record's reverts nor prepared as a commit -- a
/// person's or another lane's bisect proposes, the runner's queue alone
/// writes for the queue. It fixes the mask and the descriptors' limit as
/// a run does.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn bisected(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let places = Places {
        repository: required(invocation, &grammar::REPOSITORY)?,
        record: required(invocation, &DEVELOP)?,
        spool: PathBuf::new(),
        target: required(invocation, &grammar::INTO)?,
        attention: None,
        history: PathBuf::new(),
        wall: WALL,
    };
    let asked = Asked {
        kind: Kind::Test,
        red: operand(invocation, 0)?,
        good: required(invocation, &GOOD)?,
        bad: required(invocation, &BAD)?,
    };
    crate::process::fixed_mask();
    crate::process::fixed_descriptors();
    let outcome = GitTrees::of(&places.repository, &places.target.join(TASK))
        .and_then(|mut trees| culprit_of(&places, &mut trees, &asked, false, output));
    Ok(match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

#[cfg(test)]
mod tests;
