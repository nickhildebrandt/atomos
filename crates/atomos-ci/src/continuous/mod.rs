// SPDX-License-Identifier: Apache-2.0

//! The router's continuous testing and the way its finds come back
//! (decision 0059): fuzzing runs on the router's VM, and mutation on the
//! gate machines at idle, around the clock, and the sanitizers once a day
//! ([`crate::sanitizers`]), in none of the three stages, and keep what they
//! find in a results directory ([`results`]); `cargo xtask __continuous
//! import` reads it against the repository and makes the repository's own
//! files of it ([`import`]) -- crashes as regressions and tasks, new seeds
//! into the corpora, surviving mutants, the sanitizers' reports and the
//! jobs' state as tracked tables ([`tables`]), which the dashboard and a
//! release read.
//!
//! - `cargo xtask __continuous import RESULTS` ([`IMPORT`]) -- the results
//!   directory read, the fuzz targets built as AFL runs them, each crash
//!   and each new seed tried, and the tables and files written in the
//!   checkout; 0 nothing new was found, 4 something was -- each find said
//!   as an error, as loudly as a red test -- 1 the import failed, 3 a
//!   usage error;
//! - `cargo xtask campaign prune` ([`PRUNE`]) -- the survivors' rows of
//!   code that is gone struck from `ci/mutants-survived.tsv` by the
//!   import's own rule, with no results: what the commit that takes code
//!   away runs, so that the lists' rule C-LISTS-3 finds no row of it; 0
//!   written, 1 the checkout or the table could not be read or written, 3
//!   a usage error;
//! - `cargo xtask __mutation run RESULTS [I/N]` ([`MUTATION_RUN`]) -- the
//!   mutation job's step: the next part of the workspace's mutants its plan
//!   names, run and recorded in the results' `mutation.tsv` ([`mutate`]); 0
//!   it tested, 5 ([`DONE`]) every crate is done at its key, 1 it could
//!   not, or the crate's baseline failed, 3 a usage error;
//! - `cargo xtask __mutation yield CLAIMS` ([`MUTATION_YIELD`]) -- the
//!   mutation job's units frozen while a gate claims the machine, thawed
//!   once none does ([`claims`]); 0 done, 1 it could not, 3 a usage error;
//! - `cargo xtask __continuous record RESULTS TARGET REVISION
//!   completed|failed` ([`RECORD`]) -- a campaign that ended, recorded in
//!   the results' `fuzzing.tsv` ([`campaigns`]): what the fuzzing job's
//!   state is read from;
//! - `cargo xtask campaign verify --repository DIRECTORY --revision COMMIT`
//!   ([`VERIFY`]) -- each of the router's jobs' last good run said with its
//!   age from the table at a commit, and a job without one in the last 24
//!   hours warned of by name ([`watch`], rule C-CONTINUOUS-1); 0 none
//!   warned of, 4 one or more, 1 what it reads could not be read, 3 a usage
//!   error.
//!
//! The import reads the results and writes only into the checkout; where
//! they come from -- a copy of the router VM's, read over SSH -- is the
//! schedule's, which runs the import as a job of its own.

pub mod campaigns;
pub mod claims;
pub mod import;
pub mod mutants;
pub mod mutate;
pub mod outcomes;
pub mod programs;
pub mod results;
pub mod runs;
pub mod sanitizer_record;
pub mod tables;
pub mod watch;

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Command, Example, Exit, Flag, Invocation, Kind, Operand, Relation,
};
use atomos_output::Output;
use jiff::Timestamp;

use self::campaigns::{Campaign, Ended};
use self::import::{Judge, Landed, Repository};
use self::programs::Programs;
use self::tables::Second;
use crate::model::Stage;
use crate::process::Program;
use crate::task::grammar::{self, TASK_EXITS};
use crate::task::{Misread, operand, operands, path_of, required};
use crate::tools;

/// `--revision`: the commit of the repository whose table is read.
pub static REVISION: Flag = Flag::long(
    "revision",
    "the commit whose table of jobs is read, as Git names it",
)
.takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// What a command exits with that names what a person must look at.
static FINDING_EXITS: &[&Exit] = &[
    &grammar::DONE,
    &grammar::FAILED,
    &grammar::USAGE,
    &grammar::FOUND,
];

/// `campaign verify`: the router's jobs' last good runs, held to a day.
pub static VERIFY: Command = Command {
    description: "Reads ci/continuous-jobs.tsv as the commit of the repository holds it, and \
                  says each of the router's jobs, fuzzing and mutation, with the age of its \
                  last good run; a job whose last good run ended more than a day ago, or that \
                  has none, is warned of by name (rule C-CONTINUOUS-1). It fails no gate: no \
                  change of a block mends a job's age.",
    flags: &[&grammar::REPOSITORY, &REVISION],
    relations: &[
        Relation::AtLeastOne(&[&grammar::REPOSITORY]),
        Relation::AtLeastOne(&[&REVISION]),
    ],
    examples: &[Example {
        line: "cargo xtask campaign verify --repository . --revision develop",
        says: "each router job's last good run, as develop records it",
    }],
    exits: FINDING_EXITS,
    ..Command::named(
        "verify",
        "Name each router job whose last good run is older than a day",
    )
};

/// `campaign prune`: the survivors of code that is gone struck from
/// their table.
pub static PRUNE: Command = Command {
    description: "Strikes from ci/mutants-survived.tsv every survivor of code that is gone -- \
                  a file the checkout no longer has, or a function its file no longer names -- \
                  by the import's own rule, with no results, and says each file's once; the \
                  rest of the table stays as it was. The commit that takes code away runs it, \
                  so that no row of the lists names what the tree no longer has (rule \
                  C-LISTS-3).",
    examples: &[Example {
        line: "cargo xtask campaign prune",
        says: "the survivors' table without the rows of code that is gone",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "prune",
        "Strike the survivors of code that is gone from their table",
    )
};

/// The noun `campaign`.
pub static CAMPAIGN: Command = Command {
    description: "Fuzzing and mutation run on the router's VM around the clock, in none of \
                  the three stages (decision 0059); what they find comes back into the \
                  repository by their own job.",
    commands: &[&PRUNE, &VERIFY],
    ..Command::named("campaign", "The router's campaigns of fuzzing and mutation")
};

/// The results directory a command of the router's reads.
const RESULTS: Operand = Operand::new(
    Argument::new("RESULTS", Kind::Path),
    Arity::One,
    "the router's results directory",
);

/// `__continuous import`: the router's finds brought into the checkout.
pub static IMPORT: Command = Command {
    operands: &[RESULTS],
    exits: FINDING_EXITS,
    ..Command::named("import", "Bring the router's finds into the checkout")
};

/// `__continuous record`: a campaign that ended, recorded.
pub static RECORD: Command = Command {
    operands: &[
        RESULTS,
        Operand::new(
            Argument::new("TARGET", Kind::Text).read_as::<String>(),
            Arity::One,
            "the fuzz target the campaign ran",
        ),
        Operand::new(
            Argument::new("REVISION", Kind::Text).read_as::<String>(),
            Arity::One,
            "the revision of the targets it ran, seven to forty hexadecimal digits",
        ),
        Operand::new(
            Argument::choice::<Ended>("OUTCOME"),
            Arity::One,
            "how it ended",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named("record", "Record a campaign that ended in the results")
};

/// `__continuous`: what the router's units start.
pub static CONTINUOUS: Command = Command {
    shown: false,
    commands: &[&IMPORT, &RECORD],
    ..Command::named(
        "__continuous",
        "Bring the router's finds in, and record its campaigns",
    )
};

/// What the mutation job's step exits with: 5 where every crate is done at
/// its key and nothing ran ([`DONE`]).
static MUTATION_EXITS: &[&Exit] = &[
    &grammar::DONE,
    &grammar::FAILED,
    &grammar::USAGE,
    &NOTHING_TO_DO,
];

/// 5: every crate done at its key, nothing run; in the program's table
/// (the grammar's `EXITS`).
pub(crate) static NOTHING_TO_DO: Exit = Exit {
    status: DONE,
    meaning: "if every crate is done at its key: nothing was run",
};

/// `__mutation run`: the mutation job's step.
pub static MUTATION_RUN: Command = Command {
    description: "The next part of the workspace's mutants the plan names -- the crates by \
                  risk, each run again only where what decides its mutants moved -- run in \
                  copies of the checkout and recorded in the results' mutation.tsv. I/N names \
                  this machine's share of the plan where several machines run it.",
    operands: &[
        Operand::new(
            Argument::new("RESULTS", Kind::Path),
            Arity::One,
            "the mutation job's results directory",
        ),
        Operand::new(
            Argument::new("SHARE", Kind::Text).read_as::<Share>(),
            Arity::Optional,
            "this machine's share of the plan, I/N, I below N",
        ),
    ],
    exits: MUTATION_EXITS,
    ..Command::named("run", "Run the next part of the workspace's mutants")
};

/// `__mutation yield`: the mutation job's units frozen while a gate claims
/// the machine.
pub static MUTATION_YIELD: Command = Command {
    operands: &[Operand::new(
        Argument::new("CLAIMS", Kind::Path),
        Arity::One,
        "the directory the gates' claims on the machine are made in",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "yield",
        "Freeze the mutation job while a gate claims the machine",
    )
};

/// `__mutation`: what the mutation job's units start.
pub static MUTATION: Command = Command {
    shown: false,
    commands: &[&MUTATION_RUN, &MUTATION_YIELD],
    ..Command::named("__mutation", "Run the mutation job's steps")
};

/// A machine's share of the mutation plan, `i/n`, `i` below `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(pub usize, pub usize);

impl atomos_arguments::FromArgument for Share {
    fn from_argument(word: &std::ffi::OsStr) -> Result<Self, atomos_arguments::Unreadable> {
        String::from_argument(word)?
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)))
            .filter(|(index, count): &(usize, usize)| index < count)
            .map(|(index, count)| Self(index, count))
            .ok_or_else(|| atomos_arguments::Unreadable::because("no share I/N, I below N"))
    }
}

// How a campaign ended, named on the command line by the word its record
// writes ([`Ended::word`]).
atomos_arguments::choice!(Ended {
    ["completed"] => Completed,
    ["failed"] => Failed,
});

/// The status of an import that found something new.
pub const FOUND: u8 = 4;

/// The status of a mutation step that found every crate done at its key:
/// its unit keeps from starting again (`RestartPreventExitStatus=`, which a
/// test holds to this) until the checkout it follows moves (docs/ci.md,
/// "Mutation").
pub const DONE: u8 = 5;

/// How long the fuzz targets' build may take.
const BUILD: Duration = Duration::from_secs(3600);

/// Whether `word` names a revision: seven to forty hexadecimal digits, as
/// Git abbreviates a commit's name.
#[must_use]
pub fn is_revision(word: &str) -> bool {
    (7..=40).contains(&word.len())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `name` is a fuzz target's or an input's name: lower-case
/// letters, digits, `_`, `-` and `.`, not beginning with `.` -- a file's
/// name, never a path.
#[must_use]
pub fn is_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

/// Whether `name` is the name of an input of a corpus on the router: a
/// file's name of printable ASCII, no `/` in it and not beginning with
/// `.` -- AFL names an input of its queue `id:000001,src:000000,...`.
#[must_use]
pub fn is_input_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
}

/// What `cargo xtask campaign` or `__continuous` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The results directory imported into the checkout.
    Import(PathBuf),
    /// The survivors of code that is gone struck from the checkout's table.
    Strike,
    /// The mutation job's next step, its results in the directory, the
    /// share of the plan where one is named: `i` of `n`.
    Mutate {
        /// The results directory.
        results: PathBuf,
        /// The share.
        machine: Option<(usize, usize)>,
    },
    /// The mutation job yielded to the claims in the directory.
    Yield(PathBuf),
    /// A campaign recorded in the results directory.
    Record {
        /// The results directory.
        results: PathBuf,
        /// The campaign, ended now.
        target: String,
        /// The revision of the targets it ran.
        revision: String,
        /// How it ended.
        ended: Ended,
    },
    /// The router's long-running jobs watched at a commit.
    Watch(watch::Asked),
}

/// A command line of `__continuous record` its tree takes and the record
/// does not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A target that is no target's name.
    #[error("{0:?} names no fuzz target")]
    Target(String),
    /// A revision that is no commit's name.
    #[error("{0:?} is no revision of seven to forty hexadecimal digits")]
    Revision(String),
}

/// What the command line `invocation` reads asks of `campaign` or
/// `__continuous`.
///
/// # Errors
///
/// [`Misused`], a target or a revision the record does not take, which the
/// tree cannot say; [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const VERIFY) {
        // A commit Git takes by any name.
        return Ok(Ok(Asked::Watch(watch::Asked {
            repository: required(invocation, &grammar::REPOSITORY)?,
            revision: required(invocation, &REVISION)?,
        })));
    }
    if std::ptr::eq(command, &raw const IMPORT) {
        return Ok(Ok(Asked::Import(operand(invocation, 0)?)));
    }
    if std::ptr::eq(command, &raw const PRUNE) {
        return Ok(Ok(Asked::Strike));
    }
    if std::ptr::eq(command, &raw const MUTATION_RUN) {
        return Ok(Ok(Asked::Mutate {
            results: operand(invocation, 0)?,
            machine: operands::<Share>(invocation, 1)?
                .into_iter()
                .next()
                .map(|Share(index, count)| (index, count)),
        }));
    }
    if std::ptr::eq(command, &raw const MUTATION_YIELD) {
        return Ok(Ok(Asked::Yield(operand(invocation, 0)?)));
    }
    let target: String = operand(invocation, 1)?;
    let revision: String = operand(invocation, 2)?;
    if !is_name(&target) {
        return Ok(Err(Misused::Target(target)));
    }
    if !is_revision(&revision) {
        return Ok(Err(Misused::Revision(revision)));
    }
    Ok(Ok(Asked::Record {
        results: operand(invocation, 0)?,
        target,
        revision,
        ended: operand(invocation, 3)?,
    }))
}

/// Why a command of `continuous` failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The current directory could not be read.
    #[error("the current directory could not be read")]
    Here(#[source] std::io::Error),
    /// The current directory is in no checkout.
    #[error("the current directory is in no checkout")]
    Checkout(#[source] crate::repository::Error),
    /// The list of the host's tools could not be read.
    #[error("the list of the host's tools could not be read")]
    Tools(#[source] tools::Error),
    /// The machine lacks what the fuzz targets' build needs.
    #[error("{said}")]
    Missing {
        /// What it lacks, said as every run of the CI says it.
        said: String,
    },
    /// Git could not be asked for the revision and the line.
    #[error("git could not be asked for the revision of HEAD and the line of develop")]
    Git(#[source] crate::process::Error),
    /// Git named no revision.
    #[error("git names no revision of HEAD")]
    NoRevision,
    /// The checkout has no `develop`, whose line a campaign is judged by.
    #[error(
        "the checkout has no branch develop, whose first-parent line tells a campaign of the newest programs from one of old ones: the import judges by the branch develop of the checkout it runs in"
    )]
    NoDevelop,
    /// The campaigns' record could not be written.
    #[error("{} could not be written", path.display())]
    Record {
        /// It.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// The campaign is no line of the record.
    #[error("the campaign could not be written as a line of the campaigns' record")]
    Unrecorded(#[source] atomos_tsv::Unwritable),
    /// The import could not be made.
    #[error("the import could not be made")]
    Import(#[from] import::Error),
    /// Git said the line of `develop` out of its form.
    #[error("git said the line of develop out of its form")]
    LineRead(#[source] import::Unlined),
    /// The mutation job's step could not be made.
    #[error("the mutation job's step could not be made")]
    Mutate(#[from] mutate::Failure),
    /// The mutation job could not yield, or go on.
    #[error("the mutation job could not yield to the gates' claims")]
    Yield(#[from] claims::Failure),
}

/// The command of `campaign` or `__continuous` `invocation` names, run,
/// saying what it does on `output`: what the process exits with.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = match asked(invocation)? {
        Ok(asked) => asked,
        Err(misused) => {
            output.error(&format!(
                "{}: {}",
                path_of(invocation),
                atomos_error::said(&misused)
            ));
            return Ok(ExitCode::from(crate::task::USAGE));
        }
    };
    let ran = match asked {
        Asked::Import(results) => std::env::current_dir()
            .map_err(Failure::Here)
            .and_then(|here| crate::repository::root(&here).map_err(Failure::Checkout))
            .and_then(|root| {
                let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
                imported(&root, &results, &cargo, output)
            }),
        Asked::Strike => std::env::current_dir()
            .map_err(Failure::Here)
            .and_then(|here| crate::repository::root(&here).map_err(Failure::Checkout))
            .and_then(|root| struck(&root, output)),
        Asked::Mutate { results, machine } => std::env::current_dir()
            .map_err(Failure::Here)
            .and_then(|here| crate::repository::root(&here).map_err(Failure::Checkout))
            .and_then(|root| {
                // A signal -- its unit stopped -- is noted, not obeyed: the
                // copies' scope, a unit beside the job's, is stopped and
                // their directory taken away before the step ends.
                let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
                let cores = std::thread::available_parallelism().map_or(1, usize::from);
                let checkout = mutate::Checkout {
                    root: &root,
                    environment: &[],
                };
                Ok(mutate::step(&checkout, &results, machine, cores)?)
            })
            .map(|stepped| match stepped {
                mutate::Stepped::Ran(said) => {
                    output.note(&said);
                    ExitCode::SUCCESS
                }
                mutate::Stepped::Done(said) => {
                    output.note(&said);
                    ExitCode::from(DONE)
                }
            }),
        Asked::Yield(directory) => claims::yielded(&directory, &[])
            .map(|said| {
                output.note(&said);
                ExitCode::SUCCESS
            })
            .map_err(Failure::from),
        Asked::Record {
            results,
            target,
            revision,
            ended,
        } => recorded(
            &results,
            &Campaign {
                ended_at: Second::now(),
                revision,
                target,
                ended,
            },
        )
        .map(|()| ExitCode::SUCCESS),
        Asked::Watch(asked) => return Ok(watch::answered(&asked, output)),
    };
    Ok(ran.unwrap_or_else(|failure| {
        output.error(&atomos_error::said(&failure));
        ExitCode::FAILURE
    }))
}

/// `campaign` appended to the record of the results directory `results`,
/// in one write, as `O_APPEND` keeps it whole beside another's.
///
/// # Errors
///
/// The campaign is no line of the record ([`Campaign::line`]), or what the
/// file system answered.
pub fn recorded(results: &Path, campaign: &Campaign) -> Result<(), Failure> {
    let path = results.join("fuzzing.tsv");
    let line = campaign.line().map_err(Failure::Unrecorded)?;
    appended(&path, &line).map_err(|source| Failure::Record { path, source })
}

/// `line` appended to the CI's own record at `path` in one write, as
/// `O_APPEND` keeps it whole beside another run's, the file made where
/// there is none: the continuous jobs' records -- the fuzzing campaigns',
/// the mutation job's parts -- and the gate's record of the mutation
/// stage's verdicts ([`crate::mutation::recorded`]), each a line of its
/// own.
///
/// # Errors
///
/// What the file system answered.
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own records, appended a line at a time on the build hosts: no state of a machine, in no image (§5d rule 52)"
)]
pub fn appended(path: &Path, line: &str) -> Result<(), std::io::Error> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(line.as_bytes()))
}

/// The revision `HEAD` of the checkout at `root` names, abbreviated to
/// eight digits, and the line of its branch `develop` as
/// `git log --first-parent` says it, newest first, which a campaign's
/// programs are judged against: the line programs land on, whatever the
/// checkout has checked out.
///
/// # Errors
///
/// Git could not be asked, names no revision, the checkout has no
/// `develop`, or Git said its line out of its form.
fn checked_out(root: &Path) -> Result<(String, Vec<Landed>), Failure> {
    let git = |arguments: &[&str]| {
        Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(Duration::from_secs(60))
            .map_err(Failure::Git)
    };
    let head = git(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])?;
    let head = String::from_utf8_lossy(&head.output)
        .trim()
        .get(..8)
        .filter(|named| head.exit.success() && is_revision(named))
        .map(str::to_owned)
        .ok_or(Failure::NoRevision)?;
    if !git(&[
        "rev-parse",
        "--verify",
        "--quiet",
        "refs/heads/develop^{commit}",
    ])?
    .exit
    .success()
    {
        return Err(Failure::NoDevelop);
    }
    let said = git(&[
        "log",
        "--first-parent",
        "--format=%H %ct",
        "refs/heads/develop",
        "--",
    ])?;
    let line = import::line(&String::from_utf8_lossy(&said.output)).map_err(Failure::LineRead)?;
    Ok((head, line))
}

/// The survivors' table of the checkout at `root` with its rows of code
/// that is gone struck ([`import::strike`]), each file's said.
///
/// # Errors
///
/// The checkout's files or its table could not be read, or the table
/// written.
pub fn struck(root: &Path, output: &Output) -> Result<ExitCode, Failure> {
    let repository = Repository::read(root, String::new(), &std::collections::BTreeSet::new())?;
    let (rows, said) = import::strike(&repository);
    import::write_survivors(root, &rows)?;
    for line in &said {
        output.note(line);
    }
    output.note(&format!(
        "struck: {} survivor row(s) of code that is gone, {} left",
        repository.survivors.len() - rows.len(),
        rows.len()
    ));
    Ok(ExitCode::SUCCESS)
}

/// The import of `results` into the checkout at `root`, judged by its
/// targets built with `cargo`.
///
/// # Errors
///
/// A tool of the fuzz stage the machine lacks, the targets' build, git, or
/// the import.
pub fn imported(
    root: &Path,
    results: &Path,
    cargo: &std::ffi::OsStr,
    output: &Output,
) -> Result<ExitCode, Failure> {
    let listed = tools::read_file(&root.join(tools::LIST)).map_err(Failure::Tools)?;
    let missing = tools::missing(root, &listed, &[Stage::Fuzz]);
    if !missing.is_empty() {
        return Err(Failure::Missing {
            said: tools::said_missing(&missing),
        });
    }
    let (revision, line) = checked_out(root)?;
    let mut programs = Programs::built(root, cargo, BUILD)?;
    run_import(
        root,
        results,
        (revision, line),
        &mut programs,
        Timestamp::now(),
        output,
    )
}

/// The import of `results` into the checkout at `root`, at `revision` of
/// its `line` (`git log --first-parent`, newest first), judged by
/// `judge`, `now`: its plan made and applied, and said.
///
/// # Errors
///
/// What kept it from being made or applied.
pub fn run_import(
    root: &Path,
    results: &Path,
    (revision, line): (String, Vec<Landed>),
    judge: &mut dyn Judge,
    now: Timestamp,
    output: &Output,
) -> Result<ExitCode, Failure> {
    let snapshot = results::read(results).map_err(import::Error::from)?;
    let mut repository = Repository::read(root, revision, &import::named(&snapshot))?;
    repository.line = line;
    let plan = import::plan(&snapshot, &repository, judge, import::day_of(now))?;
    import::apply(root, &plan)?;
    for line in &plan.said {
        output.note(line);
    }
    for find in &plan.found {
        output.error(find);
    }
    output.note(&format!(
        "imported: {} survivor row(s), {} open crash(es), {} file(s) added to the corpora, {} \
         sanitizer report row(s)",
        plan.survivors.len(),
        plan.crashes.len(),
        plan.added.len(),
        plan.sanitizer_finds.len()
    ));
    Ok(if plan.found.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(FOUND)
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_arguments::{Choice, Environment, Refusal, Why};
    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;
    use jiff::Timestamp;

    use super::{
        Asked, DONE, FOUND, Failure, Misused, asked, checked_out, imported, is_input_name, is_name,
        is_revision, recorded, struck,
    };
    use crate::continuous::campaigns::{self, Campaign, Ended};
    use crate::continuous::claims;
    use crate::continuous::tables::Second;
    use crate::process::Program;

    /// `line`'s words, the program's name left out, read by the driver's
    /// tree: what the reader refuses, or what is asked.
    fn read(line: &str) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            atomos_arguments::Asked::Run(invocation) => {
                Ok(asked(&invocation).expect("read as the tree declares it"))
            }
            other => panic!("{line}: {other:?}"),
        }
    }

    /// What the reader refuses `line` with, at the usage status.
    fn refused(line: &str) -> Refusal {
        let error = read(line).map(|_| ()).expect_err(line);
        assert_eq!(error.status, crate::task::USAGE, "{line}");
        error.refusal
    }

    /// A list of the host's tools every machine has: `/dev/null`.
    const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n\
                         device\t/dev/null\t-\tall\tci/host-setup.sh\tthe tests' one need\n";

    /// A cargo that builds the one target `edit` as AFL's program: one
    /// that crashes on an input that says `crash`.
    const CARGO: &str = r#"#!/bin/sh
case "$1 $2" in
'afl build')
    [ "$3 $6" = '--locked --target-dir' ] || exit 9
    mkdir -p "$7/debug"
    printf '#!/bin/sh\ncase "$(cat)" in *crash*) echo "panicked at edit.rs:1:1: boom" >&2; exit 101 ;; esac\n' > "$7/debug/edit"
    chmod +x "$7/debug/edit" ;;
'afl showmap')
    shift 2
    [ "$AFL_NO_FORKSRV $1 $2 $3 $4 $5 $6 $8" = '1 -Z -e -q -t 5000 -i -o' ] || exit 9
    mkdir -p "$9"
    for f in "$7"/*; do
        if grep -q crash "$f"; then : > "$9/$(basename "$f")"
        else sort -u "$f" > "$9/$(basename "$f")"; fi
    done ;;
*) exit 9 ;;
esac
"#;

    /// The stage's own measurement of a seed, as the repository holds it.
    const MEASURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/fuzz-seeds.py");

    fn put(root: &Path, path: &str, bytes: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, bytes).expect("written");
    }

    /// Git asked in `root`: what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(Timeout::Answer.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    }

    /// `root` made a checkout of one commit, which its `develop` names.
    fn committed(root: &Path) {
        atomos_testkit::repository::made(root, &[]);
        git(root, &["add", "."]);
        git(
            root,
            &[
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "a fixture",
            ],
        );
        git(root, &["update-ref", "refs/heads/develop", "HEAD"]);
    }

    fn said(failure: &Failure) -> String {
        atomos_error::said(failure)
    }

    /// Verifies: REQ-CI-328. Technique: inspection of the one place the
    /// status is written outside the code. Oracle: docs/ci.md's unit of the
    /// mutation job, whose `RestartPreventExitStatus=` is the status a step
    /// that found every crate done ends with ([`DONE`]), so that the unit
    /// and the code name one status (coretech-r16).
    #[test]
    fn the_job_s_unit_keeps_from_restarting_on_the_status_of_a_step_with_nothing_to_do() {
        const PAGE: &str = include_str!("../../../../docs/ci.md");
        let held: Vec<&str> = PAGE
            .lines()
            .filter_map(|line| line.trim().strip_prefix("RestartPreventExitStatus="))
            .collect();
        assert_eq!(held, [DONE.to_string()]);
    }

    /// Verifies: REQ-CI-328. Technique: inspection of the one place the
    /// slice is written outside the code. Oracle: docs/ci.md's unit of the
    /// mutation job, which runs in the slice the yield freezes
    /// ([`claims::SLICE`]) and in no other, so that a freeze holds the job
    /// alone.
    #[test]
    fn the_job_s_unit_runs_in_the_slice_its_yield_freezes() {
        const PAGE: &str = include_str!("../../../../docs/ci.md");
        let held: Vec<&str> = PAGE
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Slice="))
            .collect();
        assert_eq!(held, [claims::SLICE]);
    }

    /// Partition of names: a file's name, never a path or a hidden file;
    /// boundaries of a revision's length.
    #[test]
    fn names_are_file_names_and_revisions_abbreviated_commits() {
        assert!(is_name("read_tar"));
        assert!(is_name("2026-12-22-01.bin"));
        for refused in ["", ".x", "../x", "a/b", "A", "a b"] {
            assert!(!is_name(refused), "{refused:?}");
        }
        assert!(is_revision("73472ec"));
        assert!(is_revision(&"a".repeat(40)));
        for refused in ["73472e", "73472ecX", "73472EC"] {
            assert!(!is_revision(refused), "{refused:?}");
        }
        assert!(!is_revision(&"a".repeat(41)));
        assert!(is_input_name("id:000001,src:000000,op:havoc,rep:2,+cov"));
        for refused in ["", ".x", "a/b", "a b", "a\tb", "\u{e4}"] {
            assert!(!is_input_name(refused), "{refused:?}");
        }
    }

    /// Verifies: REQ-CI-6, C-CONTINUOUS-1. Technique: equivalence
    /// partitioning over each command -- its operands and flag given, each
    /// missing, one too many, a flag of no command, an outcome of neither
    /// word -- and over the record's target and revision, each a name and
    /// none. Oracle: specification -- the grammar of `docs/cli/standard.md`
    /// (decision 0285) as the statics declare it, the former `continuous
    /// watch` and `continuous strike` refused, and a refusal at the usage
    /// status, 3; a target is a file's name and a revision seven to forty
    /// hexadecimal digits.
    #[test]
    fn the_command_line_is_read_or_refused_with_why() {
        let asked = |line: &str| read(line).expect(line);
        assert_eq!(
            asked("__continuous import /srv/results"),
            Ok(Asked::Import(PathBuf::from("/srv/results")))
        );
        assert_eq!(
            asked("__continuous record /r read_tar 73472ece failed"),
            Ok(Asked::Record {
                results: PathBuf::from("/r"),
                target: "read_tar".to_owned(),
                revision: "73472ece".to_owned(),
                ended: Ended::Failed,
            })
        );
        assert!(matches!(
            asked("__continuous record /r read_tar 73472ece completed"),
            Ok(Asked::Record {
                ended: Ended::Completed,
                ..
            })
        ));
        assert_eq!(
            asked("__continuous record /r ../x 73472ece failed"),
            Err(Misused::Target("../x".to_owned()))
        );
        assert_eq!(
            asked("__continuous record /r read_tar HEAD failed"),
            Err(Misused::Revision("HEAD".to_owned()))
        );
        let watched = Ok(Asked::Watch(super::watch::Asked {
            repository: PathBuf::from("/r"),
            revision: "develop".to_owned(),
        }));
        for line in [
            "campaign verify --repository /r --revision develop",
            "campaign verify --revision=develop --repository=/r",
            "campaign verify --repo /r --rev develop",
        ] {
            assert_eq!(asked(line), watched, "{line}");
        }
        assert!(matches!(
            refused("__continuous record /r read_tar 73472ece stopped"),
            Refusal::InvalidArgument { of, why: Why::Choices { .. }, .. } if of == "OUTCOME"
        ));
        assert_eq!(
            refused("__continuous import"),
            Refusal::MissingOperand("RESULTS")
        );
        assert_eq!(
            refused("__continuous record /r read_tar 73472ece"),
            Refusal::MissingOperand("OUTCOME")
        );
        assert_eq!(
            refused("campaign verify --revision develop"),
            Refusal::Missing(vec!["--repository".to_owned()])
        );
        assert_eq!(
            refused("campaign verify --repository /r"),
            Refusal::Missing(vec!["--revision".to_owned()])
        );
        // Its inputs are named, never in their places (CLI-020).
        assert_eq!(
            refused("campaign verify --repository /r --revision develop x"),
            Refusal::ExtraOperand("x".into())
        );
        assert_eq!(
            refused("campaign verify --repository /r develop"),
            Refusal::ExtraOperand("develop".into())
        );
        assert!(matches!(
            refused("campaign verify --repository /r --all --revision develop"),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused("campaign verify --re /r --revision develop"),
            Refusal::Scan(_)
        ));
        assert_eq!(refused("campaign"), Refusal::MissingCommand);
        assert!(matches!(
            refused("continuous watch /r develop"),
            Refusal::UnknownCommand { word, .. } if word == "continuous"
        ));
        assert!(matches!(
            refused("campaign watch --repository /r --revision develop"),
            Refusal::UnknownCommand { word, .. } if word == "watch"
        ));
        // The strike reads the checkout it runs in, and nothing named.
        assert_eq!(asked("campaign prune"), Ok(Asked::Strike));
        assert_eq!(
            refused("campaign prune /r"),
            Refusal::ExtraOperand("/r".into())
        );
        assert!(matches!(
            refused("continuous strike"),
            Refusal::UnknownCommand { word, .. } if word == "continuous"
        ));
        // The record's words are the words it writes, in order.
        let named: Vec<&[&str]> = Ended::NAMES.to_vec();
        let written: Vec<[&str; 1]> = Ended::VALUES.iter().map(|ended| [ended.word()]).collect();
        assert_eq!(named, written);
    }

    /// Verifies: REQ-CI-6082. Technique: scenario. Oracle: relation (the
    /// clock read before and after). `record` appends the campaign it is
    /// told of, ended at the second the clock is in as the CI reads it
    /// ([`Second::now`]), no earlier than the second before and no later
    /// than the one after.
    #[test]
    fn a_campaign_recorded_ends_at_the_second_the_clock_is_in() {
        let directory = tempfile::tempdir().expect("a directory");
        let results = directory.path().to_string_lossy().into_owned();
        let words = [
            "__continuous",
            "record",
            &results,
            "edit",
            "73472ece",
            "completed",
        ]
        .map(OsString::from);
        let atomos_arguments::Asked::Run(invocation) = atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )
        .expect("read") else {
            panic!("a command to run")
        };
        let before = Second::now();
        let exit = super::run(&invocation, &Output::kept(false).0).expect("read as declared");
        let after = Second::now();
        assert_eq!(format!("{exit:?}"), format!("{:?}", ExitCode::SUCCESS));
        let text = std::fs::read_to_string(directory.path().join("fuzzing.tsv")).expect("written");
        let [campaign] = campaigns::read(&text)
            .expect("read")
            .try_into()
            .expect("one");
        assert!(
            before <= campaign.ended_at && campaign.ended_at <= after,
            "{}",
            campaign.ended_at
        );
        assert_eq!(
            (
                campaign.target.as_str(),
                campaign.revision.as_str(),
                campaign.ended
            ),
            ("edit", "73472ece", Ended::Completed)
        );
    }

    /// Specification of the record: each campaign appended as its own
    /// line, read back as it was written; a record that cannot be written
    /// says where.
    #[test]
    fn a_campaign_is_appended_to_the_record_as_a_line_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory");
        let campaign = |target: &str, ended: Ended| Campaign {
            ended_at: crate::continuous::tables::Second::read("2026-12-22T09:00:00Z")
                .expect("a second"),
            revision: "73472ece".to_owned(),
            target: target.to_owned(),
            ended,
        };
        let both = [
            campaign("edit", Ended::Completed),
            campaign("read_tar", Ended::Failed),
        ];
        for one in &both {
            recorded(directory.path(), one).expect("recorded");
        }
        let text = std::fs::read_to_string(directory.path().join("fuzzing.tsv")).expect("written");
        assert_eq!(campaigns::read(&text).expect("read"), both);
        let failure =
            recorded(&directory.path().join("absent"), &both[0]).expect_err("no directory");
        assert!(
            said(&failure).contains("absent/fuzzing.tsv could not be written"),
            "{}",
            said(&failure)
        );
        // A campaign no line may hold is refused, the record as it was.
        let tabbed = campaign("a\tb", Ended::Failed);
        assert!(matches!(
            recorded(directory.path(), &tabbed),
            Err(Failure::Unrecorded(_))
        ));
        let again = std::fs::read_to_string(directory.path().join("fuzzing.tsv")).expect("read");
        assert_eq!(again, text);
    }

    /// Verifies: REQ-CI-6119. Technique: equivalence partitioning -- a
    /// directory of no checkout, a checkout whose `HEAD` is a commit
    /// `develop` has not, a checkout without `develop`. Oracle:
    /// specification -- the revision is `HEAD`'s as Git abbreviates it, the
    /// line is `develop`'s, and a checkout without `develop` is refused,
    /// said.
    #[test]
    fn the_revision_is_head_s_and_the_line_develop_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        assert!(matches!(checked_out(root), Err(Failure::NoRevision)));
        committed(root);
        let develop = git(root, &["rev-parse", "refs/heads/develop"]);
        git(root, &["checkout", "-q", "--detach"]);
        git(
            root,
            &[
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "a commit develop has not",
            ],
        );
        let (named, line) = checked_out(root).expect("a revision");
        assert!(is_revision(&named), "{named}");
        assert_eq!(named, git(root, &["rev-parse", "--short=8", "HEAD"]));
        assert!(!develop.starts_with(&named));
        assert_eq!(
            line.iter()
                .map(|landed| landed.commit.as_str())
                .collect::<Vec<_>>(),
            [develop.as_str()]
        );
        git(root, &["update-ref", "-d", "refs/heads/develop"]);
        let refused = checked_out(root).expect_err("no develop");
        assert!(matches!(refused, Failure::NoDevelop));
        assert!(
            said(&refused).starts_with("the checkout has no branch develop, "),
            "{}",
            said(&refused)
        );
    }

    /// The import as the CI runs it, step by step: a tool the fuzz stage
    /// needs and the machine lacks ends it first, then a checkout without
    /// a commit, then a build that fails; with all of them it builds the
    /// targets, judges by them, writes the tables, and says a find by its
    /// status -- and a second import of the same results finds nothing.
    #[test]
    fn an_import_stands_on_the_fuzz_stage_s_tools_a_revision_and_the_build() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("checkout");
        let results = directory.path().join("results");
        let cargo = directory.path().join("cargo");
        let (output, _kept) = Output::kept(false);
        put(
            &root,
            "ci/tools.tsv",
            &TOOLS.replace("/dev/null", "/dev/atomos-no-such-device"),
        );
        put(&root, "fuzz/targets/edit.rs", "");
        put(&root, "fuzz/corpus/edit/a", "seed");
        // The processor the targets are built for, which the build reads.
        put(
            &root,
            ".cargo/config.toml",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
        );
        std::fs::copy(MEASURE, root.join("ci/fuzz-seeds.py")).expect("copied");
        put(&results, "crashes/edit/c1", "crash one");
        put(&results, "corpus/edit/s1", "new seed");
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("lacks");
        assert!(
            matches!(failure, Failure::Missing { .. }),
            "{}",
            said(&failure)
        );
        assert!(said(&failure).contains("/dev/atomos-no-such-device"));

        put(&root, "ci/tools.tsv", TOOLS);
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("no git");
        assert!(matches!(failure, Failure::NoRevision), "{}", said(&failure));

        committed(&root);
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\necho 'error: no' >&2\nexit 1\n",
            0o755,
        );
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("failed");
        assert!(
            said(&failure).ends_with("failed: error: no"),
            "{}",
            said(&failure)
        );

        atomos_testkit::executable::write(&cargo, CARGO, 0o755);
        let status = |code: ExitCode| format!("{code:?}");
        let first = imported(&root, &results, cargo.as_os_str(), &output).expect("imported");
        assert_eq!(status(first), status(ExitCode::from(FOUND)));
        let crashes = std::fs::read_to_string(root.join("ci/fuzz-crashes.tsv")).expect("written");
        assert!(
            crashes.contains("\tcrashes/edit/c1\t")
                && crashes.contains("panicked at edit.rs:1:1: boom"),
            "{crashes}"
        );
        let day = super::import::day_of(Timestamp::now()).to_string();
        assert_eq!(
            std::fs::read(root.join("fuzz/corpus/edit").join(&day)).expect("a new seed"),
            b"new seed"
        );
        let second = imported(&root, &results, cargo.as_os_str(), &output).expect("imported");
        assert_eq!(status(second), status(ExitCode::SUCCESS));
    }

    /// Verifies: REQ-CI-6185. Technique: scenario on a checkout. Oracle:
    /// the import's own rule in the table's header -- a survivor of a file
    /// the checkout no longer has, or of a function its file no longer
    /// names, is code that is gone. `strike` writes the table without those
    /// rows and says each file's once, the rest of the table as it was; a
    /// table out of its form is the import's error.
    #[test]
    fn strike_takes_the_survivors_of_code_that_is_gone_off_the_table() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let (output, kept) = Output::kept(false);
        put(root, "fuzz/targets/edit.rs", "");
        put(root, "fuzz/corpus/edit/a", "seed");
        put(root, "crates/a/src/lib.rs", "fn kept() {}\n");
        put(
            root,
            "ci/mutants-survived.tsv",
            "crates/a/src/lib.rs\tdelete ! in kept\n",
        );
        let failure = struck(root, &output).expect_err("a table out of its form");
        assert!(matches!(failure, Failure::Import(_)), "{}", said(&failure));
        let header = super::tables::survivors::HEADER;
        let kept_row =
            "crates/a/src/lib.rs\treplace < with <= in kept\t1\t1:1\t2026-12-09\td3e45266\n";
        put(
            root,
            "ci/mutants-survived.tsv",
            &format!(
                "{header}crates/a/src/lib.rs\treplace < with <= in gone\t1\t2:1\t2026-12-09\t\
                 d3e45266\n{kept_row}crates/b/src/lib.rs\tdelete ! in f\t2\t1:1 2:1\t2026-12-09\t\
                 d3e45266\n"
            ),
        );
        let exit = struck(root, &output).expect("struck");
        assert_eq!(format!("{exit:?}"), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(
            std::fs::read_to_string(root.join("ci/mutants-survived.tsv")).expect("written"),
            format!("{header}{kept_row}")
        );
        let said = kept.status();
        for line in [
            "crates/a/src/lib.rs: 1 survivor(s) of code that is gone, no row: the file no longer \
             names the function it was made in",
            "crates/b/src/lib.rs: 1 survivor(s) of code that is gone, no row: the checkout no \
             longer has the file",
            "struck: 2 survivor row(s) of code that is gone, 1 left",
        ] {
            assert!(said.contains(line), "{line} in {said}");
        }
    }
}
