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
//!   completed|failed` ([`atomos_task_grammar::continuous::RECORD`]) -- a
//!   campaign that ended, recorded in the results' `fuzzing.tsv`
//!   ([`campaigns`]): what the fuzzing job's state is read from.
//!
//! Whether each job runs and ends well is not the import's: the upstream
//! watch judges every scheduled job's liveness where it runs, by each
//! machine's reading of its jobs ([`crate::liveness`], rule
//! C-CONTINUOUS-1).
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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::continuous::{IMPORT, MUTATION_RUN, MUTATION_YIELD, PRUNE, Share};
use jiff::Timestamp;

use self::campaigns::{Campaign, Ended};
use self::import::{Closed, Judge, Repository};
use self::programs::Programs;
use self::results::Snapshot;
use self::runs::Tried;
use self::tables::Second;
use crate::model::Stage;
use crate::process::Program;
use crate::task::{Misread, operand, operands, path_of};
use crate::tools;

// How a campaign ended, named on the command line by the tree's words, the
// words its record writes ([`Ended::word`]), in this order, which a test
// holds.
impl atomos_arguments::Choice for Ended {
    const NAMES: &'static [&'static [&'static str]] = &atomos_task_grammar::continuous::ENDED;
    const VALUES: &'static [Self] = &[Self::Completed, Self::Failed];
}

/// The status of an import that found something new.
pub const FOUND: u8 = 4;

/// The status of a mutation step that found every crate done at its key:
/// its unit keeps from starting again (`RestartPreventExitStatus=`, which a
/// test holds to this) until the checkout it follows moves (docs/ci.md,
/// "Mutation").
pub const DONE: u8 = atomos_task_grammar::continuous::NOTHING_TO_DO.status;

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
}

atomos_error::error! {
    /// A command line of `__continuous record` its tree takes and the record
    /// does not.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Misused {
        /// A target that is no target's name.
        #[error("{0:?} names no fuzz target")]
        Target(String),
        /// A revision that is no commit's name.
        #[error("{0:?} is no revision of seven to forty hexadecimal digits")]
        Revision(String),
    }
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

atomos_error::error! {
    /// Why a command of `continuous` failed.
    #[derive(Debug)]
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
        /// Git could not be asked for the revision.
        #[error("git could not be asked for the revision of HEAD")]
        Git(#[source] atomos_syscall_process::supervision::Error),
        /// Git named no revision.
        #[error("git names no revision of HEAD")]
        NoRevision,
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
        /// The mutation job's step could not be made.
        #[error("the mutation job's step could not be made")]
        Mutate(#[from] mutate::Failure),
        /// The mutation job could not yield, or go on.
        #[error("the mutation job could not yield to the gates' claims")]
        Yield(#[from] claims::Failure),
    }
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
    let path = results.join(campaigns::RECORD);
    let line = campaign.line().map_err(Failure::Unrecorded)?;
    appended(&path, &line).map_err(|source| Failure::Record { path, source })
}

/// `line` appended to the CI's own record at `path` in one write, as
/// `O_APPEND` keeps it whole beside another run's, the file made where
/// there is none: the continuous jobs' records -- the fuzzing campaigns',
/// the mutation job's parts -- and the gate's record of the mutation
/// stage's verdicts ([`crate::mutation::recorded`]), each a line of its
/// own, by the CI's one way to add to a record of its own
/// ([`crate::evidence::appended`]).
///
/// # Errors
///
/// What the file system answered.
pub fn appended(path: &Path, line: &str) -> Result<(), std::io::Error> {
    crate::evidence::appended(path, crate::evidence::Absent::Made, line)
}

/// The revision `HEAD` of the checkout at `root` names, abbreviated to
/// eight digits.
///
/// # Errors
///
/// Git could not be asked, or names no revision.
fn checked_out(root: &Path) -> Result<String, Failure> {
    let head = Program::new("git")
        .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .current_dir(root)
        .output(Duration::from_secs(60))
        .map_err(Failure::Git)?;
    String::from_utf8_lossy(&head.output)
        .trim()
        .get(..8)
        .filter(|named| head.exit.success() && is_revision(named))
        .map(str::to_owned)
        .ok_or(Failure::NoRevision)
}

/// The rows a commit took off the survivors' table that the parts of
/// `snapshot` found surviving again ([`Closed`]), by the table's history in
/// the checkout at `root`: each part's revision asked whether it holds the
/// commit (`git merge-base --is-ancestor`), a revision Git does not know
/// holding none. Git is asked nothing where every survivor found is a row.
///
/// # Errors
///
/// Git could not be asked.
fn closings(
    root: &Path,
    snapshot: &Snapshot,
    repository: &Repository,
) -> Result<BTreeMap<(String, String), Closed>, Failure> {
    let missed = import::missed_off_the_table(snapshot, repository);
    if missed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let git = |arguments: &[&str]| {
        Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(Duration::from_secs(60))
            .map_err(Failure::Git)
    };
    let history = git(&[
        "log",
        "--format=%x00%H",
        "-p",
        "-U0",
        "--no-renames",
        "HEAD",
        "--",
        tables::survivors::PATH,
    ])?;
    let wanted: BTreeSet<(String, String)> = missed.keys().cloned().collect();
    let taken = import::taken_off(&String::from_utf8_lossy(&history.output), &wanted);
    let mut holds: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut closed = BTreeMap::new();
    for (key, commit) in taken {
        let mut lacking = BTreeSet::new();
        for revision in missed.get(&key).into_iter().flatten() {
            let pair = (commit.clone(), revision.clone());
            let held = if let Some(held) = holds.get(&pair) {
                *held
            } else {
                let held = git(&["merge-base", "--is-ancestor", &commit, revision])?
                    .exit
                    .success();
                holds.insert(pair, held);
                held
            };
            if !held {
                lacking.insert(revision.clone());
            }
        }
        closed.insert(key, Closed { commit, lacking });
    }
    Ok(closed)
}

/// The revisions of `snapshot`'s scoped runs that `HEAD` of the checkout at
/// `root` does not hold (`git merge-base --is-ancestor <revision> HEAD`), a
/// revision Git does not know among them: a scoped run counts only where
/// the checkout holds the code it tested ([`Repository::unheld`]).
///
/// # Errors
///
/// Git could not be asked.
fn unheld(root: &Path, snapshot: &Snapshot) -> Result<BTreeSet<String>, Failure> {
    let scoped: BTreeSet<&str> = snapshot
        .runs
        .iter()
        .filter_map(|run| match &run.name.tried {
            Tried::Scoped { revision } => Some(revision.as_str()),
            Tried::Shard { .. } | Tried::Part { .. } | Tried::Changed { .. } => None,
        })
        .collect();
    let mut unheld = BTreeSet::new();
    for revision in scoped {
        let held = Program::new("git")
            .args(["merge-base", "--is-ancestor", revision, "HEAD"])
            .current_dir(root)
            .output(Duration::from_secs(60))
            .map_err(Failure::Git)?
            .exit
            .success();
        if !held {
            unheld.insert(revision.to_owned());
        }
    }
    Ok(unheld)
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
    let (rows, said) = import::strike(&repository, import::day_of(Timestamp::now()));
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
    let listed =
        tools::read_file(&root.join(atomos_conformance::tools::LIST)).map_err(Failure::Tools)?;
    let missing = tools::missing(root, &listed, &[Stage::Fuzz]);
    if !missing.is_empty() {
        return Err(Failure::Missing {
            said: tools::said_missing(&missing),
        });
    }
    let revision = checked_out(root)?;
    let mut programs = Programs::built(root, cargo, BUILD)?;
    run_import(
        root,
        results,
        revision,
        &mut programs,
        Timestamp::now(),
        output,
    )
}

/// The import of `results` into the checkout at `root`, at `revision`,
/// judged by `judge`, `now`: its plan made and applied, and said.
///
/// # Errors
///
/// What kept it from being made or applied.
pub fn run_import(
    root: &Path,
    results: &Path,
    revision: String,
    judge: &mut dyn Judge,
    now: Timestamp,
    output: &Output,
) -> Result<ExitCode, Failure> {
    let snapshot = results::read(results).map_err(import::Error::from)?;
    let mut repository = Repository::read(root, revision, &import::named(&snapshot))?;
    repository.unheld = unheld(root, &snapshot)?;
    repository.closed = closings(root, &snapshot, &repository)?;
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
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_arguments::{Choice, Environment, Refusal, Why};
    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;
    use jiff::Timestamp;

    use super::{
        Asked, Closed, DONE, FOUND, Failure, Misused, Repository, asked, checked_out, closings,
        imported, is_input_name, is_name, is_revision, recorded, results, struck, unheld,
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

    /// Verifies: REQ-CI-440. Technique: decision table over a real Git
    /// history -- three rows of the survivors' table, a commit that takes
    /// one off, then a commit that takes the other two off; a part at the
    /// revision before both commits, one at the first, and one at a
    /// revision the repository lacks find all three surviving again
    /// (decision 2 (b) of the survivors block's review; its second review,
    /// finding 3). Oracle: Git's ancestry (`git merge-base --is-ancestor`)
    /// and the import's documented rule: each row is closed to the parts
    /// whose revision lacks the commit that took it off, the one Git does
    /// not know holding none. The first commit's row and the later
    /// commit's two differ at the part of the first commit's revision, so
    /// an answer kept for a revision alone, not for its commit too, gives
    /// one of them the other's; the later commit's two rows ask the same
    /// pairs, so the second takes the answers kept for the first.
    #[test]
    fn a_row_taken_off_is_closed_to_the_parts_whose_revision_lacks_the_commit() {
        let checkout = tempfile::tempdir().expect("a directory");
        let root = checkout.path();
        atomos_testkit::repository::made(root, &[]);
        let commit = |message: &str| {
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
                    "-m",
                    message,
                ],
            );
            git(root, &["rev-parse", "--short=8", "HEAD"])
        };
        let path = "crates/a/src/x.rs";
        // The first commit's row, and the later commit's two.
        let (first, later) = (
            "replace * with / in f",
            ["replace + with - in f", "replace - with + in f"],
        );
        let row = |mutation: &str, line: u32| {
            format!("{path}\t{mutation}\t1\t{line}:1\t2026-12-01\t0349a0d1\n")
        };
        put(
            root,
            "ci/mutants-survived.tsv",
            &format!(
                "# the header\n{}{}{}",
                row(first, 1),
                row(later[0], 2),
                row(later[1], 3)
            ),
        );
        let before = commit("the rows");
        put(
            root,
            "ci/mutants-survived.tsv",
            &format!("# the header\n{}{}", row(later[0], 2), row(later[1], 3)),
        );
        let taken_first = commit("the first row taken off");
        let first_commit = git(root, &["rev-parse", "HEAD"]);
        put(root, "ci/mutants-survived.tsv", "# the header\n");
        commit("the later rows taken off");
        let later_commit = git(root, &["rev-parse", "HEAD"]);
        let results_directory = tempfile::tempdir().expect("a directory");
        // A well-formed revision the repository lacks: one not yet fetched.
        let unknown = "0f0f0f0f".to_owned();
        for (part, revision) in [
            ("atomos-a.0of3", &before),
            ("atomos-a.1of3", &taken_first),
            ("atomos-a.2of3", &unknown),
        ] {
            let run = format!("mutants/{part}-{revision}-20261231T0606");
            put(
                results_directory.path(),
                &format!("{run}/outcomes.json"),
                r#"{"outcomes":[{"scenario":"Baseline","summary":"Success"}],"end_time":"2026-12-31T07:00:00Z"}"#,
            );
            put(
                results_directory.path(),
                &format!("{run}/missed.txt"),
                &format!(
                    "{path}:1:1: {first}\n{path}:2:1: {}\n{path}:3:1: {}\n",
                    later[0], later[1]
                ),
            );
            put(results_directory.path(), &format!("{run}/caught.txt"), "");
        }
        let snapshot = results::read(results_directory.path()).expect("read");
        let closed = closings(root, &snapshot, &Repository::default()).expect("git asked");
        let key = |mutation: &str| (path.to_owned(), mutation.to_owned());
        let by_later = Closed {
            commit: later_commit,
            lacking: BTreeSet::from([before.clone(), taken_first, unknown.clone()]),
        };
        assert_eq!(
            closed,
            BTreeMap::from([
                (
                    key(first),
                    Closed {
                        commit: first_commit,
                        lacking: BTreeSet::from([before, unknown]),
                    }
                ),
                (key(later[0]), by_later.clone()),
                (key(later[1]), by_later),
            ])
        );
    }

    /// Verifies: REQ-CI-440. Technique: decision table over a real Git
    /// history -- scoped runs at a commit `HEAD` holds, at a commit of tests
    /// `HEAD` lacks (a block's, dropped), and at a revision the repository
    /// does not know (decision 1 (a) of the survivors block's second
    /// review). Oracle: Git's ancestry (`git merge-base --is-ancestor`) and
    /// the import's documented rule: the revisions `HEAD` does not hold,
    /// the unknown one among them, are those whose scoped runs count for
    /// nothing; a crate's part at an unknown revision is no scoped run and
    /// is never asked of.
    #[test]
    fn a_scoped_run_counts_only_at_a_revision_head_holds() {
        let checkout = tempfile::tempdir().expect("a directory");
        let root = checkout.path();
        committed(root);
        let base = git(root, &["rev-parse", "--short=8", "HEAD"]);
        put(root, "crates/a/src/x.rs", "fn f() {}\n");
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
                "-m",
                "a block's tests",
            ],
        );
        let tests = git(root, &["rev-parse", "--short=8", "HEAD"]);
        // The block dropped: `HEAD` back on the base, its commit kept.
        git(root, &["reset", "-q", "--hard", &base]);
        let unknown = "0f0f0f0f";
        let results_directory = tempfile::tempdir().expect("a directory");
        for run in [
            format!("scoped-{base}-20261231T0606"),
            format!("scoped-{tests}-20261231T0606"),
            format!("scoped-{unknown}-20261231T0606"),
            // A part's run, at a revision no one knows: never asked of.
            "atomos-a.0of1-0e0e0e0e-20261231T0606".to_owned(),
        ] {
            put(
                results_directory.path(),
                &format!("mutants/{run}/outcomes.json"),
                r#"{"outcomes":[{"scenario":"Baseline","summary":"Success"}],"end_time":"2026-12-31T07:00:00Z"}"#,
            );
            for list in ["missed.txt", "caught.txt"] {
                put(
                    results_directory.path(),
                    &format!("mutants/{run}/{list}"),
                    "",
                );
            }
        }
        let snapshot = results::read(results_directory.path()).expect("read");
        assert_eq!(
            unheld(root, &snapshot).expect("git asked"),
            BTreeSet::from([tests, unknown.to_owned()])
        );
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
    /// watch`, `campaign verify` and `continuous strike` refused, and a refusal at the usage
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
        assert_eq!(refused("campaign"), Refusal::MissingCommand);
        assert!(matches!(
            refused("continuous watch /r develop"),
            Refusal::UnknownCommand { word, .. } if word == "continuous"
        ));
        // The jobs' liveness is the upstream watch's: no campaign verifies
        // a job's age.
        for gone in [
            "campaign watch --repository /r --revision develop",
            "campaign verify --repository /r --revision develop",
        ] {
            assert!(
                matches!(refused(gone), Refusal::UnknownCommand { .. }),
                "{gone}"
            );
        }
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

    /// Partition of checkouts: a directory of no checkout, a checkout
    /// whose `HEAD` is a commit of no branch. Oracle: the import's
    /// definition -- the revision is `HEAD`'s as Git abbreviates it,
    /// whatever branch holds it.
    #[test]
    fn the_revision_is_head_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        assert!(matches!(checked_out(root), Err(Failure::NoRevision)));
        assert_eq!(
            said(&checked_out(root).expect_err("no checkout")),
            "git names no revision of HEAD"
        );
        committed(root);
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
                "a commit of no branch",
            ],
        );
        let named = checked_out(root).expect("a revision");
        assert!(is_revision(&named), "{named}");
        assert_eq!(named, git(root, &["rev-parse", "--short=8", "HEAD"]));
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
