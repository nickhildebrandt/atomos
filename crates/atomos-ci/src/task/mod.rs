// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks, as a person types them
//! (decision 0200), read by atomos's one reader of command lines in the
//! command-line standard's grammar (decision 0285; roadmap M3.221): the
//! tree is [`grammar`], its help and its surface are written from it, and a
//! word it does not take is refused in GNU's words with GNU's pointer to
//! `--help`, before anything is done.
//!
//! - `cargo xtask validate`, `test` and `publish` -- the pipeline, the verb
//!   its tier: stage 1, the commit tier; stage 2, the feature tier; stage 3,
//!   the release tier; or the stages named, as that tier runs them. `-n`
//!   says the plan and runs nothing. Each exits 0 where everything ran and
//!   passed, 2 where every job passed but something was skipped, 1 where a
//!   job failed, 3 for a usage error (decision 0200's codes, which
//!   26-clicontract turns into the standard's table); `test --record <run>
//!   --only <test>` runs a test of a run's record again as its stage ran it
//!   ([`crate::verdict::rerun`]);
//! - `cargo xtask doctor` and `setup` -- the host's tools, from
//!   `ci/tools.tsv`, of the stages named or of every stage ([`crate::tools`]);
//! - `cargo xtask format` -- the lint stage's order mended in the working
//!   tree, then rustfmt;
//! - `cargo xtask stage list`, `suite list`, `coverage regenerate`, `history
//!   verify` and `deadline verify` -- the stages and their tiers, the tests
//!   in their suites, the list of coverage gaps written from what was
//!   measured, a history judged again ([`crate::judge`]) and the histories
//!   replayed against the jobs' deadlines ([`crate::deadline`]);
//! - the nouns of the repository's other tasks, each a module's: `part` and
//!   `run` ([`crate::partition`]), `fold` ([`crate::fold`]), `golden`
//!   ([`crate::bless`]), `file` ([`crate::generate`]), `binding`
//!   ([`crate::binding`]), `unicode` ([`crate::unicode`]), `feature`
//!   ([`crate::features`]), `component` ([`crate::adopted`]), `schedule`
//!   ([`crate::schedule`]), `release` ([`crate::release`]), `campaign`
//!   ([`crate::continuous`]), `trace`, `animation`, `latency` and `frame`
//!   ([`crate::frametrace`]), `machine` ([`crate::hardware`]), `measure`
//!   and `scenario` ([`crate::bench`]) and `layout`
//!   ([`crate::restructure`]);
//! - `manual`, `desktop`, `site`, `oracle`, `protocol`, `corpus` and `seed`
//!   -- handed to `atomos-manual-build`, which links the product the driver
//!   does not, and reads the same words by the same tree ([`manual`]);
//! - the commands no person types, each named `__` and hidden: a job of the
//!   driver's own as a run starts it (`__job`), and the steps the shell
//!   script's stages, cargo and the CI's machines ask of the driver.

pub mod grammar;
pub mod manual;
pub mod standard;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, SystemTime};

use atomos_arguments::{Asked as Read, Environment, FromArgument, Invocation, Unreadable};
use atomos_output::{Output, Summary};
use atomos_syscall_process::file::{At, OpenHow};

use crate::commits::Messages;
use crate::deadline;
use crate::history::{self, Places};
use crate::inputs::{self, Inputs};
use crate::machine::{self, Machine, Told};
use crate::model::{Stage, Tier, kept_word};
use crate::plan::{self, Asked, Plan};
use crate::process::{self, Program};
use crate::run::{self, Done, Outcome, Setting};
use crate::snapshot::{self, Snapshots};
use crate::times::{self, STAGES};
use crate::tools;

/// A usage error's status: the tree's ([`grammar::USAGE`]).
pub const USAGE: u8 = grammar::USAGE.status;

/// The command line `arguments` -- the program's name first, as the kernel
/// hands it -- read by the tree and run: what the process exits with.
pub fn main(arguments: Vec<OsString>) -> ExitCode {
    let words: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let environment = Environment::of_process(&grammar::PROGRAM);
    match atomos_arguments::read(&grammar::PROGRAM, &words, &environment) {
        Ok(Read::Run(invocation)) => run_command(&invocation, &words),
        Ok(Read::Help(path)) => {
            atomos_output::answer(&atomos_arguments::help(&grammar::PROGRAM, &path));
            ExitCode::SUCCESS
        }
        Ok(Read::Version) => {
            atomos_output::answer(&format!(
                "{} {}\n",
                grammar::NAME,
                env!("CARGO_PKG_VERSION")
            ));
            ExitCode::SUCCESS
        }
        Err(error) => refused(&error),
    }
}

/// A command line the tree refuses, said as GNU's programs say it -- the
/// refusal, then the pointer to the help of the command reached: the usage
/// status. A former spelling is refused as any unknown word: before 1.0
/// nothing is read or warned of as former (decision 0082).
/// `atomos-manual-build` says its own refusals so, as it reads the same
/// tree.
pub fn refused(error: &atomos_arguments::Error) -> ExitCode {
    Output::new(false).relayed(error.report(OsStr::new(grammar::NAME)));
    ExitCode::from(error.status)
}

/// Why a command could not read what its tree declares for it: a fault of
/// the program, never of its command line, which the reader checked by the
/// same reading.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misread {
    /// An argument the reader took that the command's own reading refuses:
    /// the tree and the command read it as different types.
    #[error("{of} is declared as one type and read as another ({why}): a fault of cargo xtask")]
    Unreadable {
        /// The flag or operand.
        of: String,
        /// What the reading said.
        why: String,
    },
    /// A flag the tree requires, absent.
    #[error("{0} is required by the tree, and absent: a fault of cargo xtask")]
    Absent(String),
}

impl Misread {
    /// The misreading of `of`, for `error`.
    fn of(of: String) -> impl FnOnce(Unreadable) -> Self {
        move |error| Self::Unreadable {
            of,
            why: error.to_string(),
        }
    }
}

/// The argument of the last `flag` given, else its default, as `T`.
///
/// # Errors
///
/// [`Misread::Unreadable`]: the tree declares another type for it.
pub fn optional<T: FromArgument>(
    invocation: &Invocation,
    flag: &atomos_arguments::Flag,
) -> Result<Option<T>, Misread> {
    invocation.value(flag).map_err(Misread::of(flag.spelled()))
}

/// The argument of `flag`, which the tree requires (a relation of the
/// command's), as `T`.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for it, or does not require
/// it.
pub fn required<T: FromArgument>(
    invocation: &Invocation,
    flag: &atomos_arguments::Flag,
) -> Result<T, Misread> {
    optional(invocation, flag)?.ok_or_else(|| Misread::Absent(flag.spelled()))
}

/// Every argument given to `flag`, in order, as `T`.
///
/// # Errors
///
/// [`Misread::Unreadable`]: the tree declares another type for it.
pub fn every<T: FromArgument>(
    invocation: &Invocation,
    flag: &atomos_arguments::Flag,
) -> Result<Vec<T>, Misread> {
    invocation.values(flag).map_err(Misread::of(flag.spelled()))
}

/// The words the command's declared operand at `place` took, as `T`.
///
/// # Errors
///
/// [`Misread::Unreadable`]: the tree declares another type for it.
pub fn operands<T: FromArgument>(invocation: &Invocation, place: usize) -> Result<Vec<T>, Misread> {
    let name = invocation
        .command()
        .operands
        .get(place)
        .map_or("an operand", |operand| operand.argument.name);
    invocation
        .operand(place)
        .map_err(Misread::of(name.to_owned()))
}

/// The one word the command's declared operand at `place` took, as `T`.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for it, or the operand took
/// no word.
pub fn operand<T: FromArgument>(invocation: &Invocation, place: usize) -> Result<T, Misread> {
    let name = invocation
        .command()
        .operands
        .get(place)
        .map_or("an operand", |operand| operand.argument.name);
    operands(invocation, place)?
        .into_iter()
        .next()
        .ok_or_else(|| Misread::Absent(name.to_owned()))
}

/// The display of the command `invocation` reads: with everything every
/// step logs where `-v` was given (§6b).
#[must_use]
pub fn output(invocation: &Invocation) -> Output {
    Output::new(invocation.flag(&grammar::VERBOSE))
}

/// The commands whose answer `--json` writes as one document of the one
/// envelope (CLI-041); every other fails before it starts -- the command
/// line is right, the answer it asks is not there yet (M3.19), so the
/// status is the failure's, not the usage error's.
static ANSWERS_JSON: &[&atomos_arguments::Command] = &[&grammar::STAGE_LIST, &grammar::DOCTOR];

/// The command `invocation` names, run; `words` its whole command line,
/// which a run of the pipeline hands its reaper.
fn run_command(invocation: &Invocation, words: &[OsString]) -> ExitCode {
    let command = invocation.command();
    if invocation.flag(&grammar::JSON)
        && !ANSWERS_JSON
            .iter()
            .any(|answering| std::ptr::eq(*answering, command))
    {
        let output = output(invocation);
        output.error(&format!(
            "{} answers no JSON document yet: run it without --json (CLI-041; its answer joins \
             the envelope with the findings model, roadmap M3.19)",
            path_of(invocation)
        ));
        return ExitCode::from(grammar::FAILED.status);
    }
    dispatched(invocation, words).unwrap_or_else(|error| misread(&output(invocation), &error))
}

/// The command `invocation` names, run -- or the misreading of its words
/// that stopped it, which [`run_command`] says, the one place for every
/// command.
fn dispatched(invocation: &Invocation, words: &[OsString]) -> Result<ExitCode, Misread> {
    let path: Vec<&str> = invocation
        .path
        .iter()
        .skip(1)
        .map(|command| command.name)
        .collect();
    match path.as_slice() {
        ["validate"] => tiered(invocation, Tier::Commit, words),
        ["test"] => tiered(invocation, Tier::Feature, words),
        ["publish"] => tiered(invocation, Tier::Release, words),
        ["doctor"] => setup(invocation, true),
        ["setup"] => setup(invocation, invocation.flag(&grammar::DRY_RUN)),
        ["format"] => Ok(formatted(invocation)),
        ["stage", "list"] => Ok(stages(invocation)),
        ["coverage", "regenerate"] => Ok(gaps_written(invocation, words)),
        ["suite", "list"] => Ok(suites(invocation, None)),
        ["__suites"] => listed_suite(invocation),
        ["history", "verify"] => crate::judging::replay(invocation),
        ["deadline", "verify"] => crate::judging::replayed(invocation),
        ["__judge"] => crate::judging::judge(invocation),
        ["__deadlines"] => crate::judging::deadlines(invocation),
        ["__job"] => job(invocation),
        ["__gating"] => gating(invocation),
        ["__conservation"] => conservation(invocation),
        ["__shares"] => shares(invocation),
        ["part" | "run" | "__parts", ..] => crate::partition::run(invocation),
        ["__verdict"] => crate::verdict::program::run(invocation),
        ["__recipes", ..] => crate::recipes::run(invocation),
        ["__programs", ..] => crate::programs::run(invocation),
        ["__control-groups", ..] => crate::control_groups::run(invocation),
        ["__flakes", ..] => crate::flakes::enter::run(invocation),
        ["component" | "__adopted", ..] => crate::adopted::run(invocation),
        ["fold", ..] => crate::fold::run(invocation),
        ["golden", ..] => crate::bless::run(invocation),
        ["file", ..] => crate::generate::run(invocation),
        ["binding", ..] => crate::binding::run(invocation),
        ["unicode", ..] => crate::unicode::run(invocation),
        ["feature", ..] => crate::features::run(invocation),
        ["schedule", ..] => crate::schedule::run(invocation),
        ["release" | "__release", ..] => crate::release::run(invocation),
        ["campaign" | "__continuous", ..] => crate::continuous::run(invocation),
        ["trace" | "animation" | "latency" | "frame", ..] => crate::frametrace::run(invocation),
        ["machine" | "trend", ..] => crate::hardware::run(invocation),
        ["measure" | "scenario", ..] => crate::bench::run(invocation),
        ["layout", ..] => crate::restructure::run(invocation),
        _ => Ok(manual::handed(words)),
    }
}

/// The words of the command `invocation` names, from the program's name:
/// `cargo xtask fold merge`.
#[must_use]
pub fn path_of(invocation: &Invocation) -> String {
    let mut words = vec![grammar::NAME];
    words.extend(invocation.path.iter().skip(1).map(|command| command.name));
    words.join(" ")
}

/// A command whose tree and reading disagree, said: a fault of the
/// program's, which fails.
pub fn misread(output: &Output, error: &Misread) -> ExitCode {
    failed(output, &atomos_error::said(error))
}

/// A usage error of a tier's verb the tree cannot say: what its flags and
/// its stages say of each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// `--part` beside another stage than the effect stage, or none.
    #[error("--part runs a part of the effect stage, named alone: --part 1/2 effect")]
    Parted,
    /// `--message` or `--commits` without the commit stage named first.
    #[error(
        "--message and --commits are the commit stage's, named first: validate --message <FILE> commit"
    )]
    Uncommitted,
    /// `--message` and `--commits` both.
    #[error("the commit stage checks a message or a range of commits, not both")]
    Both,
    /// A stage named under a verb whose meaning does not hold it:
    /// `validate` builds nothing, so a stage that compiles or tests is
    /// `test`'s or `publish`'s.
    #[error("{stage} is no stage of {asked}: it runs under {verb}, as cargo xtask {verb} {stage}")]
    Uncovered {
        /// The stage named.
        stage: Stage,
        /// The verb it was named under.
        asked: &'static str,
        /// The cheapest verb that holds it.
        verb: &'static str,
    },
    /// `--record` beside a stage: a test run again is no run of stages.
    #[error(
        "--record runs one test of a run again, never a stage: test --record <RUN> --only <TEST>"
    )]
    Recorded,
}

/// What a tier's verb asks, as `invocation` reads it: the verb's `tier`,
/// the stages named in the order named, the commit stage's message or range
/// where it is named first, a part of the effect stage.
///
/// # Errors
///
/// [`Misused`], what the flags and stages say of each other; [`Misread`],
/// a fault of the tree.
pub fn asked_of(invocation: &Invocation, tier: Tier) -> Result<Result<Asked, Misused>, Misread> {
    let stages: Vec<Stage> = operands(invocation, 0)?;
    if let Some(stage) = stages.iter().find(|stage| !stage.covered_by(tier)) {
        return Ok(Err(Misused::Uncovered {
            stage: *stage,
            asked: tier.verb(),
            verb: stage.covering().verb(),
        }));
    }
    let message: Option<PathBuf> = optional(invocation, &grammar::MESSAGE)?;
    let commits: Option<String> = optional(invocation, &grammar::COMMITS)?;
    let part: Option<crate::partition::Part> = optional(invocation, &grammar::PART)?;
    let messages = match (message, commits) {
        (Some(_), Some(_)) => return Ok(Err(Misused::Both)),
        (Some(message), None) => Messages::File(message),
        (None, Some(commits)) => Messages::Range(commits),
        (None, None) => Messages::Block,
    };
    if messages != Messages::Block && stages.first() != Some(&Stage::Commit) {
        return Ok(Err(Misused::Uncommitted));
    }
    if part.is_some() && stages != [Stage::Effect] {
        return Ok(Err(Misused::Parted));
    }
    Ok(Ok(Asked {
        strict: invocation.flag(&grammar::STRICT),
        // A run of the feature tier, stage 2, keeps going: its verdict is
        // every job's, a lane's run as a landing's (archreview-r48 R48-5).
        keep_going: invocation.flag(&grammar::KEEP_GOING) || tier == Tier::Feature,
        tier: Some(tier),
        stages,
        messages,
        part,
    }))
}

/// `cargo xtask validate`, `test` and `publish`: the run of `tier`, or of
/// its stages named, or its plan said; or with `--record` a test of a run
/// run again. `words` is the whole command line, which a run hands its
/// reaper.
fn tiered(invocation: &Invocation, tier: Tier, words: &[OsString]) -> Result<ExitCode, Misread> {
    process::fixed_mask();
    let output = output(invocation);
    if invocation.flag(&grammar::RECORD) {
        return Ok(match rerun_of(invocation)? {
            Ok(asked) => crate::verdict::rerun::run(&asked, &output),
            Err(misused) => {
                output.error(&format!(
                    "{}: {}",
                    path_of(invocation),
                    atomos_error::said(&misused)
                ));
                ExitCode::from(USAGE)
            }
        });
    }
    let asked = match asked_of(invocation, tier)? {
        Ok(asked) => asked,
        Err(misused) => {
            output.error(&format!(
                "{}: {}",
                path_of(invocation),
                atomos_error::said(&misused)
            ));
            return Ok(ExitCode::from(USAGE));
        }
    };
    if invocation.flag(&grammar::DRY_RUN) {
        return Ok(said_plan(&output, |machine, inputs| {
            plan::plan(&asked, machine, inputs)
        }));
    }
    let hook = asked.stages == [Stage::Commit] && asked.messages != Messages::Block;
    Ok(run(
        words,
        &output,
        |machine, inputs| plan::plan(&asked, machine, inputs),
        hook,
    ))
}

/// What `test --record` asks: the run, the test, its program where named,
/// and how often -- or [`Misused::Recorded`] where a stage is named beside
/// it, which the tree cannot refuse as it refuses a run's flags.
fn rerun_of(
    invocation: &Invocation,
) -> Result<Result<crate::verdict::rerun::Asked, Misused>, Misread> {
    if !invocation.operands.is_empty() {
        return Ok(Err(Misused::Recorded));
    }
    let times: std::num::NonZeroU32 = required(invocation, &grammar::TIMES)?;
    Ok(Ok(crate::verdict::rerun::Asked {
        run: required(invocation, &grammar::RECORD)?,
        test: required(invocation, &grammar::ONLY)?,
        program: optional(invocation, &grammar::PROGRAM_FLAG)?,
        times: times.get(),
    }))
}

/// `cargo xtask coverage regenerate`: the coverage stage alone, in no tier,
/// writing the list of gaps it judges by ([`plan::gaps_written`]) -- run,
/// or planned with `-n`.
fn gaps_written(invocation: &Invocation, words: &[OsString]) -> ExitCode {
    process::fixed_mask();
    let output = output(invocation);
    let strict = invocation.flag(&grammar::STRICT);
    if invocation.flag(&grammar::DRY_RUN) {
        return said_plan(&output, |machine, inputs| {
            plan::gaps_written(strict, machine, inputs)
        });
    }
    run(
        words,
        &output,
        |machine, inputs| plan::gaps_written(strict, machine, inputs),
        false,
    )
}

/// The stages and the tiers that run each, as one row each of `--json`'s
/// answer.
#[derive(Debug, serde::Serialize)]
struct Staged {
    /// The stage's word.
    stage: &'static str,
    /// The words of the tiers that run it, the cheapest first.
    tiers: Vec<&'static str>,
}

/// `cargo xtask stage list`: the stages, in the order a run starts them,
/// and the tiers that run each -- with `--json`, one document.
fn stages(invocation: &Invocation) -> ExitCode {
    if !invocation.flag(&grammar::JSON) {
        atomos_output::answer(&plan::listed());
        return ExitCode::SUCCESS;
    }
    let staged: Vec<Staged> = Stage::ALL
        .into_iter()
        .map(|stage| Staged {
            stage: stage.word(),
            tiers: stage.tiers().iter().map(|tier| tier.word()).collect(),
        })
        .collect();
    json_answered(&output(invocation), &staged, ExitCode::SUCCESS)
}

/// `result` answered as `--json` writes it, the command exiting with
/// `status`; or, where it does not serialise, said, and the command failed
/// rather than answering nothing as if it had answered.
fn json_answered<R: serde::Serialize>(output: &Output, result: &R, status: ExitCode) -> ExitCode {
    match atomos_output::envelope::written(result, &[]) {
        Ok(written) => {
            atomos_output::answer(&written);
            status
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask format`: the lint stage's order mended in the repository
/// the working directory is in, then rustfmt.
fn formatted(invocation: &Invocation) -> ExitCode {
    let output = output(invocation);
    match std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| Ok(crate::repository::root(&here)?))
    {
        Ok(root) => fix(&root, &output),
        Err(error) => failed(&output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask doctor`, and `setup` -- which with `-n` only looks, as
/// `doctor` does (`check`): the tools of the stages `--for` names, or of
/// every stage.
fn setup(invocation: &Invocation, check: bool) -> Result<ExitCode, Misread> {
    let stages = optional::<tools::Scope>(invocation, &grammar::FOR)?
        .map_or_else(|| Stage::ALL.to_vec(), |scope| scope.0);
    Ok(set_up(invocation, check, &stages, &tools::Host::this))
}

/// `setup`'s work, its words read: the tools of `stages` set up, or with
/// `check` looked at, on the host `look` finds.
fn set_up(
    invocation: &Invocation,
    check: bool,
    stages: &[Stage],
    look: &dyn Fn() -> tools::Host,
) -> ExitCode {
    let output = output(invocation);
    let json = invocation.flag(&grammar::JSON);
    let here = std::env::current_dir().unwrap_or_default();
    let result = crate::repository::root(&here)
        .map_err(Error::from)
        .and_then(|root| {
            if json {
                Ok(Some(tools::state(&root, stages, look)?))
            } else {
                tools::setup(&root, check, stages, &output, look)
                    .map(|done| done.then_some(Vec::new()))
                    .map_err(Error::from)
            }
        });
    match result {
        // 0 where nothing is lacking, 1 where something is.
        Ok(Some(missing)) if json => json_answered(
            &output,
            &missing,
            ExitCode::from(u8::from(!missing.is_empty())),
        ),
        Ok(Some(_)) => ExitCode::SUCCESS,
        Ok(None) => ExitCode::FAILURE,
        Err(error) => failed(&output, &atomos_error::said(&error)),
    }
}

/// CONTRIBUTING §7: no test reaches the services of the machine it runs on.
/// Every program a job runs -- cargo, each test's own process, what a test
/// starts, the acceptance tests' programs -- is given both D-Bus buses, the
/// system bus and the session bus, at an address where no socket can ever
/// be, over whatever the shell's say: a path under `/dev/null`, a character
/// device, under which nothing can be made, by root neither -- the address
/// `atomos_testkit::bus::CLOSED` gives every program the testkit starts,
/// said the same way. A test that asks the machine's systemd, another
/// system service or the person's session services as an unprivileged user
/// -- `systemctl start`, `busctl`, `systemd-run` without `--user`, libdbus,
/// sd-bus or GIO -- is refused at once with "Not a directory", rather than
/// changing a developer's machine or putting polkit's password prompt on
/// their desktop (a set-user-ID program and root's systemctl pass it by:
/// CONTRIBUTING says what keeps them out). `systemd-run --user --scope`,
/// which the stages bound their programs' memory by, reaches the person's
/// service manager through its own socket (`$XDG_RUNTIME_DIR/systemd/
/// private`), not the session bus, and so bounds them still: the stages
/// that use it hold that it does. Set once, in the environment every job
/// is started with: each job a program -- a stage of `ci/legacy.sh`, which
/// runs only as one, a cargo, or the driver's own (`cargo xtask __job`) --
/// and everything it starts inherits it.
pub const NO_BUS: &str = "unix:path=/dev/null/atomos-tests-are-given-no-bus";

/// CONTRIBUTING §7, the journal's half (decision 0256): every program a job
/// runs is told that no stream is journald's, whatever the shell's standard
/// error is -- `JOURNAL_STREAM` empty, which `atomos-journal` reads as none --
/// so that a program of atomos's under test says its entries as text on
/// standard error, where the test and the run's log read them, and never to
/// the machine's journald by its socket.
pub const NO_JOURNAL_STREAM: &str = "";

/// The command that runs a job of the driver's own as a program of its
/// own ([`crate::plan::Work::is_own`]).
pub const JOB: &str = "__job";

/// Why a run could not start, or not go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory the driver was started in could not be read.
    #[error("the working directory could not be read")]
    Unplaced(#[source] std::io::Error),
    /// The signals that ask a job of the driver's own to end could not be
    /// noted.
    #[error("the signals that end the job could not be noted")]
    Unnoted(#[source] atomos_syscall_process::Errno),
    /// Standard output could not be taken as a job's log.
    #[error("standard output could not be taken as the job's log")]
    Unlogged(#[source] std::io::Error),
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// The machine could not be measured.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The list of the host's tools could not be read.
    #[error(transparent)]
    Tools(#[from] tools::Error),
    /// The history could not be found or kept.
    #[error(transparent)]
    History(#[from] history::Error),
    /// A program of the run's own could not be started or waited for: the
    /// revision's statement.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// A directory or file of the run could not be made.
    #[error("{} could not be made", path.display())]
    Unmade {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Symbolic links stand among the working tree's Rust, which the fix
    /// writes nothing beside and starts no rustfmt over: each the
    /// finding of the `unsafe` rule.
    #[error(
        "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {}",
        .0.iter().map(|finding| finding.path.as_str()).collect::<Vec<_>>().join(", ")
    )]
    Linked(Vec<atomos_conformance::Finding>),
    /// A file of the repository could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The width table could not be generated from the files of the
    /// Unicode Character Database the working tree holds.
    #[error("the width table could not be generated from the Unicode Character Database")]
    Table(#[source] atomos_conformance::character_database::Error),
    /// The build directories could not be held against a sweep.
    #[error("the build directories could not be held for the run")]
    Unheld(#[source] crate::sweep::Unheld),
    /// The revision the run builds could not be stated.
    #[error("the revision this run builds could not be stated (decision 0068): {why}")]
    Unstated {
        /// What `ci/revision.py` said.
        why: String,
    },
    /// No jobserver could be made.
    #[error("no jobserver could be made for the run")]
    Jobserver(#[source] std::io::Error),
    /// The run's jobs could not be started, followed or written down.
    #[error("the run could not go on")]
    Run(#[source] std::io::Error),
    /// What the run leaves out by `ci/obsolete.tsv` could not be said.
    #[error("what the run leaves out could not be said")]
    Obsolete(#[from] crate::obsolete::Error),
    /// The directories of the runs before could not be pruned.
    #[error("the runs' directories under {} could not be pruned", path.display())]
    Unpruned {
        /// Where they are.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A job of the driver's own was started outside a run: a variable the
    /// run sets is not set, or is out of its form.
    #[error("a job of the driver's own runs within a run, which sets {0}")]
    Unrun(&'static str),
    /// The driver's own program could not be found, which jobs of its own
    /// run as.
    #[error("the driver's own program could not be found (/proc/self/exe)")]
    Unfound(#[source] std::io::Error),
    /// Stage 1's bound could not be read from the index.
    #[error("stage 1's bound could not be read")]
    Unbounded(#[from] times::Unbounded),
    /// Stage 1's bound is not in the index.
    #[error("stage 1's bound, {}, is not in the index", times::STAGE_ONE)]
    Unwritten,
    /// The driver was asked to end before its jobs started: while it waited
    /// for the run lock, or in the statement of the revision.
    #[error("the run was ended by signal {0} before its jobs started")]
    Interrupted(i32),
}

impl Error {
    /// The signal the run was asked to end by, where that is what ended it.
    fn signal(&self) -> Option<i32> {
        match self {
            Self::Interrupted(signal)
            | Self::Program(process::Error::Interrupted { signal, .. }) => Some(*signal),
            _ => None,
        }
    }
}

/// The plan `planning` makes on this machine, said and not run.
fn said_plan(output: &Output, planning: impl FnOnce(&Machine, Inputs) -> Plan) -> ExitCode {
    match planned(planning) {
        Ok((plan, _)) => {
            atomos_output::answer(&plan.said());
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// A run of the plan `planning` makes, `arguments` its whole command line
/// -- the commit hook's where `hook`: the reaper's, which starts the driver
/// beneath it with the same words ([`crate::reaper`]); the driver is the
/// one it started.
fn run(
    arguments: &[OsString],
    output: &Output,
    planning: impl FnOnce(&Machine, Inputs) -> Plan,
    hook: bool,
) -> ExitCode {
    let Some(reaper) = std::env::var_os(process::REAPER) else {
        return crate::reaper::reaped(arguments);
    };
    if let Err(error) = crate::reaper::bound(&reaper.to_string_lossy()) {
        return failed(output, &atomos_error::said(&error));
    }
    let interrupted = noted();
    match planned(planning)
        .and_then(|(plan, root)| pipeline(&plan, &root, hook, output, &interrupted))
    {
        Ok(code) => code,
        Err(error) => match error.signal() {
            Some(signal) => {
                output.error(&atomos_error::said(&error));
                ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
            }
            None => failed(output, &atomos_error::said(&error)),
        },
    }
}

/// `format`: every Rust file of the working tree Git lists put in the order
/// of §5d rules 24 and 25 (`atomos_conformance::order`), each file written
/// again said, then `cargo fmt --all`, which sorts within the groups; a
/// departure the fix cannot mend is said, and fails. Where a symbolic link
/// stands among the working tree's Rust, nothing is written and rustfmt is
/// not started: it follows a linked module, or a linked directory of them,
/// and writes what they point at ([`fixed`]).
fn fix(root: &Path, output: &Output) -> ExitCode {
    match fixed(root) {
        Ok((written, unmended)) => {
            for path in &written {
                output.relayed(format!("fixed {path}\n"));
            }
            for finding in &unmended {
                output.error(&format!("{finding}: move it by hand"));
            }
            let formatted = Program::new("cargo")
                .args(["fmt", "--all"])
                .current_dir(root)
                .output(Duration::from_mins(10));
            match formatted {
                Ok(said) if said.exit.success() && unmended.is_empty() => {
                    output.relayed(format!(
                        "{} file(s) put in order, then cargo fmt\n",
                        written.len()
                    ));
                    ExitCode::SUCCESS
                }
                Ok(said) if said.exit.success() => ExitCode::FAILURE,
                Ok(said) => failed(
                    output,
                    &format!(
                        "cargo fmt failed: {}",
                        String::from_utf8_lossy(&said.errors).trim()
                    ),
                ),
                Err(error) => failed(output, &atomos_error::said(&error)),
            }
        }
        Err(Error::Linked(findings)) => {
            for finding in &findings {
                output.error(&format!(
                    "{finding}; nothing is written and rustfmt is not started while it is there"
                ));
            }
            ExitCode::FAILURE
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// The working tree's Rust files of the repository at `root` put in order,
/// and the width table generated from the Unicode Character Database's
/// files where the tree holds them (`atomos_conformance::character_database`):
/// the paths written again, and the departures no fix mends. Nothing is
/// written while a symbolic link stands among the working tree's Rust, as
/// the `unsafe` rule finds it, nor before every file is read; and each
/// file is opened beneath `root` through no link, to be read and again to
/// be written, so that a link that comes after the look leads nowhere.
///
/// # Errors
///
/// Git could not list the files; a symbolic link among the Rust
/// ([`Error::Linked`]); a directory could not be looked at; a file could
/// not be opened, read or written; the database's files make no table.
pub fn fixed(root: &Path) -> Result<(Vec<String>, Vec<atomos_conformance::Finding>), Error> {
    let found = atomos_conformance::linked_sources(&linked(root)?);
    if !found.is_empty() {
        return Err(Error::Linked(found));
    }
    let listed = crate::repository::asked(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "*.rs",
        ],
        None,
    )?;
    let directory = std::fs::File::open(root).map_err(unread(root))?;
    // In the order of their paths, as Git lists the tracked apart from the
    // rest.
    let paths: std::collections::BTreeSet<String> =
        crate::repository::names(&listed).into_iter().collect();
    let mut mended_texts = Vec::new();
    let mut unmended = Vec::new();
    for path in paths {
        let read = beneath(&directory, &path, OpenHow::READ_BENEATH).and_then(|mut file| {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text).map(|_| text)
        });
        let text = match read {
            Ok(text) => text,
            // A file deleted and not yet staged is listed, and has nothing
            // to mend.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(unread(&root.join(&path))(source)),
        };
        let mended = atomos_conformance::order::fixed(&path, &text);
        unmended.extend(mended.unmended);
        if let Some(text) = mended.text {
            mended_texts.push((path, text));
        }
    }
    let mut written = Vec::new();
    for (path, text) in mended_texts {
        beneath(&directory, &path, OpenHow::WRITE_BENEATH)
            .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
            .map_err(unmade(&root.join(&path)))?;
        written.push(path);
    }
    // The width table: beneath the places of the Rust, which hold no
    // symbolic link (above).
    written.extend(tabled(root)?);
    let owned = owned(root, &directory)?;
    written.extend(owned.0);
    unmended.extend(owned.1);
    Ok((written, unmended))
}

/// The width table generated from the files of the Unicode Character
/// Database in the working tree of the repository at `root`, and written
/// where it differs from what is there: its path, where it was written. A
/// tree without the database has no table to make.
pub(crate) fn tabled(root: &Path) -> Result<Option<String>, Error> {
    use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, generated};
    let directory = root.join(DIRECTORY);
    if !directory.is_dir() {
        return Ok(None);
    }
    let mut texts = [const { String::new() }; FILES.len()];
    for (text, file) in texts.iter_mut().zip(FILES) {
        let path = directory.join(file);
        *text = std::fs::read_to_string(&path).map_err(|source| Error::Unread { path, source })?;
    }
    let table = generated(texts.each_ref().map(String::as_str)).map_err(Error::Table)?;
    let place = root.join(TABLE);
    if std::fs::read(&place).is_ok_and(|held| held == table.as_bytes()) {
        return Ok(None);
    }
    std::fs::write(&place, table).map_err(unmade(&place))?;
    Ok(Some(TABLE.to_owned()))
}

/// The file at `path` below `directory`, opened as `how` says beneath it
/// through no symbolic link (`openat2(2)` with `RESOLVE_BENEATH` and
/// `RESOLVE_NO_SYMLINKS`): a name of the path that is a link, the file's
/// own included, or one that leads above, is refused.
fn beneath(
    directory: &std::fs::File,
    path: &str,
    how: OpenHow,
) -> Result<std::fs::File, std::io::Error> {
    use std::os::fd::AsFd as _;
    let path = std::ffi::CString::new(path)?;
    atomos_syscall_process::file::openat2(At::Directory(directory.as_fd()), &path, how)
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)
}

/// Every symbolic link of the working tree of the repository at `root`
/// where its Rust is ([`atomos_conformance::RUST_SOURCES`]), whatever its
/// name, and tracked, not yet tracked or ignored alike -- as the file
/// system holds it now, not as the index does: each of those places and
/// each directory above one, and everything beneath them, a link put in
/// the tree by its path and never followed.
///
/// # Errors
///
/// A directory beneath could not be read.
fn linked(root: &Path) -> Result<atomos_conformance::Tree, Error> {
    let mut tree = atomos_conformance::Tree::new();
    let mut directories = Vec::new();
    for place in atomos_conformance::RUST_SOURCES {
        let place = place.trim_end_matches('/');
        let mut at = place;
        loop {
            if std::fs::symlink_metadata(root.join(at))
                .is_ok_and(|found| found.file_type().is_symlink())
            {
                tree.insert_link(at);
            }
            match at.rsplit_once('/') {
                Some((above, _)) => at = above,
                None => break,
            }
        }
        if std::fs::symlink_metadata(root.join(place)).is_ok_and(|found| found.is_dir()) {
            directories.push(place.to_owned());
        }
    }
    while let Some(directory) = directories.pop() {
        let place = root.join(&directory);
        for entry in std::fs::read_dir(&place).map_err(unread(&place))? {
            let entry = entry.map_err(unread(&place))?;
            let path = format!("{directory}/{}", entry.file_name().to_string_lossy());
            let kind = entry.file_type().map_err(unread(&place))?;
            if kind.is_symlink() {
                tree.insert_link(path);
            } else if kind.is_dir() {
                directories.push(path);
            }
        }
    }
    Ok(tree)
}

/// The entries the owner table generates (§7a rule 17), with the format
/// table's (C-FORMATS-1), written into `clippy.toml` and `deny.toml` of the
/// working tree at `root`, where they are not the tables': the paths
/// written, and what stops one. Each file is read and written beneath
/// `directory`, the tree's root opened, through no symbolic link, as the
/// Rust files are ([`beneath`]). A repository without the table has nothing
/// of it to write.
fn owned(
    root: &Path,
    directory: &std::fs::File,
) -> Result<(Vec<String>, Vec<atomos_conformance::Finding>), Error> {
    use atomos_conformance::owners;
    let read = |path: &str| {
        let read = beneath(directory, path, OpenHow::READ_BENEATH).and_then(|mut file| {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text).map(|_| text)
        });
        match read {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(unread(&root.join(path))(source)),
        }
    };
    let Some(table) = read(owners::TABLE)? else {
        return Ok((Vec::new(), Vec::new()));
    };
    // The format table's libraries are refused in deny.toml beside the
    // owner table's crates (C-FORMATS-1); a tree without it adds none. A row
    // of it out of its form would drop its library's refusal: nothing is
    // written while one is.
    let (formats, unread) = atomos_conformance::formats::refusals(
        &read(atomos_conformance::formats::TABLE)?.unwrap_or_default(),
        &read(atomos_conformance::formats::DEPENDENTS)?.unwrap_or_default(),
    );
    if !unread.is_empty() {
        return Ok((Vec::new(), unread));
    }
    let mut files = Vec::new();
    for path in [owners::CLIPPY, owners::DENY] {
        // A generated file that is not there is the rule's to say.
        if let Some(text) = read(path)? {
            files.push((path, text));
        }
    }
    let borrowed: Vec<(&'static str, &str)> = files
        .iter()
        .map(|(path, text)| (*path, text.as_str()))
        .collect();
    let fixed = owners::fixed(&table, &formats, &borrowed);
    let mut written = Vec::new();
    for (path, text) in fixed.written {
        beneath(directory, path, OpenHow::WRITE_BENEATH)
            .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
            .map_err(unmade(&root.join(path)))?;
        written.push(path.to_owned());
    }
    Ok((written, fixed.unmended))
}

/// The run's ending signals noted rather than ending the driver, so that
/// it ends its jobs first: the signal, once one came, nought before. One
/// thread hands what was noted to the run; a wait for a program of the
/// driver's own sees it itself ([`process::Waited::Interrupted`]). Noted,
/// never blocked: a blocked signal is every child's too, and a job could
/// not be asked to end. Where the kernel would not take the handlers, a
/// signal ends the driver as it ends any program, and the reaper ends
/// what it left.
fn noted() -> Arc<AtomicI32> {
    let interrupted = Arc::new(AtomicI32::new(0));
    let noting = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    let taken = Arc::clone(&interrupted);
    std::thread::spawn(move || {
        while noting.is_ok() {
            if let Some(signal) = atomos_syscall_process::process::noted_signal() {
                taken.store(signal.as_raw(), Ordering::SeqCst);
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the signals noted; the event would be the signal itself, read \
                          from a descriptor the handler writes to"
            )]
            std::thread::sleep(run::LOOK);
        }
    });
    interrupted
}

/// The failure of the driver itself said, and its status.
pub(crate) fn failed(output: &Output, why: &str) -> ExitCode {
    output.error(why);
    ExitCode::FAILURE
}

/// The plan `planning` makes on this machine, of the caller's variables,
/// and the repository's root.
fn planned(planning: impl FnOnce(&Machine, Inputs) -> Plan) -> Result<(Plan, PathBuf), Error> {
    let here = std::env::current_dir().map_err(Error::Unplaced)?;
    let root = crate::repository::root(&here)?;
    let machine = machine::measured(&Told::from_environment())?;
    Ok((planning(&machine, Inputs::from_environment()), root))
}

/// A run of the pipeline, `plan` in the repository at `root` -- the commit
/// hook's where `hook`: its status.
fn pipeline(
    plan: &Plan,
    root: &Path,
    hook: bool,
    output: &Output,
    interrupted: &Arc<AtomicI32>,
) -> Result<ExitCode, Error> {
    // Stage 1's bound, read before any job where a whole commit tier is
    // held to it: never a run found unweighable at its end.
    let bound = if plan.whole && plan.tier == Tier::Commit {
        Some(stage_one(root)?)
    } else {
        None
    };
    // Every tool the planned jobs need, before any job: never a missing
    // tool found halfway through a run.
    let listed = tools::read_file(&root.join(tools::LIST))?;
    let missing = tools::missing(
        &listed,
        &plan.jobs.iter().map(|job| job.stage).collect::<Vec<_>>(),
    );
    if !missing.is_empty() {
        output.error(&tools::said_missing(&missing));
        return Ok(ExitCode::FAILURE);
    }
    // The snapshots the planned stages judge against, refreshed first in
    // the release tier (decision 0200, Q3), then found as they are.
    let places = snapshot::Places::from_environment();
    if plan.tier == Tier::Release
        && let Err(error) = refreshed(plan, root, &places, output)
    {
        output.error(&format!(
            "the release tier refreshes its snapshots first: {}",
            atomos_error::said(&error)
        ));
        return Ok(ExitCode::FAILURE);
    }
    let snapshots = Snapshots::found(&places, jiff::Timestamp::now());
    let history = Places::from_environment().directory(&plan.machine.key)?;
    history::made(&history)?;
    // Each job's deadline, drawn as it starts from its stage's runs here in
    // the run's tier (decision 0144, point 4, and decision 0200).
    let stages = history::read_file(&history.join(STAGES))?;
    let work = deadline::Work::asked(plan.tier, |name| std::env::var(name).ok());
    let deadline_of =
        |job: &plan::Job| deadline::of_job(job.stage, kept_word(plan.kept), &stages, &work);
    let directory = run_directory(root)?;
    if plan.whole {
        swept(root, output);
        // A signal noted in the sweep stopped it at once; it ends the run.
        if let Some(signal) = atomos_syscall_process::process::noted_signal() {
            return Err(Error::Interrupted(signal.as_raw()));
        }
    }
    std::fs::create_dir_all(&directory).map_err(unmade(&directory))?;
    // Let go of when it is dropped, however the run ends: the lock is the
    // driver's own, and the kernel lets it go with the driver.
    let holder = held(root)?;
    let mut environment = vec![
        (inputs::TIER.to_owned(), plan.tier.word().to_owned()),
        (inputs::KEPT.to_owned(), kept_word(plan.kept).to_owned()),
        (
            "ATOMOS_CI_HISTORY".to_owned(),
            history.display().to_string(),
        ),
        (
            inputs::STRICT.to_owned(),
            if plan.strict { "1" } else { "0" }.to_owned(),
        ),
        ("DBUS_SYSTEM_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("DBUS_SESSION_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("JOURNAL_STREAM".to_owned(), NO_JOURNAL_STREAM.to_owned()),
    ];
    environment.extend(placing(&directory));
    // The driver's own program, which a stage asks to judge its times; a
    // stage told none refuses to run, as it does outside the driver.
    let driver = found(std::env::current_exe())?;
    environment.push((inputs::DRIVER.to_owned(), driver.display().to_string()));
    if !hook {
        environment.extend(revision(root)?);
    }
    let opening = opened(root, plan, &mut environment)?;
    environment.extend(snapshots.environment());
    // What the run leaves out by ci/obsolete.tsv (CONTRIBUTING §9).
    let named = std::env::var(crate::repository::BASE).ok();
    let left = crate::obsolete::for_run(root, plan, named.as_deref())?;
    environment.extend(crate::obsolete::environment(&left));
    let jobserver = jobserver::Client::new(plan.machine.cores).map_err(Error::Jobserver)?;
    let began = std::time::Instant::now();
    let ran = run::execute(
        plan,
        &Setting {
            root,
            driver: &driver,
            directory: &directory,
            environment: &environment,
            jobserver: &jobserver,
            output,
            interrupted,
            keep_going: plan.keep_going,
            deadline: &deadline_of,
            opening: opening.as_ref(),
        },
    )
    .map_err(Error::Run)?;
    drop(holder);
    crate::obsolete::written(&directory, plan, &left).map_err(Error::Run)?;
    let took = began.elapsed();
    let commit = short_commit(root);
    // Each stage judged by its runs before this one, then kept.
    let timed = times::timed(plan, &ran.done, &stages);
    let said = times::said(plan, &timed, &ran.done, took, bound.as_ref());
    times::kept(plan, &ran.done, &timed, &history, &commit, (took, &said))?;
    let signal = interrupted.load(Ordering::SeqCst);
    Ok(summarised(
        plan,
        (&ran.done, &ran.unread),
        output,
        (&said, signal, took),
        (&directory, &left),
    ))
}

/// A file or directory of the repository at `path` that could not be
/// read, as the error a run says.
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unread {
        path: path.to_owned(),
        source,
    }
}

/// The error of `path`, which could not be made.
fn unmade(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unmade {
        path: path.to_owned(),
        source,
    }
}

/// The name of a run's directory: when it started, and the driver's ID.
fn run_name() -> String {
    let seconds = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    format!("{seconds}-{}", std::process::id())
}

/// The commit `HEAD` names, short, as the history keeps it: `-` where
/// there is none yet.
fn short_commit(root: &Path) -> String {
    Program::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(root)
        .output(Duration::from_secs(60))
        .ok()
        .filter(|said| said.exit.success())
        .map_or_else(
            || "-".to_owned(),
            |said| String::from_utf8_lossy(&said.output).trim().to_owned(),
        )
}

/// The build directories swept, as every whole run starts
/// ([`crate::sweep::swept`]): what the sweep says, a note each.
fn swept(root: &Path, output: &Output) {
    for line in crate::sweep::swept(root) {
        output.note(&line);
    }
}

/// The build directories held for the run: the run lock held shared while
/// the driver lives ([`crate::sweep::hold`]); a run that cannot hold it
/// does not start, since a sweep could then take away the programs it runs.
fn held(root: &Path) -> Result<atomos_syscall_process::locked::Locked, Error> {
    crate::sweep::hold(root, crate::sweep::HOLD_WAIT, || {
        atomos_syscall_process::process::noted_signal()
            .map(atomos_syscall_process::process::Signal::as_raw)
    })
    .map_err(|unheld| match unheld {
        crate::sweep::Unheld::Interrupted(signal) => Error::Interrupted(signal),
        other => Error::Unheld(other),
    })
}

/// What the run of `plan` at `root` opens its events with where it runs a
/// part, which the verdict over the parts reads: the part, the revision
/// `environment` states, the index Git names and whether the working tree
/// is it, the tier and the jobs; the part told the jobs in `environment`.
/// None where it runs no part.
fn opened(
    root: &Path,
    plan: &Plan,
    environment: &mut Vec<(String, String)>,
) -> Result<Option<crate::partition::Opening>, Error> {
    // Set in every run, empty where it runs no part, so that a variable
    // left in the caller's environment never runs a whole stage as a part.
    let Some(part) = plan.part else {
        environment.push(("ATOMOS_CI_PART".to_owned(), String::new()));
        return Ok(None);
    };
    environment.push(("ATOMOS_CI_PART".to_owned(), part.to_string()));
    let (index, staged) = crate::partition::index_of(root)?;
    Ok(Some(crate::partition::Opening {
        part: part.index(),
        of: part.count(),
        revision: environment
            .iter()
            .find(|(name, _)| name == "ATOMOS_COMMIT")
            .map(|(_, value)| value.clone())
            .ok_or_else(|| Error::Unstated {
                why: "ci/revision.py stated no ATOMOS_COMMIT, which a part's evidence names"
                    .to_owned(),
            })?,
        index,
        staged,
        tier: plan.tier.word().to_owned(),
        strict: plan.strict,
        jobs: plan.jobs.iter().map(plan::Job::id).collect(),
    }))
}

/// The revision the run builds (decision 0068): `ci/revision.py` computes
/// it with Git itself, and every cargo the run starts compiles it in.
fn revision(root: &Path) -> Result<Vec<(String, String)>, Error> {
    let said = Program::new("python3")
        .with_the_caller_s_variables()
        .arg("-I")
        .arg(root.join("ci/revision.py"))
        .arg(root)
        .current_dir(root)
        .output(Duration::from_secs(300))?;
    let text = String::from_utf8_lossy(&said.output);
    let pairs: Vec<(String, String)> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    if !said.exit.success() || pairs.len() != 2 {
        return Err(Error::Unstated {
            why: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(pairs)
}

/// The run's summary said -- each job's time on the clock and what it
/// spent of the processor, the run's own time, `took` ([`times::own`]),
/// and what the run's times say ([`times::said`]) -- and its status: of the
/// jobs' outcomes `done`, and the places `unread` the run could not read for
/// the cases property tests kept, each of which fails it (§5d rule 51).
fn summarised(
    plan: &Plan,
    (done, unread): (&[Done], &[String]),
    output: &Output,
    (times, signal, took): (&times::Said, i32, Duration),
    (directory, left): (&Path, &[atomos_conformance::obsolete::Left]),
) -> ExitCode {
    let (summary, skipped, quarantined) = summary_of(plan, done, left);
    output.summary(&summary);
    output.note(&times::own(took, done));
    for note in &times.notes {
        output.note(note);
    }
    if signal != 0 {
        output.error(&format!(
            "the run was ended by signal {signal}; every job's group was ended with it"
        ));
        return ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX));
    }
    let failed = failures_of(plan, done, directory);
    for why in &failed {
        output.error(why);
    }
    if !failed.is_empty() {
        return ExitCode::FAILURE;
    }
    if !unread.is_empty() {
        output.error(&format!(
            "the run could not read every case its property tests kept, said above with why; \
             a case found there may be named nowhere (\u{a7}5d rule 51): {}",
            unread.join("; ")
        ));
        return ExitCode::FAILURE;
    }
    ended(plan, done, output, times, (&skipped, &quarantined))
}

/// The summary of the run of `plan` that came to `done`: a row each job,
/// then a section of the checks that did not run and one of the tests in
/// quarantine that failed sometimes, each beside its stage -- and those two
/// lists, which the run's exit reads -- and the tests `left` out by the
/// owner's decision, for days, which change no job's outcome.
fn summary_of(
    plan: &Plan,
    done: &[Done],
    left: &[atomos_conformance::obsolete::Left],
) -> (Summary, Vec<String>, Vec<String>) {
    let mut summary = Summary::new(if plan.whole {
        format!("The {} tier", plan.tier.word())
    } else {
        "The stages named".to_owned()
    });
    for (job, done) in plan.jobs.iter().zip(done) {
        let time = done
            .ran
            .map_or_else(String::new, |(_, took)| atomos_output::duration(took));
        let processor = done.processor.map_or_else(String::new, |spent| {
            format!("{} of the processor", atomos_output::duration(spent))
        });
        summary.row([job.id(), how(&done.outcome), time, processor]);
    }
    let skipped = said_of(plan, done, |outcome| match outcome {
        Outcome::Skipped(reasons) => Some(reasons),
        _ => None,
    });
    listed(
        &mut summary,
        format!("{} check(s) did not run", skipped.len()),
        &skipped,
    );
    // Out by the owner's decision, for days: no job's outcome changed.
    crate::obsolete::summarise(&mut summary, plan, left);
    let quarantined = said_of(plan, done, |outcome| match outcome {
        Outcome::Quarantined(tests) => Some(tests),
        _ => None,
    });
    listed(
        &mut summary,
        format!(
            "{} test(s) in quarantine failed sometimes (decision 0259 \u{a7}9)",
            quarantined.len()
        ),
        &quarantined,
    );
    (summary, skipped, quarantined)
}

/// What the run says of each job of `plan` that failed in `done`, every
/// one of them -- a run that kept going may have several -- with where its
/// log is and how to run it alone.
fn failures_of(plan: &Plan, done: &[Done], directory: &Path) -> Vec<String> {
    plan.jobs
        .iter()
        .zip(done)
        .filter_map(|(job, done)| {
            done.outcome.failure().map(|why| {
                format!(
                    "the pipeline failed at {}: {why}; its log is above, and in {}; rerun it alone \
                     with: cargo xtask {} {}",
                    job.id(),
                    directory.display(),
                    plan.tier.verb(),
                    job.stage
                )
            })
        })
        .collect()
}

/// How a run that neither a signal nor a failure ended exits, as its
/// `times` judge it, `skipped` and `quarantined` as its summary said them.
fn ended(
    plan: &Plan,
    done: &[Done],
    output: &Output,
    times: &times::Said,
    (skipped, quarantined): (&[String], &[String]),
) -> ExitCode {
    // No signal and no failure, and still a job that did not run to its
    // end: no pass, whatever stopped it.
    let unfinished: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .filter(|(_, done)| matches!(done.outcome, Outcome::Cancelled | Outcome::NotRun))
        .map(|(job, done)| format!("{} {}", job.id(), done.outcome.word()))
        .collect();
    if !unfinished.is_empty() {
        output.error(&format!(
            "the run did not run every job to its end: {}",
            unfinished.join(", ")
        ));
        return ExitCode::FAILURE;
    }
    if !times.failures.is_empty() {
        // Every job passed, and the processor time a stage spent is none of
        // its own, or stage 1's is above its bound (decision 0279 section
        // 4): the clock's judges nothing.
        for failure in &times.failures {
            output.error(&format!("the run's time fails it: {failure}"));
        }
        return ExitCode::FAILURE;
    }
    if plan.strict && !(skipped.is_empty() && quarantined.is_empty()) {
        // A strict run fails where a check did not run, or a test in
        // quarantine failed, whichever job let it pass (CONTRIBUTING.md 10).
        output.error(&format!(
            "the run is strict, and {} check(s) did not run and {} test(s) in quarantine failed",
            skipped.len(),
            quarantined.len()
        ));
        return ExitCode::FAILURE;
    }
    if !quarantined.is_empty() {
        output.note(&format!(
            "every job passed but for {} test(s) in quarantine, which failed sometimes: the run \
             exits 2, never 0 (decision 0259 \u{a7}9)",
            quarantined.len()
        ));
        return ExitCode::from(2);
    }
    if skipped.is_empty() {
        output.note("every job ran and passed");
        ExitCode::SUCCESS
    } else {
        output.note("every job that ran passed, but the run is not complete: rerun with --strict to treat a skip as a failure");
        ExitCode::from(2)
    }
}

/// How a job came out, as its row of the summary says it.
fn how(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Skipped(reasons) => format!("passed, {} skipped", reasons.len()),
        Outcome::Quarantined(tests) => {
            format!("failed sometimes, {} test(s) in quarantine", tests.len())
        }
        other => other
            .failure()
            .map_or_else(|| other.word().to_owned(), |why| format!("failed: {why}")),
    }
}

/// What each job of `plan` said of itself, as `picked` takes it from its
/// outcome, each line beside its stage.
fn said_of(
    plan: &Plan,
    done: &[Done],
    picked: impl Fn(&Outcome) -> Option<&Vec<String>>,
) -> Vec<String> {
    plan.jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| {
            picked(&done.outcome)
                .into_iter()
                .flatten()
                .map(move |said| format!("{}: {said}", job.stage))
        })
        .collect()
}

/// A section of `summary` headed `heading`, a row each of `lines`, where
/// there are lines.
fn listed(summary: &mut Summary, heading: String, lines: &[String]) {
    if !lines.is_empty() {
        summary.section(heading);
        for line in lines {
            summary.row([line.as_str()]);
        }
    }
}

/// Where a run in the directory `directory` keeps what it makes, as its
/// stages are told: the run's directory, which a gate brings home -- a
/// window test keeps the pictures of a failed comparison in it, by this
/// name (`atomos_desktop_testkit::picture::RUN`, CONTRIBUTING §5d rule 32)
/// -- and that of its QEMU tests' records, which the test harness writes
/// into (`run::RECORDS_VARIABLE`).
fn placing(directory: &Path) -> [(String, String); 2] {
    [
        (inputs::RUN.to_owned(), directory.display().to_string()),
        (
            crate::run::RECORDS_VARIABLE.to_owned(),
            directory.join(crate::run::RECORDS).display().to_string(),
        ),
    ]
}

/// The record a test of a run keeps: its own timeline, in the directory of
/// the run's records named after the test (atomos-testkit's evidence).
pub(crate) const RECORDED: &str = "timeline.json";

/// `cargo xtask __job <stage>/<name> [<argument>...]`: the driver's own
/// work of the job a run's plan names so ([`crate::plan::own`]), handed what
/// its stage was handed, in the repository the working directory is in,
/// what it did written to standard output -- the job as the run starts it,
/// a program of its own, so that it can be ended and what it spends of the
/// processor is its own ([`crate::run`]). What the run is -- its tier,
/// whether it is strict, its directory -- is the run's environment's
/// ([`Within`]). A signal that asks it to end ends what it runs, and it
/// ends with 128 and the signal's number; 0 where it passed, 2 where it
/// passed and skipped what it wrote to `ATOMOS_CI_SKIPS`, 1 otherwise; a
/// job of none is a usage error.
fn job(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let id = operand::<String>(invocation, 0)?;
    let handed = operands::<String>(invocation, 1)?;
    Ok(the_job(invocation, &id, &handed))
}

/// `__job`'s work, its words read: the job `id` of the driver's own, run
/// with the words `handed` it.
fn the_job(invocation: &Invocation, id: &str, handed: &[String]) -> ExitCode {
    let output = output(invocation);
    let Some(work) = plan::own(id, handed) else {
        output.error(&format!(
            "{}: {id} names no job of the driver's own",
            path_of(invocation)
        ));
        return ExitCode::from(USAGE);
    };
    // Noted, so that a wait for a program it runs ends at once and ends
    // that program's group, which the run's signal to this one's does not
    // reach (crate::process::Waited::Interrupted).
    let noted = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON)
        .map_err(Error::Unnoted);
    let ready = noted
        .and_then(|()| Within::of(|name| std::env::var_os(name)))
        .and_then(|within| own_work().map(|(root, log)| (within, root, log)));
    match ready {
        Ok((within, root, log)) => {
            let skips = std::env::var_os("ATOMOS_CI_SKIPS").map(PathBuf::from);
            outcome_said(&output, &ran(&work, &root, log, &within), skips.as_deref())
        }
        Err(error) => failed(&output, &atomos_error::said(&error)),
    }
}

/// What a job of the driver's own is told of the run it is a job of, by
/// the run's environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Within {
    /// The tier the run behaves as (`ATOMOS_CI_TIER`).
    pub tier: Tier,
    /// Whether a skip is a failure (`ATOMOS_CI_STRICT`, `1`).
    pub strict: bool,
    /// The run's directory (`ATOMOS_CI_RUN`).
    pub run: PathBuf,
    /// The base the run was given to compare with, where it was given one
    /// ([`crate::repository::BASE`]): the caller's, which every job
    /// inherits; none for the repository's own ([`crate::repository::base`]).
    pub base: Option<String>,
}

impl Within {
    /// The run `variable` says, as the run's environment names it.
    ///
    /// # Errors
    ///
    /// [`Error::Unrun`]: a variable the run sets is not set, or its tier is
    /// no tier.
    pub fn of(variable: impl Fn(&str) -> Option<OsString>) -> Result<Self, Error> {
        let set = |name: &'static str| {
            variable(name)
                .map(|value| value.to_string_lossy().into_owned())
                .ok_or(Error::Unrun(name))
        };
        Ok(Self {
            tier: set("ATOMOS_CI_TIER")?
                .parse()
                .map_err(|_| Error::Unrun("ATOMOS_CI_TIER"))?,
            strict: set("ATOMOS_CI_STRICT")? == "1",
            run: PathBuf::from(set("ATOMOS_CI_RUN")?),
            base: variable(crate::repository::BASE).map(|base| base.to_string_lossy().into_owned()),
        })
    }
}

/// `work` done in the repository at `root`, what it did written to `log`,
/// as a job of the run `within` says: how it came out. Work that is no
/// job of the driver's own fails, naming itself.
fn ran(work: &plan::Work, root: &Path, log: std::fs::File, within: &Within) -> Outcome {
    use plan::Work;
    // A program it runs ends on a signal this program noted, never on a
    // flag: nothing sets one here.
    let unset = || Arc::new(std::sync::atomic::AtomicBool::new(false));
    let snapshots = || {
        Snapshots::found(
            &snapshot::Places::from_environment(),
            jiff::Timestamp::now(),
        )
    };
    let base = within.base.as_deref();
    match work {
        Work::Rules(set) => crate::rules::run(root, log, *set, within.tier, within.strict, base),
        Work::Commits { arguments } => crate::commits::run(root, log, arguments, base),
        Work::Secrets => crate::secrets::run(
            root,
            &within.run.join("secrets-digests"),
            log,
            within.tier,
            base,
        ),
        Work::Style => crate::style::run(root, log, unset()),
        Work::Replay => crate::replay::run(
            &crate::replay::Setting {
                root: root.to_owned(),
                environment: Vec::new(),
                jobserver: None,
                stop: unset(),
            },
            log,
            crate::replay::BOUNDS,
        ),
        Work::Deps(job) => crate::deps::run(
            *job,
            root,
            &Program::new(crate::deps::CARGO).until(unset()),
            log,
            &snapshots().advisories,
        ),
        // The generator writes into a path of the run's own, removed after.
        Work::Binding => crate::binding::job(root, &within.run.join("binding"), log),
        Work::Cryptography => crate::cryptography::run(root, log, &unset()),
        // The pin against the snapshot found as the run finds it.
        Work::Toolchain => {
            crate::toolchain::run(root, log, &snapshots().toolchain, crate::toolchain::today())
        }
        // Cargo, asked for each workspace's targets, within its bound.
        Work::Suites => crate::suites::run(root, log),
        // The sources in the cache the run's environment names, the test
        // built with the jobserver it handed on.
        Work::PasswordLists => crate::password_lists::run(
            &crate::replay::Setting {
                root: root.to_owned(),
                environment: Vec::new(),
                jobserver: None,
                stop: unset(),
            },
            log,
        ),
        // The list judged against the base the run was given, or Git's.
        Work::Obsolete => crate::obsolete::run(root, log, base),
        // The flakes stage's rounds, in the scope the run started it in.
        Work::Flakes => crate::flakes::run(root, log, within),
        // The absolute budgets, on the machine the stage waits to be quiet.
        Work::Budgets => crate::budgets::run(root, log),
        other => Outcome::Failed(format!("{other:?} is no job of the driver's own")),
    }
}

/// The driver's own program as the kernel `found` it, or the error that
/// names it: a job of the driver's own never started as nothing.
fn found(found: Result<PathBuf, std::io::Error>) -> Result<PathBuf, Error> {
    found.map_err(Error::Unfound)
}

/// Stage 1's bound as the index of the repository at `root` writes it.
///
/// # Errors
///
/// The index could not be read, holds no bound, or one out of its form.
pub fn stage_one(root: &Path) -> Result<times::Bound, Error> {
    let tree = crate::repository::index(root, &[times::STAGE_ONE])?;
    let (_, bytes) = tree
        .under(&[times::STAGE_ONE])
        .next()
        .ok_or(Error::Unwritten)?;
    Ok(times::Bound::read(&String::from_utf8_lossy(bytes))?)
}

/// The repository the working directory is in, and the job's log: this
/// program's standard output, which the run made the job's log.
#[expect(
    clippy::disallowed_methods,
    reason = "a job's own stream: its standard output is the log file the run made the job's, \
              never a person's terminal (crate::run)"
)]
fn own_work() -> Result<(PathBuf, std::fs::File), Error> {
    use std::os::fd::AsFd as _;
    let here = std::env::current_dir().map_err(Error::Unplaced)?;
    let root = crate::repository::root(&here)?;
    let log = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map_err(Error::Unlogged)?;
    Ok((root, std::fs::File::from(log)))
}

/// The directory of a new run of the repository at `root`, under its
/// build directory's `ci/`, the runs before it pruned to leave room for it
/// and the QEMU records of a week ago with them.
///
/// # Errors
///
/// [`Error::Unpruned`]: a run before could not be removed.
fn run_directory(root: &Path) -> Result<PathBuf, Error> {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from);
    let runs = target.join("ci");
    let records_before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_sub(run::RECORDS_KEPT_FOR)
        .as_secs();
    run::pruned(&runs, run::KEPT_RUNS - 1, records_before).map_err(|source| Error::Unpruned {
        path: runs.clone(),
        source,
    })?;
    Ok(runs.join(run_name()))
}

/// The snapshots `plan`'s stages judge against refreshed, given the
/// checkout at `root`, whose adopted crates and pinned release the
/// advisories' refresh records; what each refresh said noted.
///
/// # Errors
///
/// Why a snapshot could not be refreshed.
fn refreshed(
    plan: &plan::Plan,
    root: &Path,
    places: &snapshot::Places,
    output: &Output,
) -> Result<(), snapshot::Error> {
    for kind in snapshot::Kind::ALL {
        if plan.jobs.iter().any(|job| job.stage == kind.judged_by()) {
            let given = snapshot::adopted::Given::Checkout(root.to_path_buf());
            let said = snapshot::refresh(kind, places.of(kind).as_deref(), &given)?;
            for line in &said {
                output.note(line);
            }
        }
    }
    Ok(())
}

/// The status of a job of the driver's own that came out as `outcome`,
/// its failure said: 0 where it passed, 2 where it passed and skipped what
/// it writes to `skips` -- a line each, as a stage of the shell script
/// writes them -- 128 and the signal's number where a signal ended it, 1
/// otherwise.
fn outcome_said(output: &Output, outcome: &Outcome, skips: Option<&Path>) -> ExitCode {
    match outcome {
        Outcome::Passed => ExitCode::SUCCESS,
        Outcome::Skipped(reasons) => {
            let written = skips.map_or(Err(None), |skips| {
                std::fs::write(
                    skips,
                    reasons.iter().fold(String::new(), |mut lines, reason| {
                        lines.push_str(reason);
                        lines.push('\n');
                        lines
                    }),
                )
                .map_err(Some)
            });
            match written {
                Ok(()) => ExitCode::from(2),
                Err(error) => failed(
                    output,
                    &format!(
                        "what it skipped could not be said in ATOMOS_CI_SKIPS{}: {}",
                        error.map_or_else(String::new, |error| format!(
                            " ({})",
                            atomos_error::said(&error)
                        )),
                        reasons.join("; ")
                    ),
                ),
            }
        }
        Outcome::Cancelled => {
            let signal = atomos_syscall_process::process::noted_signal()
                .map_or(0, atomos_syscall_process::process::Signal::as_raw);
            ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
        }
        other => failed(
            output,
            &other.failure().unwrap_or_else(|| other.word().to_owned()),
        ),
    }
}

/// `cargo xtask __gating [--ignored [--module <module>]] <ignored>`: the
/// names of the tests a stage runs, a line each, from a test program's
/// `--list --format terse` on standard input and its `--list --ignored
/// --format terse` in the file `ignored` -- those not ignored, or with
/// `--ignored` the ignored alone, and with `--module` those of the module
/// alone, a module of none refused (the measurements stage's, §5d rule 33).
fn gating(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let module = optional::<String>(invocation, &grammar::MODULE)?;
    let ignored = operand::<PathBuf>(invocation, 0)?;
    Ok(gated(invocation, module.as_deref(), &ignored))
}

/// `__gating`'s work, its words read: the tests of the module `module`,
/// where named, with those ignored in the file `ignored`.
fn gated(invocation: &Invocation, module: Option<&str>, ignored: &Path) -> ExitCode {
    use crate::listing::Asked;
    let output = output(invocation);
    let asked = if invocation.flag(&grammar::IGNORED) {
        Asked::Ignored
    } else {
        Asked::Gating
    };
    let ignored = match std::fs::read_to_string(ignored) {
        Ok(ignored) => ignored,
        Err(error) => {
            return failed(
                &output,
                &format!(
                    "the ignored tests could not be read from {}: {}",
                    ignored.display(),
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let mut listed = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut listed) {
        return failed(
            &output,
            &format!(
                "the program's tests could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let tests = crate::listing::asked(asked, &listed, &ignored).and_then(|tests| match module {
        Some(module) => crate::listing::in_module(tests, module),
        None => Ok(tests),
    });
    match tests {
        Ok(tests) => {
            // A line each, none where no test runs.
            let names = tests.iter().fold(String::new(), |mut names, test| {
                names.push_str(test);
                names.push('\n');
                names
            });
            atomos_output::answer(&names);
            ExitCode::SUCCESS
        }
        Err(error) => failed(&output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask __suites <suite> [<crate>...]`: the targets of the suite,
/// of the crates named or of every crate, as the stages of the shell script
/// read them.
fn listed_suite(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let suite = operand::<crate::suites::Suite>(invocation, 0)?;
    let crates = operands::<String>(invocation, 1)?;
    Ok(suites(invocation, Some((suite, &crates))))
}

/// `cargo xtask suite list`: every test of the workspace, a line each --
/// its crate, what it is, its name, its gates, its suite and the stages that
/// run it; with `asked`, the targets of the suite of the crates named, or
/// of every crate, as the stages of the shell script read them
/// ([`crate::suites::Inventory::listed`]). A test in no suite fails both,
/// each said: a stage runs every target of its suite or none, never fewer
/// than the tree has.
fn suites(invocation: &Invocation, asked: Option<(crate::suites::Suite, &[String])>) -> ExitCode {
    let output = output(invocation);
    let root = match std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| crate::repository::root(&here).map_err(Error::from))
    {
        Ok(root) => root,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    // The tree the next commit would be, as the contract stage reads it.
    let crates = match crate::repository::index(&root, &["crates"]) {
        Ok(crates) => crates,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    let inventory = match crate::suites::asked(&root, &Program::cargo(), &crates) {
        Ok(inventory) => inventory,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if !inventory.findings.is_empty() {
        for finding in &inventory.findings {
            output.error(finding);
        }
        return failed(
            &output,
            "a test is in no suite: the stages run none of a suite rather than fewer than the \
             tree has",
        );
    }
    let lines = match asked {
        None => inventory.table(),
        Some((suite, crates)) => inventory.listed(suite, crates),
    };
    atomos_output::answer(&lines.iter().fold(String::new(), |mut said, line| {
        said.push_str(line);
        said.push('\n');
        said
    }));
    ExitCode::SUCCESS
}

/// `cargo xtask __conservation <run> <lcov> <tools>`: what it found, a line
/// each, or why it could not evaluate the run.
fn conservation(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = output(invocation);
    let run = operand::<PathBuf>(invocation, 0)?;
    let out = operand::<PathBuf>(invocation, 1)?;
    let tools = operand::<PathBuf>(invocation, 2)?;
    let tools = crate::conservation::Tools::in_directory(&tools);
    // Its one stop, set by its own first failure; the coverage job's end
    // reaches it as a signal, noted, which ends each tool it runs too.
    let stop = Arc::new(AtomicBool::new(false));
    let apart = crate::conservation::noted()
        .and_then(|()| crate::conservation::apart(&run, &out, &tools, &stop));
    Ok(match apart {
        Ok(apart) => {
            atomos_output::answer(&apart.said());
            ExitCode::SUCCESS
        }
        Err(error) => failed(&output, &atomos_error::said(&error)),
    })
}

/// `cargo xtask __shares <shares> <run>`: how many records it read, or why
/// it could not.
fn shares(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = output(invocation);
    let shares = operand::<PathBuf>(invocation, 0)?;
    let run = operand::<PathBuf>(invocation, 1)?;
    Ok(
        match crate::shares::read(&shares, &run, Path::new(crate::shares::DEBUGFS)) {
            Ok(read) => {
                atomos_output::answer(&format!("{read} record(s) read off the machines' shares\n"));
                ExitCode::SUCCESS
            }
            Err(error) => failed(&output, &atomos_error::said(&error)),
        },
    )
}

#[cfg(test)]
mod tests;
