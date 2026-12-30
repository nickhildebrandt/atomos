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
//!   the release tier; `test <stage>...` the stages named, in no tier;
//!   `test --after-landing` the tier after landing, run on `develop` after
//!   each move ([`crate::after_landing`]). `-n`
//!   says the plan and runs nothing; `--bound` says, in seconds, the most
//!   the run may take by its jobs' own deadlines, for the gate that bounds
//!   it from outside, and runs nothing. Each exits by the table of
//!   [`grammar::PROGRAM`]: 0 where everything ran and passed, 2 where every
//!   job ran and every failure was classified ([`CLASSIFIED`]), 4 where
//!   something was skipped ([`INCOMPLETE`]), 1 where a job failed, 3 for a
//!   usage error (decision 0424); `test --record <run> --only <test>` runs a
//!   test of a run's record again as its stage ran it
//!   ([`crate::verdict::rerun`]); `test --first` gives a change's first
//!   answer, in a minute or a few where stage 2 takes most of an hour: the
//!   crates it affects checked, then their tests run the nearest to the
//!   change first, ending at the first red with the command that repeats it
//!   ([`crate::first_answer`]);
//! - `cargo xtask doctor` and `setup` -- the host's tools, from
//!   `ci/tools.tsv`, checked or set up, of the stages named or of every stage
//!   ([`crate::tools`]); a check fails for the drivers only where `--for`
//!   names no stage, since no stage merges in the checkout, and names what
//!   fails it in its last lines;
//! - `cargo xtask format [FILE]...` -- the mechanical form written into the
//!   working tree, in the files the change touches or under the paths
//!   named, and the tables the repository generates ([`crate::fix`]);
//! - `validate <thing>` judges, `build <thing>` writes what is generated
//!   from the tree, each thing a noun beneath the verb (the standard's
//!   holding verbs, [`standard`]): `build generated`, `build golden`,
//!   `build features`, `build derived`, `build coverage-gaps` and the rest
//!   of [`grammar::BUILD`], `validate times`, `validate schedule`,
//!   `validate fold`, `validate sysroot` ([`crate::sysroot`]) and the rest
//!   of [`grammar::VALIDATE`];
//! - the nouns of the repository's other things, each with its verbs and
//!   each a module's: `stage` and `suite`, `history` and `deadline`
//!   ([`crate::judging`]), `run` ([`crate::partition`]), `fold`
//!   ([`crate::fold`]), `component` ([`crate::adopted`]), `schedule`
//!   ([`crate::schedule`]), `release` ([`crate::release`]), `campaign`
//!   ([`crate::continuous`]), `trace`, `animation`, `latency` and `frame`
//!   ([`crate::frametrace`]), `machine` and `trend` ([`crate::hardware`]),
//!   `scenario` and `budget` ([`crate::bench`]), `layout`
//!   ([`crate::restructure`]), `landing` ([`crate::landing`]), `base` and
//!   `evidence`;
//! - `manual`, `site`, `oracle`, `protocol`, `corpus`, `compliance`,
//!   `sysroot`, `intrusion-rules` and `rust-release`, and `build`'s and
//!   `validate`'s things of the manual --
//!   handed to `atomos-manual-build`, which links the product the driver
//!   does not, and reads the same words by the same tree ([`manual`]);
//! - the commands no person types, each named `__` and hidden: a job of the
//!   driver's own as a run starts it (`__job`), the mutation job's step
//!   (`__mutation run`, [`crate::continuous`]), the tier after landing's
//!   runner and its bisect (`__after-landing`, `__bisect`,
//!   [`crate::after_landing`]), the commit tier's selection (`__affected`,
//!   [`crate::affected`]), and the steps the shell
//!   script's stages, cargo and the CI's machines ask of the driver.

mod claims;
mod readiness;

pub mod grammar;
pub mod manual;
pub mod standard;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use atomos_arguments::{Asked as Read, Environment, FromArgument, Invocation, Unreadable};
use atomos_output::{Output, Summary};
use atomos_syscall_process::machine::Told;

use crate::base;
use crate::budgets::quiet;
use crate::commits::Messages;
use crate::deadline;
use crate::history::{self, Places};
use crate::inputs::{self, Inputs};
use crate::machine::{self, Machine};
use crate::model::{Stage, Tier, kept_word};
use crate::oracle_tools;
use crate::plan::{self, Asked, Plan};
use crate::process::{self, Program};
use crate::run::{self, Done, Outcome, Setting};
use crate::snapshot::{self, Snapshots};
use crate::times::{self, STAGES};
use crate::tools;
use readiness::{Readiness, environment_of, handed_the_run, ready};

/// A usage error's status: the tree's ([`grammar::USAGE`]).
pub const USAGE: u8 = grammar::USAGE.status;

/// The command line `arguments` -- the program's name first, as the kernel
/// hands it -- read by the tree and run through the process's one display,
/// made here once its words are read (CONTRIBUTING §6b): what the process
/// exits with.
pub fn main(arguments: Vec<OsString>) -> ExitCode {
    let words: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let read = atomos_arguments::read(
        &grammar::PROGRAM,
        &words,
        &Environment::of_process(&grammar::PROGRAM),
    );
    let verbose = matches!(&read, Ok(Read::Run(invocation)) if invocation.flag(&grammar::VERBOSE));
    answered(read, &words, &Output::new(verbose))
}

/// The command line `arguments` -- the program's name first -- read by the
/// tree and run, showing what it does through `output`: a test's display
/// that keeps ([`Output::kept`]), so that nothing the command says reaches
/// the test program's own streams. What the process would exit with.
pub fn dispatch(arguments: Vec<OsString>, output: &Output) -> ExitCode {
    let words: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let read = atomos_arguments::read(
        &grammar::PROGRAM,
        &words,
        &Environment::of_process(&grammar::PROGRAM),
    );
    answered(read, &words, output)
}

/// What the reader found in `words`, answered through `output`: a command
/// run, the help asked written from the tree, the version, or the refusal.
fn answered(
    read: Result<Read, atomos_arguments::Error>,
    words: &[OsString],
    output: &Output,
) -> ExitCode {
    match read {
        Ok(Read::Run(invocation)) => run_command(&invocation, words, output),
        Ok(Read::Help(path)) => {
            output.answer(&atomos_arguments::help(&grammar::PROGRAM, &path));
            ExitCode::SUCCESS
        }
        Ok(Read::Version) => versioned(output),
        Err(error) => refused(&error, output),
    }
}

/// The answer to `--version`, said through `output`: the one line every
/// program of atomos's says ([`atomos_version::Identity`], decision 0068),
/// named as the tree is, and success. `atomos-manual-build` answers so too,
/// as it reads the same tree.
pub fn versioned(output: &Output) -> ExitCode {
    output.answer(&format!(
        "{}\n",
        atomos_version::Identity::of(grammar::NAME)
    ));
    ExitCode::SUCCESS
}

/// A command line the tree refuses, said through `output` as GNU's programs
/// say it -- the refusal, then the pointer to the help of the command
/// reached: the usage status. A former spelling is refused as any unknown
/// word: before 1.0 nothing is read or warned of as former (decision 0082).
/// `atomos-manual-build` says its own refusals so, as it reads the same
/// tree.
pub fn refused(error: &atomos_arguments::Error, output: &Output) -> ExitCode {
    output.relayed(error.report(OsStr::new(grammar::NAME)));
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

/// The commands whose answer `--json` writes as one document of the one
/// envelope (CLI-041); every other fails before it starts -- the command
/// line is right, the answer it asks is not there yet (M3.19), so the
/// status is the failure's, not the usage error's.
static ANSWERS_JSON: &[&atomos_arguments::Command] = &[&grammar::STAGE_LIST, &grammar::DOCTOR];

/// The command `invocation` names, run through `output`; `words` its whole
/// command line, which a run of the pipeline hands its reaper.
fn run_command(invocation: &Invocation, words: &[OsString], output: &Output) -> ExitCode {
    let command = invocation.command();
    if invocation.flag(&grammar::JSON)
        && !ANSWERS_JSON
            .iter()
            .any(|answering| std::ptr::eq(*answering, command))
    {
        output.error(&format!(
            "{} answers no JSON document yet: run it without --json (CLI-041; its answer joins \
             the envelope with the findings model, roadmap M3.19)",
            path_of(invocation)
        ));
        return ExitCode::from(grammar::FAILED.status);
    }
    dispatched(invocation, words, output).unwrap_or_else(|error| misread(output, &error))
}

/// The command `invocation` names, run -- or the misreading of its words
/// that stopped it, which [`run_command`] says, the one place for every
/// command.
fn dispatched(
    invocation: &Invocation,
    words: &[OsString],
    output: &Output,
) -> Result<ExitCode, Misread> {
    let path: Vec<&str> = invocation
        .path
        .iter()
        .skip(1)
        .map(|command| command.name)
        .collect();
    match runner(&path) {
        Some(run) => run(invocation, words, output),
        None => Ok(failed(
            output,
            &format!(
                "{} is declared, and nothing runs it: a fault of cargo xtask",
                path_of(invocation)
            ),
        )),
    }
}

/// What runs a command: its words read by the tree, the whole command line
/// (which a run of the pipeline hands its reaper), the display.
type Runner = fn(&Invocation, &[OsString], &Output) -> Result<ExitCode, Misread>;

/// What runs the command `path` names, its words after the program's name:
/// none for a path of no command. Every command of the tree that runs has
/// its runner: the test `every_command_of_the_tree_has_its_runner` walks
/// the tree and names any that has none.
fn runner(path: &[&str]) -> Option<Runner> {
    own_runner(path).or_else(|| module_runner(path))
}

/// What runs a command of the driver's own: the pipeline's verbs, the
/// host's tools, and the steps the stages ask of the driver.
fn own_runner(path: &[&str]) -> Option<Runner> {
    let run: Runner = match path {
        ["validate"] => {
            |invocation, words, output| tiered(invocation, Some(Tier::Commit), words, output)
        }
        ["test"] => |invocation, words, output| {
            // The tier after landing, develop's record's, where it is
            // asked (crate::after_landing); else the feature tier, where
            // no stage is named.
            let tier = if invocation.flag(&grammar::AFTER_LANDING) {
                Some(Tier::AfterLanding)
            } else {
                invocation.operands.is_empty().then_some(Tier::Feature)
            };
            tiered(invocation, tier, words, output)
        },
        ["publish"] => {
            |invocation, words, output| tiered(invocation, Some(Tier::Release), words, output)
        }
        ["doctor"] => |invocation, _, output| setup(invocation, true, output),
        ["setup"] => {
            |invocation, _, output| setup(invocation, invocation.flag(&grammar::DRY_RUN), output)
        }
        ["format"] => |invocation, _, output| {
            Ok(crate::fix::main(
                &operands::<String>(invocation, 0)?,
                output,
            ))
        },
        ["build", "coverage-gaps"] => {
            |invocation, words, output| Ok(gaps_written(invocation, words, output))
        }
        ["stage", "list"] => |invocation, _, output| Ok(stages(invocation, output)),
        ["suite", "list"] => |_, _, output| Ok(suites(None, output)),
        ["base", "show"] => |invocation, _, output| crate::base::run(invocation, output),
        ["evidence", "create"] => |invocation, _, output| evidence(invocation, output),
        ["__suites"] => |invocation, _, output| listed_suite(invocation, output),
        ["__job"] => |invocation, _, output| job(invocation, output),
        ["__gating"] => |invocation, _, output| gating(invocation, output),
        ["__conservation"] => |invocation, _, output| conservation(invocation, output),
        ["__shares"] => |invocation, _, output| shares(invocation, output),
        ["__claims", "counted"] => |invocation, _, output| claims::run(invocation, output),
        ["__coverage"] => |invocation, _, output| crate::coverage::run(invocation, output),
        ["__acceptance"] => |invocation, _, output| crate::admission::started(invocation, output),
        ["__affected"] => |invocation, _, output| crate::affected::run(invocation, output),
        ["__after-landing", "run" | "bisect" | "overdue"] => {
            |invocation, _, output| crate::after_landing::commanded(invocation, output)
        }
        ["__bisect"] => |invocation, _, output| crate::after_landing::bisected(invocation, output),
        ["__machine-tests"] => {
            |invocation, _, output| crate::machine_tests::run(invocation, output)
        }
        _ => return None,
    };
    Some(run)
}

/// What runs a command of a module of the driver's, or of
/// atomos-manual-build's, to which the driver hands it.
fn module_runner(path: &[&str]) -> Option<Runner> {
    let run: Runner = match path {
        ["validate", "times"]
        | ["history", "verify" | "show" | "add"]
        | ["deadline", "verify"]
        | ["__deadlines"] => |invocation, _, output| crate::judging::run(invocation, output),
        ["build", "part-times"] | ["run", "verify"] | ["__parts", "select" | "ran"] => {
            |invocation, _, output| crate::partition::run(invocation, output)
        }
        ["__verdict"] => |invocation, _, output| crate::verdict::program::run(invocation, output),
        ["__recipes", "warm" | "held"] => {
            |invocation, _, output| crate::recipes::run(invocation, output)
        }
        ["__corpus", "list" | "lay"] => {
            |invocation, _, output| crate::pdf_corpus::run(invocation, output)
        }
        [
            "__programs",
            "record" | "targets" | "stale" | "again" | "run" | "enter" | "bond",
        ] => |invocation, _, output| crate::programs::run(invocation, output),
        ["__control-groups", "scope" | "laid" | "enter"] => {
            |invocation, _, output| crate::control_groups::run(invocation, output)
        }
        ["__flakes", "enter"] => {
            |invocation, _, output| crate::flakes::enter::run(invocation, output)
        }
        ["component", "confirm"] => {
            |invocation, _, output| crate::schedule::confirmed(invocation, output)
        }
        ["component", "verify"] | ["__adopted", "lock" | "unjudged" | "advisories"] => {
            |invocation, _, output| crate::adopted::run(invocation, output)
        }
        ["validate", "sysroot"] => |_, _, output| {
            Ok(manual::ran(
                &crate::sysroot::checking(Path::new(".")),
                output,
            ))
        },
        ["landing", "verify"] => |invocation, _, output| crate::landing::run(invocation, output),
        ["validate", "fold"] | ["fold", "merge"] => {
            |invocation, _, output| crate::fold::run(invocation, output)
        }
        ["build" | "validate", "derived"] => {
            |invocation, _, output| crate::derive::run(invocation, output)
        }
        ["build" | "validate", "golden"] => {
            |invocation, _, output| crate::bless::run(invocation, output)
        }
        ["build" | "validate", "generated"] => {
            |invocation, _, output| crate::generate::run(invocation, output)
        }
        ["build", "binding"] => |invocation, _, output| crate::binding::run(invocation, output),
        ["build", "unicode"] => |invocation, _, output| crate::unicode::run(invocation, output),
        ["build" | "validate", "features"] => {
            |invocation, _, output| crate::features::run(invocation, output)
        }
        ["validate", "schedule"]
        | ["build", "units"]
        | ["schedule", "list" | "show" | "run" | "install"] => {
            |invocation, _, output| crate::schedule::run(invocation, output)
        }
        ["build", "release" | "programs"]
        | ["release", "verify"]
        | ["__release", "request" | "sign"] => {
            |invocation, _, output| crate::release::run(invocation, output)
        }
        ["campaign", "verify" | "prune"]
        | ["__continuous", "import" | "record"]
        | ["__mutation", "run" | "yield"] => {
            |invocation, _, output| crate::continuous::run(invocation, output)
        }
        ["trace", "create" | "add" | "write" | "verify"]
        | ["animation" | "latency" | "frame", "verify"] => {
            |invocation, _, output| crate::frametrace::run(invocation, output)
        }
        ["machine", "verify" | "restart" | "show"] | ["trend" | "compositor", "verify"] => {
            |invocation, _, output| crate::hardware::run(invocation, output)
        }
        ["build", "synthetic"] | ["scenario", "list" | "verify"] | ["budget", "verify"] => {
            |invocation, _, output| crate::bench::run(invocation, output)
        }
        ["build", "layout" | "branch"] | ["validate", "layout"] | ["layout", "show" | "why"] => {
            |invocation, _, output| crate::restructure::run(invocation, output)
        }
        // What links the product, handed to atomos-manual-build, which
        // reads the same words by the same tree (`manual`).
        [
            "build",
            "manual" | "desktop" | "site" | "oracles" | "corpus" | "seeds" | "sysroot",
        ]
        | ["validate", "manual" | "compliance"]
        | ["setup", "corpus"]
        | [
            "manual" | "site" | "oracle" | "protocol" | "corpus" | "compliance" | "sysroot"
            | "intrusion-rules",
            "update",
        ]
        | ["__sandbox"]
        | ["rust-release", "verify"]
        | ["__generate", "build" | "verify"] => {
            |_, words, output| Ok(manual::handed(words, output))
        }
        _ => return None,
    };
    Some(run)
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

/// A usage error of a run of the pipeline the tree cannot say: what its
/// flags and its stages say of each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// `--part` beside another stage than the effect stage, or none.
    #[error("--part runs a part of the effect stage, named alone: --part 1/2 effect")]
    Parted,
    /// `--message` or `--commits` without the commit stage named first.
    #[error(
        "--message and --commits are the commit stage's, named first: test --message <FILE> commit"
    )]
    Uncommitted,
    /// `--message` and `--commits` both.
    #[error("the commit stage checks a message or a range of commits, not both")]
    Both,
    /// `--record` beside a stage: a test run again is no run of stages.
    #[error(
        "--record runs one test of a run again, never a stage: test --record <RUN> --only <TEST>"
    )]
    Recorded,
    /// `--first` beside a stage: the first answer is no run of stages.
    #[error("--first answers the change's tests first, never a stage: test --first")]
    First,
    /// `--after-landing` beside a stage: the tier is run whole.
    #[error(
        "--after-landing runs the whole tier after landing, never a stage: test --after-landing"
    )]
    AfterLanding,
}

/// What a run of the pipeline asks, as `invocation` reads it: the `tier`
/// its verb runs -- none where `test` names its stages, which run as each
/// runs alone --, the stages named in the order named, the commit stage's
/// message or range where it is named first, a part of the effect stage.
///
/// # Errors
///
/// [`Misused`], what the flags and stages say of each other; [`Misread`],
/// a fault of the tree.
pub fn asked_of(
    invocation: &Invocation,
    tier: Option<Tier>,
) -> Result<Result<Asked, Misused>, Misread> {
    let stages: Vec<Stage> = if invocation.command().operands.is_empty() {
        Vec::new()
    } else {
        operands(invocation, 0)?
    };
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
    if tier == Some(Tier::AfterLanding) && !stages.is_empty() {
        return Ok(Err(Misused::AfterLanding));
    }
    Ok(Ok(Asked {
        strict: invocation.flag(&grammar::STRICT),
        // A run of the feature tier, stage 2, keeps going: its verdict is
        // every job's, a lane's run as a landing's (archreview-r48 R48-5);
        // and a run after a landing, whose record is every test's
        // (crate::after_landing).
        keep_going: invocation.flag(&grammar::KEEP_GOING)
            || matches!(tier, Some(Tier::Feature | Tier::AfterLanding)),
        tier,
        stages,
        messages,
        part,
    }))
}

/// `cargo xtask validate`, `test` and `publish`: the run of `tier`, or of
/// the stages named, or its plan said; or with `--record` a test of a run
/// run again. `words` is the whole command line, which a run hands its
/// reaper.
fn tiered(
    invocation: &Invocation,
    tier: Option<Tier>,
    words: &[OsString],
    output: &Output,
) -> Result<ExitCode, Misread> {
    process::fixed_mask();
    if invocation.flag(&grammar::FIRST) {
        if !invocation.operands.is_empty() {
            output.error(&format!(
                "{}: {}",
                path_of(invocation),
                atomos_error::said(&Misused::First)
            ));
            return Ok(ExitCode::from(USAGE));
        }
        return Ok(crate::first_answer::main(output));
    }
    if invocation.flag(&grammar::RECORD) {
        return Ok(match rerun_of(invocation)? {
            Ok(asked) => crate::verdict::rerun::run(&asked, output),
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
    process::fixed_descriptors();
    if invocation.flag(&grammar::BOUND) {
        return Ok(
            match planned(|machine, inputs| plan::plan(&asked, machine, inputs)).and_then(
                |(plan, root)| {
                    let history = Places::from_environment().directory(&plan.machine.key)?;
                    // A wait the run would not take -- none, or none it can
                    // read -- is no run again.
                    let again = quiet_within(std::env::var_os(inputs::QUIET_WITHIN))
                        .ok()
                        .filter(|wait| !wait.is_zero());
                    bound_of(&plan, &root, &history, again)
                },
            ) {
                Ok(bound) => {
                    output.answer(&format!("{}\n", bound.as_secs()));
                    ExitCode::SUCCESS
                }
                Err(error) => failed(output, &atomos_error::said(&error)),
            },
        );
    }
    if invocation.flag(&grammar::DRY_RUN) {
        return Ok(said_plan(output, |machine, inputs| {
            plan::plan(&asked, machine, inputs)
        }));
    }
    let hook = asked.stages == [Stage::Commit] && asked.messages != Messages::Block;
    Ok(run(
        words,
        output,
        |machine, inputs| plan::plan(&asked, machine, inputs),
        hook,
    ))
}

/// The most a run of `plan` in the repository at `root` may take by its
/// jobs' own deadlines, each drawn as the run would draw it from the
/// machine's history in `history` (decision 0144, point 4), which no run
/// of the driver outlasts: every job run to its deadline one after
/// another, a job of a stage that compiles nothing twice, as a stage slow
/// at its first run is run again at once (decision 0358); and where the
/// run is a whole commit tier that may run once more on a quiet machine
/// (`again`, the most it waits for one: [`quiet_within`], none where it
/// waits for none), that wait and the run again.
///
/// # Errors
///
/// The machine's history could not be read.
fn bound_of(
    plan: &Plan,
    root: &Path,
    history: &Path,
    again: Option<Duration>,
) -> Result<Duration, Error> {
    let stages = history::read_file(&history.join(STAGES))?.kept;
    let work = work_of(plan, root);
    let once = plan
        .jobs
        .iter()
        .map(|job| {
            let within = deadline::of_job(job.stage, kept_word(plan.kept), &stages, &work).within;
            if job.stage.compiles() {
                within
            } else {
                within.saturating_mul(2)
            }
        })
        .fold(Duration::ZERO, Duration::saturating_add);
    Ok(match again {
        Some(wait) if plan.whole && plan.tier == Tier::Commit => {
            once.saturating_mul(2).saturating_add(wait)
        }
        _ => once,
    })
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

/// `cargo xtask build coverage-gaps`: the coverage stage alone, in no
/// tier, writing the list of gaps it judges by ([`plan::gaps_written`]) --
/// run, or planned with `-n`.
fn gaps_written(invocation: &Invocation, words: &[OsString], output: &Output) -> ExitCode {
    process::fixed_mask();
    process::fixed_descriptors();
    let strict = invocation.flag(&grammar::STRICT);
    if invocation.flag(&grammar::DRY_RUN) {
        return said_plan(output, |machine, inputs| {
            plan::gaps_written(strict, machine, inputs)
        });
    }
    run(
        words,
        output,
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
fn stages(invocation: &Invocation, output: &Output) -> ExitCode {
    if !invocation.flag(&grammar::JSON) {
        output.answer(&plan::listed());
        return ExitCode::SUCCESS;
    }
    let staged: Vec<Staged> = Stage::ALL
        .into_iter()
        .map(|stage| Staged {
            stage: stage.word(),
            tiers: stage.tiers().iter().map(|tier| tier.word()).collect(),
        })
        .collect();
    json_answered(output, &staged, ExitCode::SUCCESS)
}

/// `result` answered as `--json` writes it, the command exiting with
/// `status`; or, where it does not serialise, said, and the command failed
/// rather than answering nothing as if it had answered.
fn json_answered<R: serde::Serialize>(output: &Output, result: &R, status: ExitCode) -> ExitCode {
    match atomos_output::envelope::written(result, &[]) {
        Ok(written) => {
            output.answer(&written);
            status
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask doctor`, and `setup` -- which with `-n` only looks, as
/// `doctor` does (`check`): the repository's merge drivers and the tools
/// of the stages `--for` names, or of every stage.
fn setup(invocation: &Invocation, check: bool, output: &Output) -> Result<ExitCode, Misread> {
    let named = optional::<tools::Scope>(invocation, &grammar::FOR)?.map(|scope| scope.0);
    Ok(set_up(invocation, check, named, output, &tools::Host::of))
}

/// `setup`'s work, its words read: the repository's merge drivers, then the
/// tools of the stages `named`, or of every stage, set up, or with `check`
/// looked at, on the host `look` finds, then the sysroot where a stage
/// compiles; with `--json`, the tools' state answered as one document.
/// `look` finds the host of a checkout: this machine, and the toolchain the
/// checkout pins.
fn set_up(
    invocation: &Invocation,
    check: bool,
    named: Option<Vec<Stage>>,
    output: &Output,
    look: &dyn Fn(&Path) -> tools::Host,
) -> ExitCode {
    let json = invocation.flag(&grammar::JSON);
    let here = std::env::current_dir().unwrap_or_default();
    let root = match crate::repository::root(&here) {
        Ok(root) => root,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let answered = if json {
        let stages = named.unwrap_or_else(|| Stage::ALL.to_vec());
        // 0 where nothing is lacking, 1 where something is.
        tools::state(&root, &stages, &|| look(&root))
            .map_err(Error::from)
            .map(|missing| {
                json_answered(
                    output,
                    &missing,
                    ExitCode::from(u8::from(!missing.is_empty())),
                )
            })
    } else {
        setup_reasons(&root, check, named, output, &|| look(&root)).map(|reasons| {
            for reason in &reasons {
                output.error(reason);
            }
            ExitCode::from(u8::from(!reasons.is_empty()))
        })
    };
    answered.unwrap_or_else(|error| failed(output, &atomos_error::said(&error)))
}

/// Why `setup` -- `check`, its check -- in the repository at `root`, of
/// the stages `named` or of every stage, on the host `look` finds, did not
/// set up all it was asked ([`whole`]): empty where it did.
///
/// # Errors
///
/// Git, the list, an installer or the sysroot's programs could not be
/// read or started.
fn setup_reasons(
    root: &Path,
    check: bool,
    named: Option<Vec<Stage>>,
    output: &Output,
    look: &dyn Fn() -> tools::Host,
) -> Result<Vec<String>, Error> {
    // The repository's merge drivers first: its own configuration,
    // which no clone carries over, and no host's tools.
    let drivers = drivers(root, check, output)?;
    let scoped = named.is_some();
    if let Some(unheld) = drivers_unheld(scoped, &drivers) {
        output.note(&unheld);
    }
    let stages = named.unwrap_or_else(|| Stage::ALL.to_vec());
    let installs = if check {
        tools::Installs::Nothing
    } else {
        tools::Installs::Everything
    };
    let left = tools::setup(root, installs, &stages, output, look)?;
    // What the list fails to declare no setup can install: said, and
    // the setup fails, so that the list is mended.
    let listed = tools::read_file(&root.join(tools::LIST))?;
    let undeclared = oracle_tools::undeclared_here(root, &listed, &stages)?;
    if !undeclared.is_empty() {
        output.note(&oracle_tools::noted(&undeclared));
    }
    // Then the sysroot, where a stage set up for compiles.
    let compiles = stages.iter().any(|stage| stage.compiles());
    whole(
        setup_failures(check, scoped, &drivers, &left, &undeclared),
        compiles,
        || laid(root, check, output),
    )
}

/// The status of a run in which every job ran to its end and every failure
/// was classified by its run -- each a test in quarantine (decision 0259
/// §9) -- and said: never 0, and the only status beside it a landing moves
/// develop on (decision 0424 point 4).
pub const CLASSIFIED: u8 = 2;

/// The status of a run in which every job that ran passed, or failed by
/// classified failures alone, but a check did not run: incomplete, no
/// proof of anything it left out, and never read as classified (decision
/// 0424 point 4: a skip has its own code).
pub const INCOMPLETE: u8 = 4;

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

/// The variables that keep every program a run starts from the machine's
/// services ([`NO_BUS`], [`NO_JOURNAL_STREAM`]): set in the environment of
/// every job of a run, and of the cargo a first answer records its test
/// programs with ([`crate::first_answer`]), which hands them on.
#[must_use]
pub fn kept_from_the_machine() -> [(String, String); 3] {
    [
        ("DBUS_SYSTEM_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("DBUS_SESSION_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("JOURNAL_STREAM".to_owned(), NO_JOURNAL_STREAM.to_owned()),
    ]
}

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
    /// The machine's packages, or the oracle groups held to them, could
    /// not be read.
    #[error(transparent)]
    OracleTools(#[from] oracle_tools::Error),
    /// The history could not be found or kept.
    #[error(transparent)]
    History(#[from] history::Error),
    /// The repository's merge drivers could not be read or written.
    #[error(transparent)]
    Fold(#[from] crate::fold::Error),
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
    /// The change `cargo xtask format` writes has no base to compare with.
    #[error("the change has no base to compare with")]
    Unbased(#[source] base::Baseless),
    /// rustfmt could not format a file the fix put in order.
    #[error("rustfmt could not format {path} as the fix put it in order: {why}")]
    Unformatted {
        /// The file.
        path: String,
        /// What rustfmt, or starting it, said.
        why: String,
    },
    /// A path named to the fix names nothing in the working tree.
    #[error("{path} names nothing in the working tree")]
    Unnamed {
        /// The path, as it was named.
        path: String,
    },
    /// A path named to the fix lies outside the repository.
    #[error("{path} lies outside the repository at {}", root.display())]
    Outside {
        /// The path, as it was named.
        path: String,
        /// The repository's root.
        root: PathBuf,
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
    /// The table of budgets, which holds stage 1's bound, is not in the
    /// index.
    #[error(
        "stage 1's bound, the row {} of {}, is not in the index",
        times::STAGE_ONE,
        atomos_conformance::budgets::LIST
    )]
    Unwritten,
    /// How much work a job of the driver's own did could not be said in
    /// the file its run hands it ([`crate::inputs::WORK`]).
    #[error("how much work it did, {count}, could not be said in {}", inputs::WORK)]
    Unsaid {
        /// The units of work it did.
        count: u64,
        /// Why.
        #[source]
        source: std::io::Error,
    },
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
            output.answer(&plan.said());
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
        return crate::reaper::reaped(arguments, output);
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

/// What a run did, its stages' times and what is said of the stages run
/// again.
type Retimed = (run::Ran, Vec<times::Timed>, Vec<String>);

/// Each stage of a run of `plan`, what it did `ran`, judged by the machine's
/// `history` of stages before it and kept in its history `directory`; one
/// that compiles nothing and was more than twice its level run again at
/// once, on the same tree, and judged again by the first run kept
/// (decision 0358) -- but where the run was interrupted.
fn timed_and_kept(
    plan: &Plan,
    ran: run::Ran,
    history: &[history::Row],
    setting: &Setting<'_>,
    (directory, tree): (&Path, &str),
) -> Result<Retimed, Error> {
    let timed = times::timed(plan, &ran.done, history, tree);
    let slow = times::again(&timed, &ran.done, tree);
    if slow.is_empty() || setting.interrupted.load(Ordering::SeqCst) != 0 {
        times::kept_stages(plan, &timed, directory, tree)?;
        return Ok((ran, timed, Vec::new()));
    }
    ran_again(plan, &slow, (ran, timed), setting, (directory, tree))
}

/// The stages `slow` of a run of `plan` -- what it did `ran`, its stages'
/// times `timed` -- run again at once, on the same tree, in a directory of
/// the run's own (`again`), each judged against the machine's history
/// `directory` with the first run's times kept in it, so that one slow
/// again is `slow-again` (decision 0358): the run's jobs and times with
/// theirs in place, the places either run could not read, and what is said
/// of both runs of each.
fn ran_again(
    plan: &Plan,
    slow: &[Stage],
    (ran, timed): (run::Ran, Vec<times::Timed>),
    setting: &Setting<'_>,
    (directory, tree): (&Path, &str),
) -> Result<Retimed, Error> {
    times::kept_stages(plan, &timed, directory, tree)?;
    let again = times::planned_again(plan, slow);
    let place = setting.directory.join("again");
    // Its events open with what it runs: the slow stages alone, no whole
    // run of the tier.
    let opening = crate::evidence::Opening::of(
        &again,
        &setting.opening.tree,
        setting.opening.revision.clone(),
    )
    .based(setting.opening.base.clone());
    let redone = run::execute(
        &again,
        &Setting {
            directory: &place,
            opening: &opening,
            // Held once, before the first run's first job: no line of the
            // run again's.
            sysroot: None,
            ..*setting
        },
    )
    .map_err(Error::Run)?;
    // Read after the first run's rows were kept, of the one form: what was
    // left behind was said as the run started.
    let stages = history::read_file(&directory.join(STAGES))?.kept;
    let retimed = times::timed(&again, &redone.done, &stages, tree);
    times::kept_stages(&again, &retimed, directory, tree)?;
    let said = times::said_again(&timed, &retimed);
    let unread = unread_by_either(ran.unread, redone.unread);
    let (done, timed) = times::merged(plan, (ran.done, timed), &again, (redone.done, retimed));
    Ok((run::Ran { done, unread }, timed, said))
}

/// The rows of the machine's stage history in the directory `history`
/// ([`STAGES`]), and what the run says once per program among the notes
/// on its times where the file was of an older form, left behind: that a
/// stage's level begins anew ([`history::begun_anew`]).
///
/// # Errors
///
/// The history is there and cannot be read.
fn stages_kept(history: &Path) -> Result<(Vec<history::Row>, Option<String>), Error> {
    let kept = history.join(STAGES);
    let read = history::read_file(&kept)?;
    let anew = read
        .left_behind
        .then(|| history::begun_anew(&[kept.as_path()]))
        .flatten();
    Ok((read.kept, anew))
}

/// The places a run and its second run could not read: the first's
/// `first`, then each of `again`'s it does not name, each once.
fn unread_by_either(mut first: Vec<String>, again: Vec<String>) -> Vec<String> {
    for place in again {
        if !first.contains(&place) {
            first.push(place);
        }
    }
    first
}

/// On a machine the continuous mutation job shares, the run's claim on
/// it, held for as long as the run runs, so that the job yields (docs/ci.md,
/// "Mutation"); a claim that cannot be written is said, and the run goes on
/// beside the job.
fn claimed(output: &Output) -> Option<crate::continuous::claims::Claim> {
    crate::continuous::claims::claimed_from_environment().unwrap_or_else(|error| {
        output.error(&format!(
            "the run's claim on the machine could not be written in {}: {}; the continuous \
             mutation job does not yield to it",
            std::env::var(crate::continuous::claims::CLAIMS).unwrap_or_default(),
            atomos_error::said(&error)
        ));
        None
    })
}

/// Each sanitizer's own target, checked in the repository at `root`, its
/// log `log`, where the change since the base the run was given (`base`)
/// touches what its build is made by ([`crate::sanitizers::checked`]).
fn sanitizer_targets_job(root: &Path, log: std::fs::File, base: Option<&str>) -> Outcome {
    crate::sanitizers::checked::run(
        root,
        log,
        base,
        &|sanitizer| crate::sanitizers::Setting::of(sanitizer, root, None),
        &crate::candidate::builds(
            root,
            std::env::var_os(crate::candidate::BUILD_BASE).as_deref(),
        )
        .join(crate::sanitizers::BUILD),
    )
}

/// The mutation job in the repository at `root`, its log `log`, within the
/// run `within`: cargo-mutants on the cores the allotment granted the job,
/// the gate's record, where the gate names one, its verdicts written with
/// the run's id -- the name of the run's directory; told no cores, it
/// fails, naming what it lacks.
fn mutation_job(
    root: &Path,
    log: std::fs::File,
    within: &Within,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Outcome {
    let Some(cores) = within.cores else {
        return Outcome::Failed(format!(
            "the mutation job runs on the cores its run granted it, which {} names",
            crate::inputs::JOB_CORES
        ));
    };
    let gate = within
        .record
        .as_deref()
        .map(|path| crate::mutation::recorded::Gate {
            path,
            run: within
                .run
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or("-"),
        });
    crate::mutation::stage(
        &crate::replay::Setting {
            root: root.to_owned(),
            build: root.join(crate::replay::BUILD),
            environment: Vec::new(),
            jobserver: None,
            stop,
        },
        log,
        within.tier,
        cores,
        (within.base.as_deref(), gate),
    )
}

/// The work the run of `plan` in the repository at `root` asks of its
/// stages, for their deadlines: what the caller's variables ask, and the
/// units the mutation stage judges where the plan holds it.
fn work_of(plan: &Plan, root: &Path) -> deadline::Work {
    let mut work = deadline::Work::asked(plan.tier, |name| std::env::var(name).ok());
    if plan.jobs.iter().any(|job| job.stage == Stage::Mutation) {
        let named = std::env::var(crate::base::VARIABLE).ok();
        work.units = crate::mutation::units_at_most(root, plan.tier, named.as_deref());
    }
    work
}

/// A run of the pipeline, `plan` in the repository at `root` -- the commit
/// hook's where `hook`: its status. A whole commit tier over stage 1's
/// bound on a loaded machine counts only once the driver ran it again on
/// the machine quiet ([`times::again_quiet`]): that run's status is the
/// one it exits with, the first's figure said beside its own.
fn pipeline(
    plan: &Plan,
    root: &Path,
    hook: bool,
    output: &Output,
    interrupted: &Arc<AtomicI32>,
) -> Result<ExitCode, Error> {
    // The machine claimed for every run of it, the one again on a quiet
    // machine among them, so that the continuous mutation job yields.
    let _claim = claimed(output);
    let first = once(plan, root, hook, output, interrupted, None)?;
    let proc = Path::new(quiet::PROC);
    repeated(
        first,
        || {
            let within = quiet_within(std::env::var_os(inputs::QUIET_WITHIN));
            quieted(output, interrupted, within, &mut || {
                quiet::measured(proc, quiet::WINDOW)
            })
        },
        |before| Ok(once(plan, root, hook, output, interrupted, Some(before))?.0),
    )
}

/// The status of a run, `first` with what its times said and the load it
/// ran under -- or, where that was a whole commit tier over stage 1's bound
/// on a loaded machine ([`times::again_quiet`]) and the machine came to be
/// quiet (`quiet`), the status of the run once more (`again`), handed what
/// the first said of its bound to say beside its own.
fn repeated(
    (status, said): (ExitCode, Option<Weighed>),
    quiet: impl FnOnce() -> bool,
    again: impl FnOnce(&str) -> Result<ExitCode, Error>,
) -> Result<ExitCode, Error> {
    let Some((said, under)) = said.filter(|(said, under)| times::again_quiet(said, *under)) else {
        return Ok(status);
    };
    if !quiet() {
        return Ok(status);
    }
    again(&times::said_before(&said, under))
}

/// What a run's times said, and the machine's load a core it ran under.
type Weighed = (times::Said, Option<history::Load>);

/// One run of the pipeline, as [`pipeline`] makes it; `before`, where it
/// is the run once more on a quiet machine, what the run before it said
/// of its bound: its status, and, where its jobs ran, what its times said
/// and the machine's load it ran under.
fn once(
    plan: &Plan,
    root: &Path,
    hook: bool,
    output: &Output,
    interrupted: &Arc<AtomicI32>,
    before: Option<&str>,
) -> Result<(ExitCode, Option<Weighed>), Error> {
    // Stage 1's bound, read before any job where a whole commit tier is
    // held to it: never a run found unweighable at its end.
    let bound = if plan.whole && plan.tier == Tier::Commit {
        Some(stage_one(root)?)
    } else {
        None
    };
    // The change's base, worked out once ([`based`]).
    let change = ChangeBase::asked(root);
    let Readiness::Ready(sysroot) = ready(plan, root, change.handed(), output)? else {
        return Ok((ExitCode::FAILURE, None));
    };
    // The snapshots the planned stages judge against, refreshed first in
    // the release tier (decision 0200, Q3), then found as they are.
    let places = snapshot::Places::from_environment();
    if !refreshed_first(plan, root, &places, output) {
        return Ok((ExitCode::FAILURE, None));
    }
    let snapshots = Snapshots::found(&places, jiff::Timestamp::now());
    let history = Places::from_environment().directory(&plan.machine.key)?;
    history::made(&history)?;
    // Each job's deadline, drawn as it starts from its stage's runs here in
    // the run's tier (decision 0144, point 4, and decision 0200).
    let (stages, anew) = stages_kept(&history)?;
    let work = work_of(plan, root);
    let deadline_of =
        |job: &plan::Job| deadline::of_job(job.stage, kept_word(plan.kept), &stages, &work);
    let directory = run_directory(root, output)?;
    if plan.whole {
        swept(root, output);
        // A signal noted in the sweep stopped it at once; it ends the run.
        if let Some(signal) = atomos_syscall_process::process::noted_signal() {
            return Err(Error::Interrupted(signal.as_raw()));
        }
    }
    std::fs::create_dir_all(&directory).map_err(unmade(&directory))?;
    // Said before any job, so that whatever reads the run takes its
    // directory by what it said, never by the runs' names' order.
    output.note(&if before.is_some() {
        format!("{}{}", run::SAID_AGAIN, directory.display())
    } else {
        run::said(&directory)
    });
    // Let go of when it is dropped, however the run ends: the lock is the
    // driver's own, and the kernel lets it go with the driver.
    let holder = held(root)?;
    let mut environment = environment_of(plan, &history, &directory);
    let driver = handed_the_run(&mut environment, output)?;
    // The tree the run gates, by its name, read before any job writes:
    // every time the run keeps is kept under it, the shell script's too,
    // so that two runs of one tree are known as such (decision 0358).
    let tree = tree_of(
        root,
        &atomos_directories::Directories::of_this_process(),
        output,
    );
    environment.push((inputs::TREE.to_owned(), tree.clone()));
    if !hook {
        environment.extend(revision(root)?);
    }
    // The change's base, said once and handed to the jobs that compare with
    // it, and what the run leaves out by ci/obsolete.tsv against it; the
    // run opens its events naming it (decision 0424 point 1).
    let (left, base) = based(root, plan, &change, output, &mut environment)?;
    let opening = opened(plan, &tree, &mut environment).based(base);
    environment.extend(snapshots.environment());
    // The index's files Cargo and the tools read, written out once for the
    // deps stage's jobs and kept until the run, and any stage it runs
    // again, has ended.
    // Said empty where none was written, so that no driver a job starts
    // reads the one its caller's run wrote.
    let exported = exported_once(root, plan, output);
    environment.push((
        inputs::EXPORTED.to_owned(),
        exported.as_ref().map_or_else(String::new, |exported| {
            exported.path().display().to_string()
        }),
    ));
    let jobserver = jobserver::Client::new(plan.machine.cores).map_err(Error::Jobserver)?;
    // The machine's load a core as the run starts, kept with its end's
    // beside a whole run's processor time, which rises with it.
    let (opened_under, began) = (times::load_now(), std::time::Instant::now());
    // The gate's record of the mutation stage's verdicts: read here, and
    // handed the mutation job alone (run::Setting::record).
    let record = std::env::var_os(crate::mutation::recorded::RECORD).map(PathBuf::from);
    let setting = Setting {
        root,
        driver: &driver,
        directory: &directory,
        environment: &environment,
        jobserver: &jobserver,
        output,
        interrupted,
        keep_going: plan.keep_going,
        deadline: &deadline_of,
        opening: &opening,
        record: record.as_deref(),
        sysroot: sysroot.as_ref(),
    };
    let ran = run::execute(plan, &setting).map_err(Error::Run)?;
    crate::obsolete::written(&directory, plan, &left).map_err(Error::Run)?;
    // Its end's read as its jobs ended, with its time: before a stage of
    // it is run again.
    let (took, ran_under) = (began.elapsed(), times::load_since(opened_under));
    let (ran, timed, again) = timed_and_kept(plan, ran, &stages, &setting, (&history, &tree))?;
    drop(holder);
    let mut said = times::said(plan, &timed, &ran.done, took, bound.as_ref());
    // The run before, over its bound on a loaded machine, said beside this
    // one's: a slowdown never hides behind a busy machine.
    said.notes.extend(before.map(str::to_owned));
    said.notes.extend(anew);
    said.notes.extend(again);
    said.notes
        .extend(sysroot.as_ref().map(crate::sysroot::Held::said));
    times::kept_whole(plan, &ran.done, &history, &tree, (took, &said, ran_under))?;
    let signal = interrupted.load(Ordering::SeqCst);
    let status = summarised(
        plan,
        (&ran.done, &ran.unread),
        output,
        (&said, signal, took),
        (&directory, &left),
    );
    // The run's events end with the status it exits with, which weighs
    // more than its jobs (decision 0424 point 1).
    crate::evidence::exited(&directory, status).map_err(Error::Run)?;
    Ok((ExitCode::from(status), Some((said, ran_under))))
}

/// How long the driver waits for a loaded machine to be quiet, to run a
/// whole commit tier over stage 1's bound again ([`times::again_quiet`]),
/// unless the caller says otherwise ([`inputs::QUIET_WITHIN`]): twenty
/// minutes, a run's six times over, long enough for the queue runs of a
/// build VM to move on.
const QUIET_WITHIN: Duration = Duration::from_mins(20);

/// The most of the processors' time, in thousandths, that may run anything
/// while a machine is quiet enough to run a whole commit tier once more:
/// below 60 %, over a window as the budgets stage measures it (the
/// coordinator's ruling 4 of 2026-12-30).
const AGAIN_MOST_BUSY: u64 = 599;

/// Why the driver waits for no quiet machine: the caller named the wait in
/// no whole number of minutes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{variable}={0} names no whole number of minutes to wait for a quiet machine",
    variable = inputs::QUIET_WITHIN
)]
struct Unwaitable(String);

/// How long the driver waits for a loaded machine to be quiet: the whole
/// minutes `named` ([`inputs::QUIET_WITHIN`]) says, [`QUIET_WITHIN`] where
/// it is not set.
///
/// # Errors
///
/// [`Unwaitable`], with what it says, where it names no whole number of
/// minutes.
fn quiet_within(named: Option<OsString>) -> Result<Duration, Unwaitable> {
    let Some(named) = named else {
        return Ok(QUIET_WITHIN);
    };
    named
        .to_str()
        .and_then(|minutes| minutes.trim().parse::<u64>().ok())
        .map(|minutes| Duration::from_secs(minutes.saturating_mul(60)))
        .ok_or_else(|| Unwaitable(named.to_string_lossy().into_owned()))
}

/// Whether the machine came to be quiet -- busy below 60 % of its
/// processors' time over a window ([`AGAIN_MOST_BUSY`]), measured by
/// `measure` as the budgets stage measures it ([`quiet::waited_below`]) --
/// within `within`, said to `output`; not where the run was interrupted,
/// the wait's minutes named none ([`quiet_within`]), or the machine's time
/// could not be read: no event says that a machine is quiet, and the
/// window is the measurement's own span.
fn quieted(
    output: &Output,
    interrupted: &Arc<AtomicI32>,
    within: Result<Duration, Unwaitable>,
    measure: &mut dyn FnMut() -> Result<quiet::Window, quiet::Error>,
) -> bool {
    if interrupted.load(Ordering::SeqCst) != 0 {
        return false;
    }
    let within = match within {
        Ok(within) => within,
        Err(unwaitable) => {
            output.error(&format!(
                "{}: this run's verdict stands",
                atomos_error::said(&unwaitable)
            ));
            return false;
        }
    };
    if within.is_zero() {
        output.error(&format!(
            "the commit tier spent more than its bound on a machine loaded above {} a core, \
             and the driver is to wait for no quiet machine ({}=0): this run's verdict stands",
            times::LOADED,
            inputs::QUIET_WITHIN
        ));
        return false;
    }
    output.note(&format!(
        "the commit tier spent more than its bound on a machine loaded above {} a core: \
         run once more as the machine is quiet, before it counts (decision 0279)",
        times::LOADED
    ));
    let mut measured = || {
        if interrupted.load(Ordering::SeqCst) == 0 {
            measure()
        } else {
            Err(quiet::Error::Ended)
        }
    };
    let until = std::time::Instant::now() + within;
    match quiet::waited_below(
        until,
        AGAIN_MOST_BUSY,
        &mut |said| output.note(said),
        &mut measured,
    ) {
        Ok(_) => true,
        Err(error) => {
            output.error(&format!(
                "{}: this run's verdict stands",
                atomos_error::said(&error)
            ));
            false
        }
    }
}

/// The change's base as the caller's `ATOMOS_AFFECTED_BASE` names it,
/// worked out once for the run: the sysroot is laid for what the bindings'
/// job reads against it ([`ready`]), and every job that compares is handed
/// it ([`based`]).
struct ChangeBase {
    /// The caller's name of it, where it gives one.
    named: Option<String>,
    /// What the name, or Git's history where there is none, resolved to
    /// ([`base::resolved`]).
    resolved: Result<base::Base, base::Baseless>,
}

impl ChangeBase {
    /// The change's base in the repository at `root`, as this process's
    /// environment names it.
    fn asked(root: &Path) -> Self {
        let named = std::env::var(base::VARIABLE).ok();
        let resolved = base::resolved(root, named.as_deref());
        Self { named, resolved }
    }

    /// The base a job that compares is handed: its commit, or the name
    /// where it resolved to none.
    fn handed(&self) -> Option<&str> {
        self.resolved
            .as_ref()
            .ok()
            .and_then(base::Base::commit)
            .or(self.named.as_deref())
    }
}

/// The change's base in the repository at `root` -- `change`, resolved once for
/// the run from the caller's `ATOMOS_AFFECTED_BASE` where it names one
/// ([`base::resolved`]) -- its commit, in full, which the run's events open
/// with (decision 0424 point 1), none where it names no commit. Where a job of
/// `plan` compares with it, it is said once, and its commit handed to the jobs
/// in `environment`, so that each compares with the one said, however develop
/// moves meanwhile; none where nothing is before, and none where there is no
/// base, which each job that compares fails on, saying it again. With it, what
/// the run leaves out by ci/obsolete.tsv (CONTRIBUTING §9), judged against the
/// same base and handed in `environment` too.
///
/// # Errors
///
/// The list of what is on its way out could not be judged.
fn based(
    root: &Path,
    plan: &Plan,
    change: &ChangeBase,
    output: &Output,
    environment: &mut Vec<(String, String)>,
) -> Result<(Vec<atomos_conformance::obsolete::Left>, Option<String>), Error> {
    let commit = change
        .resolved
        .as_ref()
        .ok()
        .and_then(base::Base::commit)
        .map(str::to_owned);
    let handed = if plan.jobs.iter().any(|job| job.compares(plan.tier)) {
        match &change.resolved {
            Ok(base) => output.note(&format!("the change's base: {base}")),
            Err(baseless) => output.error(&baseless.reported()),
        }
        commit.clone()
    } else {
        None
    };
    let left = crate::obsolete::for_run(root, plan, handed.as_deref().or(change.named.as_deref()))?;
    environment.extend(handed.map(|commit| (base::VARIABLE.to_owned(), commit)));
    environment.extend(crate::obsolete::environment(&left));
    Ok((left, commit))
}

/// A file or directory of the repository at `path` that could not be
/// read, as the error a run says.
pub(crate) fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unread {
        path: path.to_owned(),
        source,
    }
}

/// The error of `path`, which could not be made.
pub(crate) fn unmade(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unmade {
        path: path.to_owned(),
        source,
    }
}

/// The name of the tree the working directory at `root` holds, as the
/// history keeps it ([`crate::repository::tree_name`]), its objects written
/// in the cache directory `directories` names ([`crate::repository::scratch`]):
/// `-`, no tree's, where it could not be said -- and then said why, since
/// no run of it can be slow twice.
fn tree_of(root: &Path, directories: &atomos_directories::Directories, output: &Output) -> String {
    match crate::repository::working_tree(root, directories) {
        Ok(name) => name,
        Err(error) => {
            output.note(&format!(
                "the run's tree has no name, and its times are kept under none, which no \
                 later run shares (decision 0358): {}",
                atomos_error::said(&error)
            ));
            crate::history::UNSAID.to_owned()
        }
    }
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

/// The index's files Cargo and the tools read, written out of the
/// repository at `root` once for the jobs of `plan` that hand them to a
/// tool, the deps stage's ([`crate::deps::shared`]), where it runs any;
/// where they cannot be, each job writes its own, as it did before, and
/// the run says why to `output`.
fn exported_once(root: &Path, plan: &Plan, output: &Output) -> Option<crate::repository::Shared> {
    if !plan
        .jobs
        .iter()
        .any(|job| matches!(job.work, plan::Work::Deps(_)))
    {
        return None;
    }
    crate::deps::shared(root)
        .inspect_err(|error| {
            output.note(&format!(
                "the index's files are written out by each job of the deps stage that reads \
                 them, not once for the run: {}",
                atomos_error::said(error)
            ));
        })
        .ok()
}

/// What every run of `plan` opens its events with, which every verdict
/// over runs reads ([`crate::evidence`], decision 0424): the tree it gates
/// by its name, `tree`, its tier, whether it is the tier's whole run, its
/// part, the revision `environment` states, the machine it was planned for
/// and its jobs; its part told the jobs in `environment`, empty where it
/// runs none, so that a variable left in the caller's environment never
/// runs a whole stage as a part.
fn opened(
    plan: &Plan,
    tree: &str,
    environment: &mut Vec<(String, String)>,
) -> crate::evidence::Opening {
    environment.push((
        "ATOMOS_CI_PART".to_owned(),
        plan.part.map_or_default(|part| part.to_string()),
    ));
    let revision = environment
        .iter()
        .find(|(name, _)| name == "ATOMOS_COMMIT")
        .map(|(_, value)| value.clone());
    crate::evidence::Opening::of(plan, tree, revision)
}

/// The revision the run builds (decision 0068): `ci/revision.py` computes
/// it with Git itself, and every cargo the run starts compiles it in.
pub(crate) fn revision(root: &Path) -> Result<Vec<(String, String)>, Error> {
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
) -> u8 {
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
        return u8::try_from(128 + signal).unwrap_or(u8::MAX);
    }
    let failed = failures_of(plan, done, directory);
    for why in &failed {
        output.error(why);
    }
    if !failed.is_empty() {
        return 1;
    }
    if !unread.is_empty() {
        output.error(&format!(
            "the run could not read every case its property tests kept, said above with why; \
             a case found there may be named nowhere (\u{a7}5d rule 51): {}",
            unread.join("; ")
        ));
        return 1;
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
    let mut table = summary.table(["Job", "Outcome", "Time", "Processor"]);
    for (job, done) in plan.jobs.iter().zip(done) {
        let time = done
            .ran
            .map_or_else(String::new, |(_, took)| atomos_output::duration(took));
        let processor = done.processor.map_or_else(String::new, |spent| {
            format!("{} of the processor", atomos_output::duration(spent))
        });
        table.row([job.id(), how(&done.outcome), time, processor]);
    }
    let skipped = said_of(plan, done, |outcome| match outcome {
        Outcome::Skipped(reasons) | Outcome::Quarantined { skips: reasons, .. } => Some(reasons),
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
        Outcome::Quarantined { tests, .. } => Some(tests),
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
    let foreign: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| {
            done.foreign
                .iter()
                .map(move |said| format!("{}: {said}", job.stage))
        })
        .collect();
    listed(
        &mut summary,
        format!(
            "{} failed test(s) fail on the base too, of the same cause: the base's red, their jobs \
             failed all the same",
            foreign.len()
        ),
        &foreign,
    );
    // A program its job's run never started -- the run ended at a red, or
    // past a bound while it waited -- passed nothing: said by its stage.
    let not_started: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| {
            done.not_started
                .iter()
                .map(move |program| format!("{}: {program}", job.stage))
        })
        .collect();
    listed(
        &mut summary,
        format!(
            "{} test program(s) not started: none of their tests passed or failed",
            not_started.len()
        ),
        &not_started,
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
                    grammar::TEST.name,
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
) -> u8 {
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
        return 1;
    }
    if !times.failures.is_empty() {
        // Every job passed, and the processor time a stage spent is none of
        // its own, or stage 1's is above its bound (decision 0279 section
        // 4): the clock's judges nothing.
        for failure in &times.failures {
            output.error(&format!("the run's time fails it: {failure}"));
        }
        return 1;
    }
    if plan.strict && !(skipped.is_empty() && quarantined.is_empty()) {
        // A strict run fails where a check did not run, or a test in
        // quarantine failed, whichever job let it pass (CONTRIBUTING.md 10).
        output.error(&format!(
            "the run is strict, and {} check(s) did not run and {} test(s) in quarantine failed",
            skipped.len(),
            quarantined.len()
        ));
        return 1;
    }
    if !skipped.is_empty() {
        // A skip outranks a classified failure: what did not run proves
        // nothing, and 2 says every job ran (decision 0424 point 4).
        output.note(&format!(
            "every job that ran passed{}, but {} check(s) did not run: the run is not complete \
             and exits {INCOMPLETE}; rerun with --strict to treat a skip as a failure",
            if quarantined.is_empty() {
                String::new()
            } else {
                format!(" but for {} test(s) in quarantine", quarantined.len())
            },
            skipped.len()
        ));
        return INCOMPLETE;
    }
    if !quarantined.is_empty() {
        output.note(&format!(
            "every job ran and passed but for {} test(s) in quarantine, which failed sometimes: \
             each failure is classified, and the run exits {CLASSIFIED}, never 0 (decisions 0259 \
             \u{a7}9 and 0424)",
            quarantined.len()
        ));
        return CLASSIFIED;
    }
    output.note("every job ran and passed");
    0
}

/// How a job came out, as its row of the summary says it.
fn how(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Skipped(reasons) => format!("passed, {} skipped", reasons.len()),
        Outcome::Quarantined { tests, skips } if skips.is_empty() => {
            format!("failed sometimes, {} test(s) in quarantine", tests.len())
        }
        Outcome::Quarantined { tests, skips } => format!(
            "failed sometimes, {} test(s) in quarantine, {} skipped",
            tests.len(),
            skips.len()
        ),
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
            summary.line(line.as_str());
        }
    }
}

/// Where a run in the directory `directory` keeps what it makes, as its
/// stages are told: the run's directory, which a gate brings home -- a
/// window test keeps the pictures of a failed comparison in it, by this
/// name (`atomos_desktop_testkit::picture::RUN`, CONTRIBUTING §5d rule 32),
/// and the acceptance tests what their images entered (decision 0318),
/// by the name the tests read it by, `atomos_testkit::driver_run::VARIABLE`
/// -- and that of its QEMU tests' records, which the test harness writes
/// into (`run::RECORDS_VARIABLE`) -- and where its property tests keep
/// the cases they find, in the run's directory, never the checkout
/// (`inputs::KEPT_CASES`, archreview-r104 R104-4).
pub(crate) fn placing(directory: &Path) -> [(String, String); 3] {
    [
        (inputs::RUN.to_owned(), directory.display().to_string()),
        (
            crate::run::RECORDS_VARIABLE.to_owned(),
            directory.join(crate::run::RECORDS).display().to_string(),
        ),
        (
            inputs::KEPT_CASES.to_owned(),
            directory
                .join(crate::kept_cases::KEPT)
                .display()
                .to_string(),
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
fn job(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let id = operand::<String>(invocation, 0)?;
    let handed = operands::<String>(invocation, 1)?;
    Ok(the_job(invocation, &id, &handed, output))
}

/// `__job`'s work, its words read: the job `id` of the driver's own, run
/// with the words `handed` it.
fn the_job(invocation: &Invocation, id: &str, handed: &[String], output: &Output) -> ExitCode {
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
            let said_in = std::env::var_os(crate::inputs::WORK).map(PathBuf::from);
            let (outcome, did) = ran(&work, &root, log, &within);
            outcome_said(
                output,
                &outcome,
                skips.as_deref(),
                (did, said_in.as_deref()),
            )
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// How many units of work a job of the driver's own `did`, where its
/// stage counts them, said in the `file` its run hands it
/// ([`crate::inputs::WORK`]): a whole number and a line end, which the
/// run reads as the job ends ([`crate::run::Done::work`]). A job that
/// counts nothing, or that no run started, says nothing.
///
/// # Errors
///
/// Why the count could not be written: the job fails, as one whose skips
/// could not be said does.
fn work_said(did: Option<u64>, file: Option<&Path>) -> Result<(), Error> {
    match did.zip(file) {
        Some((count, file)) => std::fs::write(file, format!("{count}\n"))
            .map_err(|source| Error::Unsaid { count, source }),
        None => Ok(()),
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
    /// The directory the machine's history is kept in
    /// (`ATOMOS_CI_HISTORY`), which a run under a candidate of Rust keeps
    /// its own beside ([`crate::candidate`]).
    pub history: PathBuf,
    /// The driver's own program the run is a run of (`ATOMOS_CI_DRIVER`),
    /// which a run under a candidate of Rust runs again.
    pub driver: PathBuf,
    /// The base the run was given to compare with, where it was given one
    /// ([`crate::base::VARIABLE`]): the commit the driver resolved and
    /// handed, or where it handed none the caller's; none for the
    /// repository's own ([`crate::base::resolved`]).
    pub base: Option<String>,
    /// The cores the job's allotment granted it ([`crate::inputs::JOB_CORES`]), which the
    /// mutation job runs its copies on; none where it names no number.
    pub cores: Option<usize>,
    /// The gate's record of the mutation stage's verdicts, where the gate
    /// names one ([`crate::mutation::recorded::RECORD`]).
    pub record: Option<PathBuf>,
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
            run: PathBuf::from(set(inputs::RUN)?),
            history: PathBuf::from(set("ATOMOS_CI_HISTORY")?),
            driver: PathBuf::from(set(inputs::DRIVER)?),
            base: variable(crate::base::VARIABLE).map(|base| base.to_string_lossy().into_owned()),
            cores: variable(crate::inputs::JOB_CORES)
                .and_then(|cores| cores.to_str()?.parse().ok()),
            record: variable(crate::mutation::recorded::RECORD).map(PathBuf::from),
        })
    }
}

/// `work` done in the repository at `root`, what it did written to `log`,
/// as a job of the run `within` says: how it came out, and how many units
/// of work it did where its stage counts them
/// ([`crate::model::Stage::counted`]). Work that is no job of the driver's
/// own fails, naming itself.
fn ran(
    work: &plan::Work,
    root: &Path,
    log: std::fs::File,
    within: &Within,
) -> (Outcome, Option<u64>) {
    let base = within.base.as_deref();
    match work {
        plan::Work::Commits { arguments } => {
            let (outcome, judged) = crate::commits::run(root, log, arguments, base);
            (outcome, Some(judged))
        }
        plan::Work::Secrets => {
            let (outcome, read) = crate::secrets::run(root, log, within.tier, base);
            (outcome, Some(read))
        }
        other => (uncounted(other, root, log, within), None),
    }
}

/// `work` done as [`ran`] does it, where its stage counts no work.
fn uncounted(work: &plan::Work, root: &Path, log: std::fs::File, within: &Within) -> Outcome {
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
        Work::Rules(set) => crate::rules::run(root, log, *set, within.tier, base),
        Work::Style => crate::style::run(root, log, unset()),
        // rustfmt over the packages the change touched, in the commit tier.
        Work::Format => crate::format::run(root, log, within.tier == Tier::Commit),
        // Its builds below the candidate's home in a run under one, below
        // the checkout's root otherwise.
        Work::Replay => crate::replay::run(
            &crate::replay::Setting {
                root: root.to_owned(),
                build: crate::candidate::builds(
                    root,
                    std::env::var_os(crate::candidate::BUILD_BASE).as_deref(),
                )
                .join(crate::replay::BUILD),
                environment: Vec::new(),
                jobserver: None,
                stop: unset(),
            },
            log,
            crate::replay::BOUNDS,
        ),
        // ProVerif's models handed to it in a path of the run's own,
        // removed after.
        Work::Models => crate::protocol_models::run(root, &within.run.join("models"), log),
        Work::Deps(job) => crate::deps::run(
            *job,
            root,
            &crate::deps::cargo().until(unset()),
            log,
            &snapshots().advisories,
            // The commit tier's judges the crates the change touched.
            within.tier == Tier::Commit,
        ),
        // The documentation's jobs, handed the revision the run stated and
        // what it leaves out.
        Work::Docbuild(job) => crate::docbuild::run(
            *job,
            &crate::docbuild::Setting::of_run(root, within.strict, unset(), |name| {
                std::env::var(name).ok()
            }),
            log,
        ),
        // The generator writes into a path of the run's own, removed after.
        Work::Binding => crate::binding::job(root, &within.run.join("binding"), log, base),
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
                build: root.join(crate::replay::BUILD),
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
        // The tests of the change's crates, or of every crate.
        Work::Tests { affected } => crate::test_steps::run(
            root,
            if *affected {
                crate::model::Stage::Affected
            } else {
                crate::model::Stage::Mechanism
            },
            log,
            within,
        ),
        // The absolute budgets, on the machine the stage waits to be quiet,
        // their record kept in the run's history.
        Work::Budgets => crate::budgets::run(root, log, within),
        // The candidate the snapshot found as the run finds it records, and
        // the tier run under it by this program.
        Work::Candidate => crate::candidate::run(
            &crate::candidate::Setting::of_run(root.to_owned(), &snapshots(), within, unset()),
            log,
        ),
        // The results kept where the router's jobs keep theirs.
        Work::Sanitizer(sanitizer) => crate::sanitizers::run(
            *sanitizer,
            &crate::sanitizers::Setting::of(
                *sanitizer,
                root,
                std::env::var_os(crate::sanitizers::RESULTS_VARIABLE).map(PathBuf::from),
            ),
            log,
            crate::sanitizers::BOUNDS,
        ),
        Work::Mutation => mutation_job(root, log, within, unset()),
        Work::SanitizerTargets => sanitizer_targets_job(root, log, base),
        Work::Refusals => crate::refusals::job(root, log, &unset()),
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
    const PLACES: &[&str] = &[atomos_conformance::budgets::LIST];
    let tree = crate::repository::index(root, PLACES)?;
    let bytes = tree
        .file(atomos_conformance::budgets::LIST)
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

/// Cargo's target directory for the repository at `root`: where
/// `CARGO_TARGET_DIR` puts it, or its `target`.
pub(crate) fn target_directory(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from)
}

/// The directory of a new run of the repository at `root`, under its
/// build directory's `ci/` and named by when it starts, now
/// ([`run::Name`]) -- whole, from `/`, so that every reader of it, a job in
/// any directory among them, finds it -- the runs before it pruned to
/// leave room for it and the QEMU records of a week ago with them; what
/// is there and is no run's said on `output`, left to its owner.
///
/// # Errors
///
/// [`Error::Unplaced`]: the working directory, which a relative build
/// directory is beneath, could not be read; [`Error::Unpruned`]: a run
/// before could not be removed.
pub(crate) fn run_directory(root: &Path, output: &Output) -> Result<PathBuf, Error> {
    let runs = std::path::absolute(target_directory(root).join("ci")).map_err(Error::Unplaced)?;
    let name = run::Name::now();
    let records_before = name
        .seconds()
        .saturating_sub(run::RECORDS_KEPT_FOR.as_secs());
    let pruned = run::pruned(&runs, run::KEPT_RUNS - 1, records_before).map_err(|source| {
        Error::Unpruned {
            path: runs.clone(),
            source,
        }
    })?;
    if !pruned.unnamed.is_empty() {
        output.note(&unnamed_said(&runs, &pruned.unnamed));
    }
    Ok(runs.join(name.to_string()))
}

/// What a run says of the entries in its runs' directory `runs` that are
/// no run's, `unnamed`: each by its name, left to its owner to remove.
fn unnamed_said(runs: &Path, unnamed: &[PathBuf]) -> String {
    let names: Vec<String> = unnamed
        .iter()
        .filter_map(|entry| entry.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    let (count, each) = if names.len() == 1 {
        ("one entry".to_owned(), "it")
    } else {
        (format!("{} entries", names.len()), "each")
    };
    format!(
        "{} holds {count} named as no run is, which no run removes: remove {each} by its name: \
         {}",
        runs.display(),
        names.join(", ")
    )
}

/// Whether the snapshots at `places` may be found as they are: in the
/// release tier, once [`refreshed`] refreshed them, given the checkout at
/// `root` (decision 0200, Q3); why not said on `output`.
fn refreshed_first(plan: &Plan, root: &Path, places: &snapshot::Places, output: &Output) -> bool {
    if plan.tier != Tier::Release {
        return true;
    }
    match refreshed(plan, root, places, output) {
        Ok(()) => true,
        Err(error) => {
            output.error(&format!(
                "the release tier refreshes its snapshots first: {}",
                atomos_error::said(&error)
            ));
            false
        }
    }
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
            // Given the checkout, whose adopted crates and pinned release
            // the advisories' refresh records, and Rust's servers, whose
            // manifests the checkout's verifier believes.
            let given = snapshot::adopted::Given::Checkout(root.to_path_buf());
            let sources = snapshot::toolchain::Sources::rust(snapshot::toolchain::checkout(root));
            let said = snapshot::refresh(kind, places.of(kind).as_deref(), &given, &sources)?;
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
/// otherwise; and 1 too where it did its work and the work it `did` could
/// not be said in the file its run handed it ([`work_said`]) -- a job that
/// failed says its own failure, and its time is judged by nothing.
fn outcome_said(
    output: &Output,
    outcome: &Outcome,
    skips: Option<&Path>,
    (did, said_in): (Option<u64>, Option<&Path>),
) -> ExitCode {
    if outcome.succeeded()
        && let Err(error) = work_said(did, said_in)
    {
        return failed(output, &atomos_error::said(&error));
    }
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

/// `cargo xtask __gating [--ignored] <ignored>`: the
/// names of the tests a stage runs, a line each, from a test program's
/// `--list --format terse` on standard input and its `--list --ignored
/// --format terse` in the file `ignored` -- those not ignored, or with
/// `--ignored` the ignored alone; `__gating --measurements --package <package>
/// --test <target> <ignored>`, the measurements stage's of `package`'s
/// target `target`: the ignored of the module `real_world` and those the
/// list of [`crate::listing::NAMED`] names of it, a test named that the
/// program does not list as ignored refused by its name (CONTRIBUTING 5d
/// rule 33).
fn gating(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let request = if invocation.flag(&grammar::MEASURED) {
        crate::listing::Request::measured(
            &required::<String>(invocation, &crate::bless::PACKAGE)?,
            &required::<String>(invocation, &crate::bless::TEST)?,
        )
    } else {
        crate::listing::Request::listed(invocation.flag(&grammar::IGNORED))
    };
    let ignored = operand::<PathBuf>(invocation, 0)?;
    Ok(gated(&request, &ignored, output))
}

/// `__gating`'s work, its words read: the tests `request` asks for, with
/// those ignored in the file `ignored`.
fn gated(request: &crate::listing::Request, ignored: &Path, output: &Output) -> ExitCode {
    let ignored = match std::fs::read_to_string(ignored) {
        Ok(ignored) => ignored,
        Err(error) => {
            return failed(
                output,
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
            output,
            &format!(
                "the program's tests could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    match crate::listing::chosen(request, &listed, &ignored) {
        Ok(tests) => {
            // A line each, none where no test runs.
            let names = tests.iter().fold(String::new(), |mut names, test| {
                names.push_str(test);
                names.push('\n');
                names
            });
            output.answer(&names);
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask __suites <suite> [<crate>...]`: the targets of the suite,
/// of the crates named or of every crate, as the stages of the shell script
/// read them.
fn listed_suite(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let suite = operand::<crate::suites::Suite>(invocation, 0)?;
    let crates = operands::<String>(invocation, 1)?;
    Ok(suites(Some((suite, &crates)), output))
}

/// `cargo xtask suite list`: every test of the workspace, a line each --
/// its crate, what it is, its name, its gates, its suite and the stages that
/// run it; with `asked`, the targets of the suite of the crates named, or
/// of every crate, as the stages of the shell script read them
/// ([`crate::suites::Inventory::listed`]). A test in no suite fails both,
/// each said: a stage runs every target of its suite or none, never fewer
/// than the tree has.
fn suites(asked: Option<(crate::suites::Suite, &[String])>, output: &Output) -> ExitCode {
    let root = match std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| crate::repository::root(&here).map_err(Error::from))
    {
        Ok(root) => root,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    // The tree the next commit would be, as the contract stage reads it.
    let crates = match crate::repository::index(&root, &["crates"]) {
        Ok(crates) => crates,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let inventory = match crate::suites::asked(&root, &Program::cargo(), &crates) {
        Ok(inventory) => inventory,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    if !inventory.findings.is_empty() {
        for finding in &inventory.findings {
            output.error(finding);
        }
        return failed(
            output,
            "a test is in no suite: the stages run none of a suite rather than fewer than the \
             tree has",
        );
    }
    let lines = match asked {
        None => inventory.table(),
        Some((suite, crates)) => inventory.listed(suite, crates),
    };
    output.answer(&lines.iter().fold(String::new(), |mut said, line| {
        said.push_str(line);
        said.push('\n');
        said
    }));
    ExitCode::SUCCESS
}

/// `cargo xtask __conservation <run>`: what the settlement found, a line
/// each, or why it could not settle the run.
fn conservation(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let run = operand::<PathBuf>(invocation, 0)?;
    Ok(match crate::conservation::settle(&run) {
        Ok(settlement) => {
            output.answer(&settlement.said());
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    })
}

/// `cargo xtask evidence create --output <TO> <FILE>`: the file `FILE`
/// written to `TO` with every secret withheld ([`withheld_into`]); nothing
/// said where it was, why not where it was not.
fn evidence(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let from = operand::<PathBuf>(invocation, 0)?;
    let to = required::<PathBuf>(invocation, &grammar::OUTPUT)?;
    Ok(match withheld_into(&from, &to) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(output, &atomos_error::said(&error)),
    })
}

/// The file `from` written to `to` as the one redaction of evidence reads
/// it (`atomos_secret_patterns::withheld`): what the secrets scan finds
/// `<withheld>`. As a log it is judged by its text alone, wherever it lies.
///
/// # Errors
///
/// [`Error::Unread`] where `from` cannot be read, [`Error::Unmade`] where
/// `to` cannot be written, each naming its path.
fn withheld_into(from: &Path, to: &Path) -> Result<(), Error> {
    let bytes = std::fs::read(from).map_err(unread(from))?;
    std::fs::write(to, atomos_secret_patterns::withheld("output.log", &bytes)).map_err(unmade(to))
}

/// `cargo xtask __shares <shares> <run>`: how many records it read, or why
/// it could not.
fn shares(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let shares = operand::<PathBuf>(invocation, 0)?;
    let run = operand::<PathBuf>(invocation, 1)?;
    Ok(
        match crate::shares::read(&shares, &run, Path::new(crate::shares::DEBUGFS)) {
            Ok(read) => {
                output.answer(&format!("{read} record(s) read off the machines' shares\n"));
                ExitCode::SUCCESS
            }
            Err(error) => failed(output, &atomos_error::said(&error)),
        },
    )
}

/// Whether the sysroot of the workspace at `root` is its pins, where the
/// workspace has one: as [`crate::sysroot::checking`] finds it, or else --
/// unless `check`, which only looks -- once [`crate::sysroot::laying`] laid
/// it, said as [`crate::sysroot::laid`] says it: the setup's, at a
/// terminal, its laying in the driver's own group, so that the `Ctrl-C` of
/// the one who watches it reaches it too, and without a deadline. A run
/// holds the check and the laying within their deadlines, which a signal it
/// notes ends as well ([`crate::sysroot::held`]).
///
/// # Errors
///
/// [`Error::Program`]: cargo could not be started, or the check did not
/// answer in time.
fn laid(root: &Path, check: bool, output: &Output) -> Result<bool, Error> {
    if !crate::sysroot::declared(root) {
        return Ok(true);
    }
    Ok(crate::sysroot::laid(
        (
            &crate::sysroot::checking(root),
            &crate::sysroot::laying(root),
        ),
        check,
        output,
    )?)
}

/// Why `cargo xtask setup` did not set up all it was asked: `failed`, the
/// reasons of [`setup_failures`] -- the repository's merge drivers, the
/// host's tools, a list that declares every tool --, then the sysroot not
/// laid (`laid`), asked only where a stage set up `compiles` and nothing
/// else failed: a stage that compiles is refused without it, and stage
/// 1's, which compiles nothing, reads it only where a change moves a
/// binding generated from it, which the run lays it for before its first
/// job ([`Plan::reads_the_sysroot`]). Empty where the setup is whole.
///
/// # Errors
///
/// What laying the sysroot met.
fn whole(
    failed: Vec<String>,
    compiles: bool,
    laid: impl FnOnce() -> Result<bool, Error>,
) -> Result<Vec<String>, Error> {
    if !failed.is_empty() || !compiles || laid()? {
        return Ok(failed);
    }
    Ok(vec![
        "the sysroot a stage that compiles links against is not its pins: `cargo xtask build \
         sysroot` lays it"
            .to_owned(),
    ])
}

/// What a setup notes of the fold's merge drivers its repository's
/// configuration lacks, `drivers`, where it is `scoped` -- `--for` named
/// its stages -- and so holds the checkout to none of them: Git runs them
/// only where it merges in the checkout, at a fold, a merge, a pick or a
/// rebase, which no stage does. None where the setup holds the checkout to
/// them ([`setup_failures`]), or nothing is lacking.
#[must_use]
pub fn drivers_unheld(scoped: bool, drivers: &[String]) -> Option<String> {
    (scoped && !drivers.is_empty()).then(|| {
        format!(
            "this repository's configuration lacks the fold's merge drivers, needed only where \
             Git merges in this checkout -- a fold, a merge, a pick or a rebase -- which none of \
             the stages named does: {}; `cargo xtask setup` writes them",
            drivers.join("; ")
        )
    })
}

/// Why a setup -- `check`, its check -- fails, a closing line for each
/// reason, by name: the fold's merge drivers the repository's
/// configuration lacks, `drivers`, where the checkout is set up as a whole
/// (where it is `scoped`, `--for` naming its stages, only noted:
/// [`drivers_unheld`]); the installer that failed, and what a setup can
/// give that this machine lacks of the stages' at the end, `left`; and what
/// the list fails to declare of the oracle groups', `undeclared`. Empty
/// where nothing fails.
#[must_use]
pub fn setup_failures(
    check: bool,
    scoped: bool,
    drivers: &[String],
    left: &tools::Left,
    undeclared: &[oracle_tools::Undeclared],
) -> Vec<String> {
    let mut failed = Vec::new();
    if !drivers.is_empty() && !scoped {
        failed.push(format!(
            "this repository's configuration lacks the fold's merge drivers, which a checkout \
             set up without --for is held to, since Git runs them at every merge, pick and \
             rebase in it: {}; `cargo xtask setup` writes them",
            drivers.join("; ")
        ));
    }
    if let Some(installer) = &left.failed {
        failed.push(installer.clone());
    }
    if !left.lacking.is_empty() {
        failed.push(format!(
            "this machine lacks {} thing(s) of {} a setup can give: {}",
            left.lacking.len(),
            tools::LIST,
            tools::named(&left.lacking)
        ));
    }
    if !undeclared.is_empty() {
        failed.push(format!(
            "{} does not declare {} thing(s) the oracle groups run: {}",
            tools::LIST,
            undeclared.len(),
            undeclared
                .iter()
                .map(|one| one.need.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let ended = if check { "the check" } else { "the setup" };
    failed
        .into_iter()
        .map(|reason| format!("{ended} fails: {reason}"))
        .collect()
}

/// The fold's merge drivers in the configuration of the repository at
/// `root` (`crate::fold::driver`), written where one is lacking, each
/// written over said -- or, `check`, only looked at: what the
/// configuration lacks of them at the end, Git having written what it was
/// asked to, which the caller says ([`drivers_unheld`],
/// [`setup_failures`]).
///
/// # Errors
///
/// Git could not be asked, or refused to write.
pub fn drivers(
    root: &Path,
    check: bool,
    output: &Output,
) -> Result<Vec<String>, crate::fold::Error> {
    let lacking = crate::fold::driver::unconfigured(root)?;
    if lacking.is_empty() {
        output.note("this repository's configuration defines the fold's merge drivers");
        return Ok(lacking);
    }
    if check {
        return Ok(lacking);
    }
    crate::fold::driver::configure(root)?;
    output.note(&format!(
        "the fold's merge drivers written into this repository's configuration, where {}",
        lacking.join("; ")
    ));
    Ok(Vec::new())
}

#[cfg(test)]
pub(crate) mod tests;
