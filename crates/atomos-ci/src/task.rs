// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks, as a person types them
//! (decision 0200).
//!
//! - `cargo xtask ci [--strict] [--tier commit|feature|release] [--plan]
//!   [--list] [stage ...]` -- the pipeline, as `ci/run-all.sh` always took
//!   it, with the same stages, tiers and exit codes: 0 everything ran and
//!   passed, 2 every job passed but something was skipped, 1 a job failed,
//!   3 a usage error; `ci --part <index>/<count> effect`, one part of the
//!   effect stage ([`crate::partition`]);
//! - `cargo xtask parts select|verdict|times ...` -- a part's tests of a
//!   target, the one verdict over the parts' runs, and the tests' times
//!   written from a machine's history ([`crate::partition`]);
//! - `cargo xtask judge <history> <tier> [<records> <phases>]` and `judge
//!   --replay <history> <tier>` -- the judge of times ([`crate::judge`]),
//!   on the clock, with a run's records of its QEMU tests the phase that
//!   grew named and each test's phases kept in the history `phases`;
//! - `cargo xtask job <stage>/<name> [<argument>...]` -- the driver's own
//!   work of a job of a run's plan ([`crate::plan::own`]), which the run
//!   starts as a program of its own: a stage's set of the repository's
//!   rules, the commit messages, the secrets scan, the manual's style, the
//!   fuzz targets' corpora replayed, a job of the deps stage, the binding;
//! - `cargo xtask gating [--ignored [--module <module>]] <ignored>` -- the
//!   tests a stage runs of a test program, from its listing on standard
//!   input and its `--ignored` listing in the file `ignored`: those not
//!   ignored, or with `--ignored` the ignored alone, and with `--module`
//!   those of the module named alone ([`crate::listing`]);
//! - `cargo xtask suites list` and `suites network|effect|measurements
//!   [<crate>...]` -- every test of the workspace in its suite and the
//!   stages that run it, and the targets of a suite, of the crates named or
//!   of all, as the shell script's stages run them ([`crate::suites`]);
//! - `cargo xtask deadlines <history> <tier> <floor> <unmeasured>
//!   <counted>` -- the CI's one deadline rule ([`crate::deadline`]) for
//!   each name on standard input, as the shell script's test steps and
//!   acceptance tests ask it; `deadlines --replay <history>...` -- stage
//!   histories replayed against the deadlines of the driver's jobs;
//! - `cargo xtask control-groups lay|enter|end ...` -- the control groups
//!   of a run of acceptance tests, its guests weighed above its builds
//!   ([`crate::control_groups`]);
//! - `cargo xtask adopted check|lock <root>`, `adopted unjudged <root>
//!   [<index>]` and `adopted advisories <root> <report.json>` -- adopted
//!   code's record, what the advisory snapshot cannot judge and the
//!   advisories against it, as the `deps` stage asks them ([`crate::adopted`]), with that module's
//!   exit codes;
//! - `cargo xtask conservation <run> <lcov> <tools>` -- a coverage run's
//!   processes that ended inside a call, set apart ([`crate::conservation`]),
//!   which the coverage stage starts;
//! - `cargo xtask shares <shares> <run>` -- the measured machines' records
//!   read off their shares into a coverage run, each whole
//!   ([`crate::shares`]), which the coverage stage's machines start;
//! - `cargo xtask setup [--check] [--for <stage>[,...]]` -- the host's
//!   tools, from `ci/tools.tsv`, of the stages named or of every stage
//!   ([`crate::tools`]);
//! - `cargo xtask fold rows|locks|numbers <path>...` and `fold check
//!   --onto <stack> <commit>` -- a batch folded ([`crate::fold`]);
//! - `cargo xtask bless <package> <test> [<filter>...]` and `bless --verify
//!   <list>` -- golden files written by a test's own run, and listed
//!   ([`crate::bless`]);
//! - `cargo xtask release build|compare|request|sign ...` -- a release
//!   built by each of two builders, compared, and signed only where they
//!   agree ([`crate::release`], decision 0115);
//! - `cargo xtask schedule [list | run <job> | check <job> | install]` --
//!   the CI's scheduled jobs, each defined once ([`crate::schedule`]);
//! - `cargo xtask continuous import <results>` and `continuous record
//!   ...` -- the router's finds brought back ([`crate::continuous`]), with
//!   its own exit codes;
//! - `cargo xtask bench --before <checkout> --candidate <checkout> --into
//!   <directory> ...` -- atomos's builds and tests measured, two versions
//!   in turn ([`crate::bench`]), with the CI's exit codes;
//! - `cargo xtask frametrace <command> ...` -- the desktop's fluidity
//!   harness ([`crate::frametrace`]), with the harness's own exit codes;
//! - `cargo xtask hardware <command> ...` -- the hardware test harness on
//!   a machine under test ([`crate::hardware`]), with its own exit codes;
//! - `cargo xtask features regenerate|check` -- what cargo resolves, the
//!   features each build root turns on, written down for the cache epochs
//!   ([`crate::features`]);
//! - `cargo xtask generate [--check] [<name>...]` -- every generated file
//!   written again by the command `ci/generated.tsv` names for it
//!   ([`crate::generate`]);
//! - `cargo xtask manual ...`, `desktop ...`, `site ...`, `oracles ...`
//!   and `wayland ...` -- handed to `atomos-manual-build`, which links the
//!   product the driver does not.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, SystemTime};

use atomos_output::{Output, Summary};
use atomos_syscall_process::file::{At, OpenHow};

use crate::deadline::{self, Bounds};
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

/// A usage error's status.
pub const USAGE: u8 = 3;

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
/// runs only as one, a cargo, or the driver's own (`cargo xtask job`) --
/// and everything it starts inherits it.
pub const NO_BUS: &str = "unix:path=/dev/null/atomos-tests-are-given-no-bus";

/// CONTRIBUTING §7, the journal's half (decision 0256): every program a job
/// runs is told that no stream is journald's, whatever the shell's standard
/// error is -- `JOURNAL_STREAM` empty, which `atomos-journal` reads as none --
/// so that a program of atomos's under test says its entries as text on
/// standard error, where the test and the run's log read them, and never to
/// the machine's journald by its socket.
pub const NO_JOURNAL_STREAM: &str = "";

/// The task that runs a job of the driver's own work as a program of its
/// own ([`crate::plan::Work::is_own`]).
pub const JOB: &str = "job";

/// The task `arguments` name, run: what the process exits with.
pub fn main(arguments: Vec<OsString>) -> ExitCode {
    let arguments: Vec<String> = arguments
        .into_iter()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let Some((task, rest)) = arguments.split_first() else {
        usage_error("no task named");
        return ExitCode::from(USAGE);
    };
    match task.as_str() {
        "ci" => ci(rest),
        "judge" => judge(rest),
        "rerun" => crate::verdict::rerun::main(rest),
        crate::verdict::program::TASK => crate::verdict::program::main(rest),
        "recipes" => crate::recipes::main(rest),
        JOB => job(rest),
        "gating" => gating(rest),
        "deadlines" => deadlines(rest),
        "suites" => suites(rest),
        "control-groups" => crate::control_groups::main(rest),
        "adopted" => crate::adopted::main(rest),
        "conservation" => conservation(rest),
        "shares" => shares(rest),
        "setup" => setup(rest),
        "fold" => crate::fold::task(rest),
        "bless" => crate::bless::task(rest),
        "schedule" => crate::schedule::main(rest),
        "continuous" => crate::continuous::main(rest),
        "frametrace" => crate::frametrace::main(rest),
        "hardware" => crate::hardware::main(rest),
        "release" => crate::release::main(rest),
        "features" => crate::features::main(rest),
        "bench" => crate::bench::main(rest),
        "generate" => crate::generate::task(rest),
        "parts" => crate::partition::main(rest),
        "manual" | "desktop" | "site" | "oracles" | "wayland" => manual(&arguments),
        "help" | "--help" | "-h" => {
            atomos_output::answer(&usage());
            ExitCode::SUCCESS
        }
        other => {
            usage_error(&format!("unknown task: {other}"));
            ExitCode::from(USAGE)
        }
    }
}

/// The tasks `cargo xtask help` names, each with what it does.
const TASKS: &str = "usage: cargo xtask <task>\n\n\
    tasks:\n\
    \x20 ci [--strict] [--tier commit|feature|release] [--plan] [--list] [stage ...]\n\
    \x20                    the pipeline (CONTRIBUTING.md \u{a7}10); with --part <index>/<count>\n\
    \x20                    effect, one part of the effect stage, by ci/effect-times.tsv\n\
    \x20 parts select <index>/<count> <crate>/<target> <times>, parts verdict <run>...,\n\
    \x20 parts times <history> <tier> <crate>/<target>...\n\
    \x20                    a part's tests of a target, read from standard input; the one\n\
    \x20                    verdict over the parts' runs (0, 2 with skips, 1); the times'\n\
    \x20                    file written from a machine's history of the effect stage\n\
    \x20 ci --fix [lint]    the lint stage's derive order and import groups mended in the\n\
    \x20                    working tree, then cargo fmt\n\
    \x20 ci coverage --write-gaps\n\
    \x20                    the coverage stage, writing ci/coverage-gaps.tsv from what it\n\
    \x20                    measured, then holding the coverage to it: a person's command\n\
    \x20 judge <history> <tier> [<records> <phases>], judge --replay <history> <tier>\n\
    \x20                    a run's times judged against a machine's history, and with\n\
    \x20                    its QEMU tests' records the phase that grew named\n\
    \x20 recipes warm <atomos> <examples> <shared> <history> <tier>, recipes held <shared>\n\
    \x20                    the acceptance tests' recipes built before them, and held after\n\
    \x20 job <stage>/<name> [<argument>...]\n\
    \x20                    a job of the driver's own work, as a run starts it: the rules,\n\
    \x20                    the commit messages, the secrets, the style, the replay, deps,\n\
    \x20                    the binding\n\
    \x20 verdict <job> <root> <run> <share>\n\
    \x20                    a test job's tests judged as a run starts it when the job's\n\
    \x20                    program ended: failed tests run again, the verdict written\n\
    \x20 rerun <run> <test> [--program <name>] [--times <n>]\n\
    \x20                    a test of a run's record run again as its stage ran it\n\
    \x20 gating [--ignored [--module <module>]] <ignored>\n\
    \x20                    the tests a stage runs of a test program: its listing, read\n\
    \x20                    from standard input, less the --ignored listing in <ignored>;\n\
    \x20                    with --ignored, those of the --ignored listing alone, and\n\
    \x20                    with --module, those of the module <module> alone, none refused\n\
    \x20 suites list, suites network|effect|measurements [<crate>...]\n\
    \x20                    every test in its suite and the stages that run it; the targets\n\
    \x20                    of a suite, of the crates named or of all, a crate or a target a line\n\
    \x20 deadlines <history> <tier> <floor> <unmeasured> <counted>\n\
    \x20                    the deadline of each name on standard input, by its runs\n\
    \x20 deadlines --replay <history>...\n\
    \x20                    stage histories replayed against the deadlines of the jobs\n\
    \x20 control-groups lay <shell> <processors>, enter <scope> <test> <shell>, end <scope> <test>\n\
    \x20                    the control groups of a run of acceptance tests: its guests\n\
    \x20                    weighed above its builds, each test's killed when it ends\n\
    \x20 adopted check|lock <root>, adopted unjudged <root> [<index>],\n\
    \x20 adopted advisories <root> <report.json>\n\
    \x20                    adopted code's record, what the advisory snapshot cannot judge,\n\
    \x20                    and the advisories against it (the deps stage)\n\
    \x20 conservation <run> <lcov> <tools>\n\
    \x20                    a coverage run's processes that ended inside a call, each evaluated\n\
    \x20                    alone and set apart, their lines written to <lcov> (LLVM's tools in <tools>)\n\
    \x20 shares <shares> <run>\n\
    \x20                    the measured machines' records read off their shares into a coverage\n\
    \x20                    run, each whole, an empty one too, and each share removed\n\
    \x20 setup [--check] [--for <stage>[,...]]\n\
    \x20                    the host's tools, as ci/tools.tsv lists them: those of the stages\n\
    \x20                    or groups named (all, compile, workspace, tests), or of every stage\n\
    \x20 fold rows|locks|numbers <path>..., fold check --onto <stack> <commit>\n\
    \x20                    a batch folded: a conflicted index, lock or file of counts merged\n\
    \x20                    three ways, and the stack checked after a block's commit is picked\n\
    \x20 bless [--ignored] <package> <test> [<filter>...], bless --verify <list>\n\
    \x20                    golden files written by a test's own run, each listed with its\n\
    \x20                    object; and a list's files checked against it where they arrived\n\
    \x20 release build|compare|request|sign ...\n\
    \x20                    a release built by each of two builders, compared byte for byte,\n\
    \x20                    and signed only where they agree (decision 0115)\n\
    \x20 schedule [list | run <job> | check <job> | install]\n\
    \x20                    the CI's scheduled jobs: the snapshots stages 1 and 2 judge against\n\
    \x20 continuous import <results>, continuous record <results> <target> <revision> <end>\n\
    \x20                    the router's fuzzing and mutation finds brought into the checkout,\n\
    \x20                    and a campaign recorded (0 nothing new, 4 something found)\n\
    \x20 continuous watch <repository> <revision>\n\
    \x20                    each of the router's jobs' last good run from the table at the\n\
    \x20                    commit, one older than a day warned of (0 none warned of, 4 one or more)\n\
    \x20 bench --before <checkout> --candidate <checkout> --into <directory> ...\n\
    \x20                    builds and tests measured, the version before and the candidate\n\
    \x20                    in turn (cargo xtask bench help; its exit codes are the CI's)\n\
    \x20 frametrace <command> ...\n\
    \x20                    the desktop's fluidity harness: a trace recorded and judged\n\
    \x20                    (cargo xtask frametrace help; its exit codes are its own)\n\
    \x20 hardware <command> ...\n\
    \x20                    the hardware test harness: a claim asked of a machine under test\n\
    \x20                    over SSH (cargo xtask hardware help; its exit codes are its own)\n\
    \x20 features regenerate|check [--workspace <directory>]\n\
    \x20                    what cargo resolves, the features each build root turns on,\n\
    \x20                    written down for the cache epochs, or held to the file\n\
    \x20 manual ..., desktop ..., site ..., oracles ..., wayland ...\n\
    \x20                    the manual, the desktop's tree, the website, the oracles'\n\
    \x20                    packages and the Wayland protocols' code (atomos-manual-build)\n\
    \x20 generate [--check] [<name>...]\n\
    \x20                    every file ci/generated.tsv names written again by its command,\n\
    \x20                    or the generators named alone; --check writes nothing and fails\n\
    \x20                    where a file differs\n\n";

/// What `cargo xtask help` says.
fn usage() -> String {
    format!(
        "{TASKS}{}\n\
         the variables of the caller's a run takes, a job handed no other ATOMOS_*:\n\
         {}\n\
         exit: 0 all ran and passed, 2 passed with skips, 1 failed, 3 usage\n",
        plan::listed(),
        crate::inputs::listed()
    )
}

/// A usage error said, and the usage after it.
fn usage_error(why: &str) {
    let output = Output::new(false);
    output.error(why);
    output.relayed(&usage());
}

/// A command line of `ci` read: what was asked, or what `--list` and
/// `--plan` ask instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// A run.
    Run(Asked),
    /// The plan, said and not run.
    Plan(Asked),
    /// The stages and their tiers.
    List,
    /// The lint stage's order rules mended in the working tree, then
    /// rustfmt run over it: `--fix`, alone or with the lint stage.
    Fix,
    /// The coverage stage alone, in no tier, writing the list of gaps it
    /// judges by ([`plan::gaps_written`]): `coverage --write-gaps`, a
    /// person's command and no gate's -- run, or planned with `--plan`.
    WriteGaps {
        /// `--strict`: a skip is a failure.
        strict: bool,
        /// `--plan`: said and not run.
        planned: bool,
    },
}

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

/// A usage error of `ci`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A tier that is none.
    #[error(transparent)]
    Tier(#[from] crate::model::Untiered),
    /// `--tier` with nothing after it.
    #[error("--tier names no tier (expected commit, feature or release)")]
    NoTier,
    /// `--part` with nothing after it.
    #[error("--part names no part (expected <index>/<count>, as 1/2)")]
    NoPart,
    /// A part that is none.
    #[error(transparent)]
    Part(#[from] crate::partition::Unparted),
    /// `--part` beside another stage than the effect stage, or none.
    #[error("--part runs a part of the effect stage, named alone: ci --part 1/2 effect")]
    Parted,
    /// An option that is none.
    #[error("unknown option: {0}")]
    Option(String),
    /// A stage that is none.
    #[error(transparent)]
    Stage(#[from] crate::model::Unstaged),
    /// `setup --for` with nothing after it.
    #[error("--for names no stage (a stage, or all, compile, workspace or tests)")]
    NoScope,
    /// A word `setup` does not take, or takes once.
    #[error("setup takes [--check] [--for <stage>[,...]], not {0}")]
    Setup(String),
    /// `--write-gaps` with another stage than the coverage stage, or a
    /// tier: a gate never writes what it judges.
    #[error(
        "--write-gaps writes the list of gaps from the coverage stage named alone, and takes no \
         other stage and no tier: a gate never writes what it judges"
    )]
    WriteGaps,
    /// `--fix` with what it does not take.
    #[error(
        "--fix mends the lint stage's order in the working tree, and takes no other stage, tier, --plan or --strict"
    )]
    Fix,
}

/// `ci`'s command line read, as `ci/run-all.sh` read it: the options, then
/// the stages; the commit stage named first and followed by a word that is
/// no stage takes the rest as its arguments (`commit <file>`).
///
/// # Errors
///
/// A usage error, named.
pub fn read_command(arguments: &[String]) -> Result<Command, Misused> {
    // `--fix` stands before the stage or after it: `--fix`, `--fix lint`,
    // `lint --fix`.
    if arguments.iter().any(|word| word == "--fix") {
        let others: Vec<&str> = arguments
            .iter()
            .map(String::as_str)
            .filter(|word| *word != "--fix")
            .collect();
        return match others.as_slice() {
            [] | ["lint"] => Ok(Command::Fix),
            _ => Err(Misused::Fix),
        };
    }
    // `--write-gaps` stands before the stage or after it too, and asks a
    // run or a plan of the coverage stage alone, in no tier: `coverage
    // --write-gaps`.
    if arguments.iter().any(|word| word == "--write-gaps") {
        let others: Vec<String> = arguments
            .iter()
            .filter(|word| *word != "--write-gaps")
            .cloned()
            .collect();
        return match read_command(&others)? {
            Command::Run(asked) if writes_gaps(&asked) => Ok(Command::WriteGaps {
                strict: asked.strict,
                planned: false,
            }),
            Command::Plan(asked) if writes_gaps(&asked) => Ok(Command::WriteGaps {
                strict: asked.strict,
                planned: true,
            }),
            _ => Err(Misused::WriteGaps),
        };
    }
    let mut asked = Asked::default();
    let mut planned = false;
    let mut words = arguments.iter().peekable();
    while let Some(word) = words.peek() {
        match word.as_str() {
            "--strict" => asked.strict = true,
            "--keep-going" => asked.keep_going = true,
            "--plan" => planned = true,
            "--tier" => {
                words.next();
                asked.tier = Some(words.peek().ok_or(Misused::NoTier)?.parse::<Tier>()?);
            }
            "--part" => {
                words.next();
                asked.part = Some(words.peek().ok_or(Misused::NoPart)?.parse()?);
            }
            "--list" | "-l" | "--help" | "-h" => return Ok(Command::List),
            option if option.starts_with("--") => return Err(Misused::Option(option.to_owned())),
            _ => break,
        }
        words.next();
    }
    // A run of the feature tier, stage 2, keeps going: its verdict is every
    // job's, a lane's run as a landing's (archreview-r48 R48-5).
    asked.keep_going |= asked.tier == Some(Tier::Feature);
    let rest: Vec<&String> = words.collect();
    if let [first, second, ..] = rest.as_slice() {
        // Only the commit stage takes arguments, a message's file or a
        // range: a typo in a second stage's name is a usage error, never an
        // argument that runs a shorter pipeline.
        if first.as_str() == Stage::Commit.word() && second.parse::<Stage>().is_err() {
            if asked.part.is_some() {
                return Err(Misused::Parted);
            }
            asked.stages = vec![Stage::Commit];
            asked.arguments = rest[1..].iter().map(|word| (*word).clone()).collect();
            return Ok(if planned {
                Command::Plan(asked)
            } else {
                Command::Run(asked)
            });
        }
    }
    for word in rest {
        asked.stages.push(word.parse::<Stage>()?);
    }
    // A part is the effect stage's alone: its tests are what is divided.
    if asked.part.is_some() && asked.stages != [Stage::Effect] {
        return Err(Misused::Parted);
    }
    Ok(if planned {
        Command::Plan(asked)
    } else {
        Command::Run(asked)
    })
}

/// Whether `asked` may write the list of gaps: the coverage stage named
/// alone, in no tier -- no gate.
fn writes_gaps(asked: &Asked) -> bool {
    asked.stages == [Stage::Coverage] && asked.tier.is_none() && asked.arguments.is_empty()
}

/// `cargo xtask ci`.
fn ci(arguments: &[String]) -> ExitCode {
    process::fixed_mask();
    let command = match read_command(arguments) {
        Ok(command) => command,
        Err(error) => {
            usage_error(&atomos_error::said(&error));
            return ExitCode::from(USAGE);
        }
    };
    let output = Output::new(false);
    match command {
        Command::List => {
            atomos_output::answer(&plan::listed());
            ExitCode::SUCCESS
        }
        Command::Fix => match std::env::current_dir()
            .map_err(Error::Unplaced)
            .and_then(|here| Ok(crate::repository::root(&here)?))
        {
            Ok(root) => fix(&root, &output),
            Err(error) => failed(&output, &atomos_error::said(&error)),
        },
        Command::Plan(asked) => said_plan(&output, |machine, inputs| {
            plan::plan(&asked, machine, inputs)
        }),
        Command::WriteGaps {
            strict,
            planned: true,
        } => said_plan(&output, |machine, inputs| {
            plan::gaps_written(strict, machine, inputs)
        }),
        Command::Run(asked) => {
            let hook = asked.stages == [Stage::Commit] && !asked.arguments.is_empty();
            run(
                arguments,
                &output,
                |machine, inputs| plan::plan(&asked, machine, inputs),
                hook,
            )
        }
        Command::WriteGaps {
            strict,
            planned: false,
        } => run(
            arguments,
            &output,
            |machine, inputs| plan::gaps_written(strict, machine, inputs),
            false,
        ),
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

/// A run of the plan `planning` makes, `arguments` its command line --
/// the commit hook's where `hook`: the reaper's, which starts the driver
/// beneath it ([`crate::reaper`]); the driver is the one it started.
fn run(
    arguments: &[String],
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

/// `--fix`: every Rust file of the working tree Git lists put in the order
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
                output.relayed(&format!("fixed {path}\n"));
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
                    output.relayed(&format!(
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

/// The working tree's Rust files of the repository at `root` put in order:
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
/// not be opened, read or written.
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
    let owned = owned(root, &directory)?;
    written.extend(owned.0);
    unmended.extend(owned.1);
    Ok((written, unmended))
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
fn failed(output: &Output, why: &str) -> ExitCode {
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
    let work = deadline::Work::asked(|name| std::env::var(name).ok());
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
        (&said, signal),
        &directory,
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
/// spent of the processor, and what the run's times say ([`times::said`])
/// -- and its status: of the jobs' outcomes `done`, and the places `unread`
/// the run could not read for the cases property tests kept, each of which
/// fails it (§5d rule 51).
fn summarised(
    plan: &Plan,
    (done, unread): (&[Done], &[String]),
    output: &Output,
    (times, signal): (&times::Said, i32),
    directory: &Path,
) -> ExitCode {
    let (summary, skipped, quarantined) = summary_of(plan, done);
    output.summary(&summary);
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
/// lists, which the run's exit reads.
fn summary_of(plan: &Plan, done: &[Done]) -> (Summary, Vec<String>, Vec<String>) {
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
                     with: cargo xtask ci {}",
                    job.id(),
                    directory.display(),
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

/// `cargo xtask judge`.
fn judge(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let (replay, rest) = match arguments.split_first() {
        Some((first, rest)) if first == "--replay" => (true, rest),
        _ => (false, arguments),
    };
    let (path, tier, recorded) = match rest {
        [path, tier] => (path, tier, None),
        [path, tier, records, phases] if !replay => {
            (path, tier, Some((Path::new(records), Path::new(phases))))
        }
        _ => {
            usage_error(
                "judge takes a history and a tier, and a run's records of its tests with the \
                 history of their phases: judge [--replay] <history> <tier> [<records> <phases>]",
            );
            return ExitCode::from(USAGE);
        }
    };
    let history = match history::read_file(Path::new(path)) {
        Ok(history) => history,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if replay {
        atomos_output::answer(&crate::judge::replay(
            &history,
            tier,
            crate::judge::Time::Wall,
        ));
        return ExitCode::SUCCESS;
    }
    let mut results = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut results) {
        return failed(
            &output,
            &format!(
                "the results could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let phases = match recorded.map(|(records, phases)| recorded_phases(records, phases, &results))
    {
        Some(Err(error)) => return failed(&output, &atomos_error::said(&error)),
        Some(Ok(phases)) => Some(phases),
        None => None,
    };
    // A record that could not be read is said whatever its test's verdict:
    // the judge holds the test to its time alone.
    for (test, recorded) in phases.iter().flat_map(|phases| &phases.of) {
        if let crate::judge::Recorded::Unread { why } = recorded {
            output.note(&format!("{test}: {why}"));
        }
    }
    let answer = match crate::judge::judge(&history, tier, &results, phases.as_ref()) {
        Ok(answer) => answer,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if let (Some(phases), Some((_, file))) = (&phases, recorded) {
        let when = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        let commit: String = std::env::var("ATOMOS_COMMIT").map_or_else(
            |_| "-".to_owned(),
            |commit| commit.chars().take(10).collect(),
        );
        for row in phases.rows(&answer, tier, (&when, &commit)) {
            if let Err(error) = history::append(file, &row) {
                return failed(&output, &atomos_error::said(&error));
            }
        }
    }
    atomos_output::answer(&answer);
    ExitCode::SUCCESS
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

/// The phases each test of `results` -- a line a test, its name first --
/// spent its time in, by its record under `records`, where it kept one,
/// with the history of phases in the file `file`.
///
/// # Errors
///
/// The history cannot be read. A record that is there and cannot be read
/// is its test's, said beside it.
fn recorded_phases(
    records: &Path,
    file: &Path,
    results: &str,
) -> Result<crate::judge::Phases, history::Error> {
    let history = history::read_file(file)?;
    let mut of = Vec::new();
    for line in results.lines() {
        let mut fields = line.split_whitespace();
        // A line that is no test and its seconds is the judge's to say.
        let (Some(test), Some(Ok(seconds))) = (fields.next(), fields.next().map(str::parse)) else {
            continue;
        };
        let path = records.join(test).join(RECORDED);
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => crate::bench::timeline::read(&read)
                .map(|timed| crate::judge::phases_of(&timed, test, seconds))
                .map_or_else(
                    |error| unread_record(&path, &error),
                    crate::judge::Recorded::Phases,
                ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => unread_record(&path, &error),
        };
        of.push((test.to_owned(), read));
    }
    Ok(crate::judge::Phases { history, of })
}

/// The record at `path` unread, for `error`: said beside its test, which
/// is judged as a test that kept none.
fn unread_record(path: &Path, error: &dyn std::error::Error) -> crate::judge::Recorded {
    crate::judge::Recorded::Unread {
        why: format!(
            "its record {} could not be read: {}",
            path.display(),
            atomos_error::said(error)
        ),
    }
}

/// `cargo xtask job <stage>/<name> [<argument>...]`: the driver's own work
/// of the job a run's plan names so ([`crate::plan::own`]), handed what its
/// stage was handed, in the repository the working directory is in, what
/// it did written to standard output -- the job as the run starts it, a
/// program of its own, so that it can be ended and what it spends of the
/// processor is its own ([`crate::run`]). What the run is -- its tier,
/// whether it is strict, its directory -- is the run's environment's
/// ([`Within`]). A signal that asks it to end ends what it runs, and it
/// ends with 128 and the signal's number; 0 where it passed, 2 where it
/// passed and skipped what it wrote to `ATOMOS_CI_SKIPS`, 1 otherwise.
fn job(arguments: &[String]) -> ExitCode {
    let Some((id, handed)) = arguments.split_first() else {
        usage_error("job takes the id of a job of the driver's own: job <stage>/<name>");
        return ExitCode::from(USAGE);
    };
    let Some(work) = plan::own(id, handed.to_vec()) else {
        usage_error(&format!("{id} names no job of the driver's own"));
        return ExitCode::from(USAGE);
    };
    let output = Output::new(false);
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
        Work::Rules(set) => crate::rules::run(root, log, *set, within.strict, base),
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
        Work::Binding => crate::binding::run(root, &within.run.join("binding"), log),
        Work::Cryptography => crate::cryptography::run(root, log, &unset()),
        // The pin against the snapshot found as the run finds it.
        Work::Toolchain => crate::toolchain::run(root, log, &snapshots().toolchain),
        // Cargo, asked for each workspace's targets, within its bound.
        Work::Suites => crate::suites::run(root, log),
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

/// `cargo xtask gating [--ignored [--module <module>]] <ignored>`: the
/// names of the tests a stage runs, a line each, from a test program's
/// `--list --format terse` on standard input and its `--list --ignored
/// --format terse` in the file `ignored` -- those not ignored, or with
/// `--ignored` the ignored alone, and with `--module` those of the module
/// alone, a module of none refused (the measurements stage's, §5d rule 33).
fn gating(arguments: &[String]) -> ExitCode {
    use crate::listing::Asked;
    let output = Output::new(false);
    let (asked, module, ignored) = match arguments {
        // A file, never a flag: `gating --ignored` names none.
        [ignored] if !ignored.starts_with('-') => (Asked::Gating, None, ignored),
        [flag, ignored] if flag == "--ignored" && !ignored.starts_with('-') => {
            (Asked::Ignored, None, ignored)
        }
        [flag, named, module, ignored]
            if flag == "--ignored"
                && named == "--module"
                && !module.starts_with('-')
                && !ignored.starts_with('-') =>
        {
            (Asked::Ignored, Some(module), ignored)
        }
        _ => {
            usage_error(
                "gating takes the file of a program's ignored tests: \
                 gating [--ignored [--module <module>]] <ignored>",
            );
            return ExitCode::from(USAGE);
        }
    };
    let ignored = match std::fs::read_to_string(ignored) {
        Ok(ignored) => ignored,
        Err(error) => {
            return failed(
                &output,
                &format!(
                    "the ignored tests could not be read from {ignored}: {}",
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

/// `cargo xtask suites list`: every test of the workspace, a line each --
/// its crate, what it is, its name, its gates, its suite and the stages that
/// run it; `cargo xtask suites <suite> [<crate>...]`: the targets of the
/// suite of the crates named, or of every crate, as the stages of the shell
/// script read them ([`crate::suites::Inventory::listed`]). A test in no
/// suite fails both, each said: a stage runs every target of its suite or
/// none, never fewer than the tree has.
fn suites(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let suite = match arguments {
        [list] if list == "list" => None,
        [word, ..] => {
            if let Some(suite) = crate::suites::LISTED
                .into_iter()
                .find(|suite| suite.word() == word)
            {
                Some(suite)
            } else {
                usage_error(&format!(
                    "suites takes list, or a suite -- network, effect or measurements -- and \
                     crates: not {word}"
                ));
                return ExitCode::from(USAGE);
            }
        }
        [] => {
            usage_error("suites takes list, or a suite and crates: suites network [<crate>...]");
            return ExitCode::from(USAGE);
        }
    };
    let root = match std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| crate::repository::root(&here).map_err(Error::from))
    {
        Ok(root) => root,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    let source = |path: &str| std::fs::read(root.join(path)).ok();
    let inventory = match crate::suites::asked(&root, &Program::cargo(), &source) {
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
    let lines = match suite {
        None => inventory.table(),
        Some(suite) => inventory.listed(suite, &arguments[1..]),
    };
    atomos_output::answer(&lines.iter().fold(String::new(), |mut said, line| {
        said.push_str(line);
        said.push('\n');
        said
    }));
    ExitCode::SUCCESS
}

/// `cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>`:
/// the deadline of each name on standard input, a line each -- its whole
/// seconds, a tab, the name -- by the CI's one rule over its runs in the
/// history kept under the tier whose result is one of the words of
/// `counted`, `floor` seconds at the least and `unmeasured` where none
/// counts, which is the ceiling of a run that hung too. The shell script's
/// test steps and acceptance tests are held to it, rather than to a rule
/// of the script's own.
fn deadlines(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    if let Some((first, histories)) = arguments.split_first()
        && first == "--replay"
    {
        return replayed(&output, histories);
    }
    let [path, tier, floor, unmeasured, counted] = arguments else {
        usage_error(
            "deadlines takes a history, a tier, a floor, a bound and the results counted: \
             deadlines <history> <tier> <floor> <unmeasured> <counted>",
        );
        return ExitCode::from(USAGE);
    };
    let (Ok(floor), Ok(unmeasured)) = (floor.parse::<u64>(), unmeasured.parse::<u64>()) else {
        usage_error("deadlines takes its floor and its bound in whole seconds");
        return ExitCode::from(USAGE);
    };
    let history = match history::read(Path::new(path)) {
        Ok(history) => history,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return failed(
            &output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    atomos_output::answer_bytes(&deadline::said(
        &history::fields(&history),
        tier,
        counted,
        &names,
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    ));
    ExitCode::SUCCESS
}

/// `cargo xtask deadlines --replay <history>...`: each machine's stage
/// history replayed against the deadlines the driver holds its jobs to
/// ([`deadline::replay`], measurement 0194), what each would have ended
/// and the least room each stage's passing runs had said: 0 where no run
/// that passed would have been ended, 1 where one would, or where a
/// history could not be read.
fn replayed(output: &Output, histories: &[String]) -> ExitCode {
    if histories.is_empty() {
        usage_error(
            "deadlines --replay takes the stage histories to replay: \
             deadlines --replay <history>...",
        );
        return ExitCode::from(USAGE);
    }
    let mut passed_ended = 0;
    for path in histories {
        let history = match history::read_file(Path::new(path)) {
            Ok(history) => history,
            Err(error) => return failed(output, &atomos_error::said(&error)),
        };
        let replay = deadline::replay(&history);
        passed_ended += replay.passed_ended();
        atomos_output::answer(&format!("{path}\n{replay}"));
    }
    if passed_ended == 0 {
        return ExitCode::SUCCESS;
    }
    failed(
        output,
        &format!(
            "the deadlines would have ended {passed_ended} run(s) that passed: \
             raise their stages' bounds (atomos_ci::deadline::bounds_of, measurement 0194)"
        ),
    )
}

/// `cargo xtask conservation`: what it found, a line each, or why it could
/// not evaluate the run.
fn conservation(arguments: &[String]) -> ExitCode {
    let [run, out, tools] = arguments else {
        usage_error(
            "conservation takes a run's directory, the export to write and LLVM's tools' directory",
        );
        return ExitCode::from(USAGE);
    };
    let tools = crate::conservation::Tools::in_directory(Path::new(tools));
    // Its one stop, set by its own first failure; the coverage job's end
    // reaches it as a signal, noted, which ends each tool it runs too.
    let stop = Arc::new(AtomicBool::new(false));
    let apart = crate::conservation::noted()
        .and_then(|()| crate::conservation::apart(Path::new(run), Path::new(out), &tools, &stop));
    match apart {
        Ok(apart) => {
            atomos_output::answer(&apart.said());
            ExitCode::SUCCESS
        }
        Err(error) => failed(&Output::new(false), &atomos_error::said(&error)),
    }
}

/// `cargo xtask shares`: how many records it read, or why it could not.
fn shares(arguments: &[String]) -> ExitCode {
    let [shares, run] = arguments else {
        usage_error("shares takes the directory of the machines' shares and the run's directory");
        return ExitCode::from(USAGE);
    };
    match crate::shares::read(
        Path::new(shares),
        Path::new(run),
        Path::new(crate::shares::DEBUGFS),
    ) {
        Ok(read) => {
            atomos_output::answer(&format!("{read} record(s) read off the machines' shares\n"));
            ExitCode::SUCCESS
        }
        Err(error) => failed(&Output::new(false), &atomos_error::said(&error)),
    }
}

/// `setup`'s command line read: whether only to look, and the stages to
/// set up for -- every stage where `--for` names none.
///
/// # Errors
///
/// What is wrong with it, said.
pub fn read_setup(arguments: &[String]) -> Result<(bool, Vec<Stage>), Misused> {
    let mut check = false;
    let mut stages: Option<Vec<Stage>> = None;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--check" if !check => check = true,
            "--for" if stages.is_none() => {
                let named = words.next().ok_or(Misused::NoScope)?;
                stages = Some(tools::scope(named)?);
            }
            other => return Err(Misused::Setup(other.to_owned())),
        }
    }
    Ok((check, stages.unwrap_or_else(|| Stage::ALL.to_vec())))
}

/// `cargo xtask setup`.
fn setup(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let (check, stages) = match read_setup(arguments) {
        Ok(read) => read,
        Err(error) => {
            usage_error(&atomos_error::said(&error));
            return ExitCode::from(USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    let result = crate::repository::root(&here)
        .map_err(Error::from)
        .and_then(|root| {
            Ok(tools::setup(
                &root,
                check,
                &stages,
                &output,
                &tools::Host::this,
            )?)
        });
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => failed(&output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask manual ...`, `desktop ...`, `site ...`, `oracles ...` and
/// `wayland ...`, handed to their program in the product's own debug
/// profile, beside the crates it links.
fn manual(arguments: &[String]) -> ExitCode {
    let ran = Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
        .args(arguments)
        .run_in_place();
    match ran {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(1)),
        Err(error) => failed(&Output::new(false), &atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use atomos_output::Output;

    use super::{
        Command, Error, Misused, NO_BUS, failures_of, fix, fixed, outcome_said, read_command,
        read_setup, summarised, summary_of,
    };
    use crate::machine::Machine;
    use crate::model::{Stage, Tier};
    use crate::plan::{self, Asked, GIB};
    use crate::run::{Done, Outcome};
    use crate::times::Said;

    #[test]
    fn the_driver_closes_both_buses_at_the_testkit_s_own_closed_address() {
        // One address, named twice: atomos-ci depends on the testkit only
        // for its tests.
        assert_eq!(NO_BUS, atomos_testkit::bus::CLOSED);
    }

    /// The plan of `asked` on a machine of 4 cores and 8 GiB.
    fn planned(asked: &Asked) -> plan::Plan {
        plan::plan(
            asked,
            &Machine {
                cores: 4,
                memory: 8 * GIB,
                key: "builder".to_owned(),
            },
            crate::inputs::Inputs::default(),
        )
    }

    /// A job that ran three minutes, and spent ten seconds of the
    /// processor, as `outcome` says.
    fn done(outcome: Outcome) -> Done {
        Done {
            outcome,
            ran: Some((SystemTime::now(), Duration::from_mins(3))),
            processor: Some(Duration::from_secs(10)),
        }
    }

    #[test]
    fn a_run_s_status_is_its_signal_s_its_failure_s_its_time_s_or_its_skips() {
        let output = Output::new(false);
        let directory = std::path::Path::new("/run/ci");
        let whole = planned(&Asked::default());
        let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        let quiet = Said::default();
        let status = |plan: &plan::Plan, done: &[Done], said: &Said, signal: i32| {
            format!(
                "{:?}",
                summarised(plan, (done, &[]), &output, (said, signal), directory)
            )
        };
        let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
        // What the times say and fails nothing passes.
        let said = Said {
            notes: vec!["the commit tier spent 80.0 s of the processor: a debt".to_owned()],
            failures: Vec::new(),
        };
        assert_eq!(status(&whole, &passed, &said, 0), code(0));
        // A time that fails the run fails a run whose every job passed.
        let failing = Said {
            notes: Vec::new(),
            failures: vec!["format: 105.0 s of the processor".to_owned()],
        };
        assert_eq!(status(&whole, &passed, &failing, 0), code(1));
        assert_eq!(status(&whole, &passed, &quiet, 15), code(143));
        let mut ended = passed.clone();
        ended[1] = done(Outcome::Cancelled);
        ended[2] = Done {
            outcome: Outcome::NotRun,
            ran: None,
            processor: None,
        };
        ended[3] = done(Outcome::Failed("it ended with status 1".to_owned()));
        assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
        // A job cancelled, or never run, with no signal to the run and no
        // failure: no pass, and no skip either.
        ended[3] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
        assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
        ended[2] = done(Outcome::Passed);
        assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
        ended[1] = done(Outcome::Passed);
        assert_eq!(status(&whole, &ended, &quiet, 0), code(2));
        let strict = planned(&Asked {
            strict: true,
            ..Asked::default()
        });
        assert_eq!(status(&strict, &ended, &quiet, 0), code(1));
    }

    /// Verifies: REQ-CI-603, REQ-CI-604. Technique: decision table over a
    /// run's outcomes -- a quarantined job beside a skip, alone, in a
    /// strict run, and two failures at once. Oracle: 0259 §9 (a
    /// quarantined failure exits 2, never 0, counted apart from a skip)
    /// and CONTRIBUTING §10's exit codes.
    #[test]
    fn a_quarantined_job_exits_2_counted_apart_and_every_failure_is_said() {
        let output = Output::new(false);
        let directory = std::path::Path::new("/run/ci");
        let whole = planned(&Asked::default());
        let status = |plan: &plan::Plan, done: &[Done]| {
            format!(
                "{:?}",
                summarised(plan, (done, &[]), &output, (&Said::default(), 0), directory)
            )
        };
        let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
        let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        ended[1] = done(Outcome::Quarantined(vec![
            "a b c: failed 2 of 5 runs".to_owned(),
        ]));
        assert_eq!(status(&whole, &ended), code(2));
        ended[2] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
        assert_eq!(status(&whole, &ended), code(2));
        let strict = planned(&Asked {
            strict: true,
            ..Asked::default()
        });
        ended[2] = done(Outcome::Passed);
        assert_eq!(status(&strict, &ended), code(1));
        ended[2] = done(Outcome::Failed("it ended with status 1".to_owned()));
        ended[3] = done(Outcome::Failed("it ended with status 2".to_owned()));
        assert_eq!(status(&whole, &ended), code(1));
        assert_eq!(Outcome::Quarantined(Vec::new()).word(), "quarantined");
        assert_eq!(Outcome::Quarantined(Vec::new()).failure(), None);
    }

    /// Verifies: REQ-CI-604, REQ-CI-603. Technique: decision table of a
    /// run's summary -- two jobs failed in a run that kept going, then a
    /// skip beside a job in quarantine. Oracle: archreview-r27 point 5
    /// (with `--keep-going` every failure is said) and 0259 §9 (a
    /// quarantined failure counted apart from a skip).
    #[test]
    fn every_failure_is_said_and_a_skip_and_a_quarantine_each_have_their_section() {
        let whole = planned(&Asked::default());
        let directory = std::path::Path::new("/run/ci");
        let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        ended[1] = done(Outcome::Failed("it ended with status 1".to_owned()));
        ended[3] = done(Outcome::Failed("it ended with status 2".to_owned()));
        let said = failures_of(&whole, &ended, directory);
        assert_eq!(said.len(), 2, "{said:?}");
        for (said, (job, why)) in said.iter().zip([(1, "status 1"), (3, "status 2")]) {
            assert!(
                said.starts_with(&format!(
                    "the pipeline failed at {}: it ended with {why}; its log is above, and in \
                     /run/ci; rerun it alone with: cargo xtask ci {}",
                    whole.jobs[job].id(),
                    whole.jobs[job].stage
                )),
                "{said}"
            );
        }
        ended[1] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
        ended[3] = done(Outcome::Quarantined(vec![
            "a b c: failed 2 of 5 runs".to_owned(),
        ]));
        assert_eq!(failures_of(&whole, &ended, directory), Vec::<String>::new());
        let (summary, skipped, quarantined) = summary_of(&whole, &ended);
        assert_eq!(skipped, [format!("{}: no vale", whole.jobs[1].stage)]);
        assert_eq!(
            quarantined,
            [format!(
                "{}: a b c: failed 2 of 5 runs",
                whole.jobs[3].stage
            )]
        );
        let text = format!("{summary:?}");
        assert!(text.contains("1 check(s) did not run"), "{text}");
        assert!(
            text.contains("1 test(s) in quarantine failed sometimes"),
            "{text}"
        );
        assert!(text.contains("The commit tier"), "{text}");
        // A run of stages named is titled so.
        let named = planned(&Asked {
            stages: vec![Stage::Commit],
            ..Asked::default()
        });
        let passed: Vec<Done> = named.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        let (summary, skipped, quarantined) = summary_of(&named, &passed);
        assert!(
            format!("{summary:?}").contains("The stages named"),
            "{summary:?}"
        );
        assert!(skipped.is_empty() && quarantined.is_empty());
    }

    /// Verifies: REQ-CI-593 (§5d rule 51). Technique: decision table (the
    /// jobs passed or signalled, a place unread or none). Oracle:
    /// specification -- a place the run could not read for its kept cases
    /// fails a run whose jobs all passed (fail closed); a signal is still
    /// the run's status.
    #[test]
    fn a_place_the_run_could_not_read_for_its_kept_cases_fails_it() {
        let output = Output::new(false);
        let directory = std::path::Path::new("/run/ci");
        let whole = planned(&Asked::default());
        let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        let unread = ["crates/a/tests: Permission denied (os error 13)".to_owned()];
        let quiet = Said::default();
        let status = |unread: &[String], signal: i32| {
            format!(
                "{:?}",
                summarised(
                    &whole,
                    (&passed, unread),
                    &output,
                    (&quiet, signal),
                    directory
                )
            )
        };
        let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
        assert_eq!(status(&[], 0), code(0));
        assert_eq!(status(&unread, 0), code(1));
        assert_eq!(status(&unread, 15), code(143));
    }

    // Requirement: a run whose driver cannot find its own program, which
    // its jobs of its own run as, fails before any job, naming it (review
    // finding 7 of 2026-12-23), as the reaper does. Technique: error
    // guessing (no /proc in a sandbox). Oracle: the error's words.
    #[test]
    fn a_driver_that_cannot_find_its_own_program_fails_naming_it() {
        let lost = super::found(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
        assert_eq!(
            lost.map_err(|error| error.to_string()),
            Err("the driver's own program could not be found (/proc/self/exe)".to_owned())
        );
        let here = std::path::PathBuf::from("/usr/bin/atomos-xtask");
        assert_eq!(super::found(Ok(here.clone())).ok(), Some(here));
    }

    // Requirement: the driver's own jobs are programs whose status says
    // how they came out (crate::run): a pass 0, a failure 1 with its reason
    // said, an end the run asked for 128 and its signal. Technique:
    // partition over the outcomes. Oracle: the status every job of the run
    // is read by (crate::run's outcome of a program).
    #[test]
    fn a_job_of_the_driver_s_own_ends_with_the_status_of_its_outcome() {
        let output = Output::new(false);
        let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
        let status = |outcome: Outcome| format!("{:?}", outcome_said(&output, &outcome, None));
        assert_eq!(status(Outcome::Passed), code(0));
        assert_eq!(
            status(Outcome::Failed(
                "1 finding(s) of the repository's rules".to_owned()
            )),
            code(1)
        );
        assert_eq!(status(Outcome::NotRun), code(1));
        // No signal noted in the test's process: 128 and nought.
        assert_eq!(status(Outcome::Cancelled), code(128));
        // A skip is said where the run asks, as a stage of the shell script
        // says one, a line each; with nowhere to say it, a failure.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let skips = directory.path().join("rules.skips");
        let skipped = Outcome::Skipped(vec!["a page due again".to_owned(), "another".to_owned()]);
        assert_eq!(
            format!("{:?}", outcome_said(&output, &skipped, Some(&skips))),
            code(2)
        );
        assert_eq!(
            std::fs::read_to_string(&skips).expect("said"),
            "a page due again\nanother\n"
        );
        assert_eq!(status(skipped.clone()), code(1));
        assert_eq!(
            format!(
                "{:?}",
                outcome_said(
                    &output,
                    &skipped,
                    Some(&directory.path().join("none/skips"))
                )
            ),
            code(1)
        );
    }

    // Requirement: a job of the driver's own is told the run it is a job
    // of by the run's environment, and runs only within one (decision
    // 0200; every job a program). Technique: equivalence partitions (a
    // run's variables, one missing, a tier that is none). Oracle: the
    // variables the run sets (crate::task's pipeline).
    #[test]
    fn a_job_of_the_driver_s_own_is_told_its_run_by_the_run_s_environment() {
        let run = |tier: &str, strict: Option<&str>| {
            let (tier, strict) = (tier.to_owned(), strict.map(str::to_owned));
            super::Within::of(move |name| match name {
                "ATOMOS_CI_TIER" => Some(tier.clone().into()),
                "ATOMOS_CI_STRICT" => strict.clone().map(Into::into),
                "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
                _ => None,
            })
        };
        assert_eq!(
            run("feature", Some("1")).expect("within a run"),
            super::Within {
                tier: Tier::Feature,
                strict: true,
                run: std::path::PathBuf::from("/run/1-2"),
                base: None,
            }
        );
        // The base the caller gave the run, which every job inherits.
        let based = super::Within::of(|name| match name {
            "ATOMOS_CI_TIER" => Some("commit".into()),
            "ATOMOS_CI_STRICT" => Some("0".into()),
            "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
            crate::repository::BASE => Some("develop".into()),
            _ => None,
        });
        assert_eq!(
            based.expect("within a run").base.as_deref(),
            Some("develop")
        );
        assert!(!run("commit", Some("0")).expect("within a run").strict);
        let unrun = |within: Result<super::Within, Error>| {
            within.map_err(|error| atomos_error::said(&error)).err()
        };
        assert_eq!(
            unrun(run("commit", None)).as_deref(),
            Some("a job of the driver's own runs within a run, which sets ATOMOS_CI_STRICT")
        );
        assert_eq!(
            unrun(run("nightly", Some("0"))).as_deref(),
            Some("a job of the driver's own runs within a run, which sets ATOMOS_CI_TIER")
        );
        // What is no job of the driver's own is refused, naming itself.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let within = run("commit", Some("0")).expect("within a run");
        assert_eq!(
            super::ran(&plan::Work::Format, directory.path(), log, &within),
            Outcome::Failed("Format is no job of the driver's own".to_owned())
        );
    }

    fn read(words: &[&str]) -> Result<Command, Misused> {
        read_command(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn the_command_line_reads_as_the_script_read_it() {
        assert_eq!(read(&[]), Ok(Command::Run(Asked::default())));
        assert_eq!(read(&["--list"]), Ok(Command::List));
        assert_eq!(read(&["-h"]), Ok(Command::List));
        // Stage 2, the feature tier, keeps going asked or not; another
        // tier only where asked.
        assert_eq!(
            read(&["--strict", "--tier", "feature"]),
            Ok(Command::Run(Asked {
                strict: true,
                keep_going: true,
                tier: Some(Tier::Feature),
                ..Asked::default()
            }))
        );
        assert_eq!(
            read(&["--tier", "commit"]),
            Ok(Command::Run(Asked {
                tier: Some(Tier::Commit),
                ..Asked::default()
            }))
        );
        assert_eq!(
            read(&["--keep-going", "--tier", "feature"]),
            Ok(Command::Run(Asked {
                keep_going: true,
                tier: Some(Tier::Feature),
                ..Asked::default()
            }))
        );
        assert_eq!(
            read(&["--plan", "contract", "clippy"]),
            Ok(Command::Plan(Asked {
                stages: vec![Stage::Contract, Stage::Clippy],
                ..Asked::default()
            }))
        );
        assert_eq!(
            read(&["--plan", "commit", "HEAD~2..HEAD"]),
            Ok(Command::Plan(Asked {
                stages: vec![Stage::Commit],
                arguments: vec!["HEAD~2..HEAD".to_owned()],
                ..Asked::default()
            }))
        );
        assert_eq!(
            read(&["commit", ".git/COMMIT_EDITMSG"]),
            Ok(Command::Run(Asked {
                stages: vec![Stage::Commit],
                arguments: vec![".git/COMMIT_EDITMSG".to_owned()],
                ..Asked::default()
            }))
        );
    }

    /// Verifies: REQ-CI-601. Technique: partition (the coverage stage
    /// named alone, run or planned; with a tier, another stage or none).
    /// Oracle: specification (a gate never writes what it judges).
    #[test]
    fn the_list_of_gaps_is_written_by_the_coverage_stage_named_alone_and_in_no_tier() {
        for (asked, strict) in [
            (&["coverage", "--write-gaps"][..], false),
            (&["--write-gaps", "coverage"], false),
            (&["--strict", "coverage", "--write-gaps"], true),
        ] {
            assert_eq!(
                read(asked),
                Ok(Command::WriteGaps {
                    strict,
                    planned: false
                }),
                "{asked:?}"
            );
        }
        assert_eq!(
            read(&["--plan", "coverage", "--write-gaps"]),
            Ok(Command::WriteGaps {
                strict: false,
                planned: true
            })
        );
        for refused in [
            &["--write-gaps"][..],
            &["--write-gaps", "--tier", "feature", "coverage"],
            &["--tier", "feature", "coverage", "--write-gaps"],
            &["--write-gaps", "coverage", "affected"],
            &["--write-gaps", "affected"],
            &["--write-gaps", "commit", "message"],
            &["commit", "message", "--write-gaps"],
            &["--list", "--write-gaps"],
        ] {
            assert_eq!(read(refused), Err(Misused::WriteGaps), "{refused:?}");
        }
    }

    // Requirement: M0.306, a part is one part of the effect stage, named
    // alone. Technique: partition over where `--part` stands and what it
    // names, its boundaries. Oracle: the brief's grammar, `ci --part i/n
    // effect`.
    #[test]
    fn a_part_is_asked_of_the_effect_stage_alone() {
        let part = |index, count| crate::partition::Part::new(index, count).expect("a part");
        assert_eq!(
            read(&["--part", "2/2", "effect"]),
            Ok(Command::Run(Asked {
                stages: vec![Stage::Effect],
                part: Some(part(2, 2)),
                ..Asked::default()
            }))
        );
        assert_eq!(
            read(&["--plan", "--part", "1/16", "effect"]),
            Ok(Command::Plan(Asked {
                stages: vec![Stage::Effect],
                part: Some(part(1, 16)),
                ..Asked::default()
            }))
        );
        assert_eq!(read(&["--part"]), Err(Misused::NoPart));
        assert_eq!(
            read(&["--part", "3/2", "effect"]),
            Err(Misused::Part(crate::partition::Unparted("3/2".to_owned())))
        );
        // The whole tier, another stage, the effect stage beside another,
        // and the commit stage with its arguments are no part.
        for words in [
            &["--part", "1/2"][..],
            &["--part", "1/2", "coverage"],
            &["--part", "1/2", "effect", "package"],
            &["--part", "1/2", "commit", "HEAD~1..HEAD"],
        ] {
            assert_eq!(read(words), Err(Misused::Parted), "{words:?}");
        }
        assert_eq!(
            atomos_error::said(&Misused::Parted),
            "--part runs a part of the effect stage, named alone: ci --part 1/2 effect"
        );
    }

    #[test]
    fn setup_s_command_line_names_what_to_set_up_for() {
        let words = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        assert_eq!(read_setup(&[]), Ok((false, Stage::ALL.to_vec())));
        assert_eq!(
            read_setup(&words(&["--check", "--for", "package"])),
            Ok((true, vec![Stage::Package]))
        );
        assert_eq!(
            read_setup(&words(&["--for", "docs,docbuild"])),
            Ok((false, vec![Stage::Docs, Stage::Docbuild]))
        );
        let refused = |arguments: &[&str]| {
            read_setup(&words(arguments)).map_err(|error| atomos_error::said(&error))
        };
        assert_eq!(
            refused(&["--for"]),
            Err("--for names no stage (a stage, or all, compile, workspace or tests)".to_owned())
        );
        assert_eq!(
            refused(&["--for", "pakage"]),
            Err("unknown stage: pakage".to_owned())
        );
        for (twice, word) in [
            (&["--check", "--check"][..], "--check"),
            (&["--for", "docs", "--for", "docs"], "--for"),
            (&["now"], "now"),
        ] {
            assert_eq!(
                refused(twice),
                Err(format!(
                    "setup takes [--check] [--for <stage>[,...]], not {word}"
                ))
            );
        }
    }

    #[test]
    fn a_misused_command_line_is_named() {
        let said = |words: &[&str]| read(words).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said(&["--tier"]),
            Err("--tier names no tier (expected commit, feature or release)".to_owned())
        );
        assert_eq!(
            said(&["--tier", "nightly"]),
            Err("unknown tier: nightly (expected commit, feature or release)".to_owned())
        );
        assert_eq!(said(&["--fast"]), Err("unknown option: --fast".to_owned()));
        assert_eq!(
            said(&["lint", "dcos"]),
            Err("unknown stage: dcos".to_owned())
        );
        assert_eq!(said(&["lnt"]), Err("unknown stage: lnt".to_owned()));
        for words in [
            &["--fix", "docs"][..],
            &["--fix", "--strict"],
            &["lint", "--fix", "lint"],
        ] {
            assert_eq!(
                said(words),
                Err(
                    "--fix mends the lint stage's order in the working tree, and takes no other \
                     stage, tier, --plan or --strict"
                        .to_owned()
                ),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
    /// §5d: `ci --fix` mends the order rules' departures wherever it is written
    /// on the command line, as CONTRIBUTING's usage gives it.
    #[test]
    fn fix_stands_before_the_lint_stage_or_after_it() {
        for words in [&["--fix"][..], &["--fix", "lint"], &["lint", "--fix"]] {
            assert_eq!(read(words), Ok(Command::Fix), "{words:?}");
        }
    }

    /// Git asked in `root`.
    fn git(root: &std::path::Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
    /// §5d rules 24 and 25: the fix writes again exactly the files out of
    /// order, tracked or not yet, leaves an ordered one and one deleted
    /// alone, says what it cannot mend, and fails on a file it cannot read,
    /// or cannot open beneath the root through no symbolic link -- a link
    /// out of the crates' sources, to one out of order outside the
    /// repository, left as it is.
    #[test]
    fn the_fix_writes_again_only_what_is_out_of_order() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let write = |path: &str, text: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        write(
            "crates/a/src/ordered.rs",
            b"#[derive(Debug, Clone)]\nstruct A;\n",
        );
        write(
            "crates/a/src/tracked.rs",
            b"#[derive(Clone, Debug)]\nstruct B;\n",
        );
        write("crates/a/src/gone.rs", b"struct C;\n");
        git(root, &["add", "."]);
        std::fs::remove_file(root.join("crates/a/src/gone.rs")).expect("removed");
        write(
            "crates/a/src/untracked.rs",
            b"#[derive(PartialEq, Debug)]\nstruct D;\n",
        );
        write("crates/a/src/broken.rs", b"fn (\n");
        write("notes.txt", b"#[derive(Clone, Debug)]\n");
        let (written, unmended) = fixed(root).expect("fixed");
        assert_eq!(
            written,
            ["crates/a/src/tracked.rs", "crates/a/src/untracked.rs"]
        );
        assert_eq!(
            std::fs::read_to_string(root.join("crates/a/src/tracked.rs")).expect("read"),
            "#[derive(Debug, Clone)]\nstruct B;\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("crates/a/src/untracked.rs")).expect("read"),
            "#[derive(Debug, PartialEq)]\nstruct D;\n"
        );
        assert!(
            !unmended.is_empty()
                && unmended
                    .iter()
                    .all(|finding| finding.path == "crates/a/src/broken.rs"),
            "{unmended:?}"
        );
        // Fixed once, nothing is left to write.
        std::fs::remove_file(root.join("crates/a/src/broken.rs")).expect("removed");
        assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
        // A link the rule does not find, out of the crates' sources: not
        // opened, as no name of a path is followed.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join("outside.rs");
        std::fs::write(&outside, b"#[derive(Clone, Debug)]\nstruct E;\n").expect("written");
        std::fs::create_dir(root.join("tools")).expect("made");
        std::os::unix::fs::symlink(&outside, root.join("tools/linked.rs")).expect("linked");
        let refused = fixed(root).expect_err("a link is opened through");
        assert!(
            matches!(&refused, Error::Unread { path, .. } if path.ends_with("tools/linked.rs")),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            "#[derive(Clone, Debug)]\nstruct E;\n",
            "nothing written through a link"
        );
        std::fs::remove_file(root.join("tools/linked.rs")).expect("removed");
        write("crates/a/src/latin1.rs", b"// caf\xe9\n");
        assert!(matches!(fixed(root), Err(Error::Unread { .. })));
        assert!(fixed(&root.join("nowhere")).is_err());
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// \u{a7}7a rule 17: the fix writes the owner table's entries into
    /// `deny.toml` and `clippy.toml` where they are not the table's, leaves
    /// the rest of each file as it was, says what it cannot mend, and opens
    /// each beneath the root through no symbolic link -- a linked
    /// `deny.toml` is refused, and the file it leads to left as it is.
    #[test]
    fn the_fix_writes_the_owner_table_s_entries_beneath_the_root_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let write = |path: &str, text: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        // The owner table's entries are written where they are not the
        // table's, and the rest of the file is left as it was (§7a rule 17).
        let begin = atomos_conformance::owners::BEGIN;
        let end = atomos_conformance::owners::END;
        write("ci/owners.tsv", b"crate\tzbus\t-\t-\tits own client\n");
        write(
            "deny.toml",
            format!("[bans]\n{begin}\ndeny = []\n{end}\n").as_bytes(),
        );
        let (written, unmended) = fixed(root).expect("fixed");
        assert_eq!(
            (written, unmended),
            (vec!["deny.toml".to_owned()], Vec::new())
        );
        assert_eq!(
            std::fs::read_to_string(root.join("deny.toml")).expect("read"),
            format!(
                "[bans]\n{begin}\ndeny = [\n    {{ crate = \"zbus\", reason = \"its own client\" }},\n]\n{end}\n"
            )
        );
        // A clippy.toml without its region is what the fix cannot mend.
        write("clippy.toml", b"doc-valid-idents = []\n");
        let (written, unmended) = fixed(root).expect("fixed");
        assert_eq!(written, Vec::<String>::new());
        assert_eq!(
            unmended
                .iter()
                .map(|finding| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["clippy.toml"]
        );
        std::fs::remove_file(root.join("clippy.toml")).expect("removed");
        assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
        std::fs::remove_file(root.join("deny.toml")).expect("removed");
        std::fs::create_dir(root.join("deny.toml")).expect("made");
        assert!(matches!(fixed(root), Err(Error::Unread { .. })));
        std::fs::remove_dir(root.join("deny.toml")).expect("removed");
        // A deny.toml that is a link, to a file outside the repository:
        // refused, and nothing written through it.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join("deny.toml");
        let unmended = format!("[bans]\n{begin}\ndeny = []\n{end}\n");
        std::fs::write(&outside, &unmended).expect("written");
        std::os::unix::fs::symlink(&outside, root.join("deny.toml")).expect("linked");
        let refused = fixed(root).expect_err("a link is opened through");
        assert!(
            matches!(&refused, Error::Unread { path, .. } if path.ends_with("deny.toml")),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            unmended,
            "nothing written through a link"
        );
    }

    /// Verifies: REQ-CI-625. Technique: state transition: a format table
    /// put beside the owner table, then a row of it put out of its form.
    /// Oracle: specification (C-FORMATS-1: deny.toml's entries are the two
    /// tables', and nothing is written while a row could not be read). The
    /// fix writes the format's library after the owner table's crate, its
    /// wrapper the format's owner; with an access none of the three, it
    /// writes nothing, deny.toml keeping the library's refusal, and says
    /// the row.
    #[test]
    fn the_fix_writes_the_format_table_s_libraries_and_nothing_while_a_row_is_out_of_form() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let write = |path: &str, text: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        let begin = atomos_conformance::owners::BEGIN;
        let end = atomos_conformance::owners::END;
        let head = "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\twhy\n";
        write("ci/owners.tsv", b"crate\tzbus\t-\t-\tits own client\n");
        write(
            "ci/formats.tsv",
            format!("{head}PNG\tatomos-loader\treads\tpng\tdecode_png\tthe decode helper\n")
                .as_bytes(),
        );
        write(
            "deny.toml",
            format!("[bans]\n{begin}\ndeny = []\n{end}\n").as_bytes(),
        );
        assert_eq!(
            fixed(root).expect("fixed"),
            (vec!["deny.toml".to_owned()], Vec::new())
        );
        let refusing = format!(
            "[bans]\n{begin}\ndeny = [\n    {{ crate = \"zbus\", reason = \"its own client\" }},\n    \
             # One owner per data format (CONTRIBUTING.md \u{a7}4, C-FORMATS-1):\n    # each \
             library of ci/formats.tsv is refused to every crate but\n    # its format's owner, \
             the crates the row names and the debts of\n    # ci/format-dependents.tsv.\n    {{ \
             crate = \"png\", wrappers = [\"atomos-loader\"], reason = \"PNG: read by its one \
             owner, atomos-loader (the decode helper) (C-FORMATS-1)\" }},\n]\n{end}\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("deny.toml")).expect("read"),
            refusing
        );
        write(
            "ci/formats.tsv",
            format!("{head}PNG\tatomos-loader\tdecodes\tpng\tdecode_png\tthe decode helper\n")
                .as_bytes(),
        );
        let (written, unmended) = fixed(root).expect("fixed");
        assert_eq!(written, Vec::<String>::new());
        assert_eq!(
            unmended
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line, finding.rule))
                .collect::<Vec<_>>(),
            [("ci/formats.tsv", 3, "C-FORMATS-1")]
        );
        assert_eq!(
            std::fs::read_to_string(root.join("deny.toml")).expect("read"),
            refusing
        );
    }

    /// A workspace of one crate, `crates/a`, its library `lib`, in a
    /// repository of its own at `root` that ignores rustfmt's backups, as
    /// atomos's does, every file staged.
    fn workspace(root: &std::path::Path, lib: &str) {
        git(root, &["init", "-q"]);
        std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\"]\n",
        )
        .expect("written");
        std::fs::write(
            root.join("crates/a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("written");
        std::fs::write(root.join("crates/a/src/lib.rs"), lib).expect("written");
        std::fs::write(root.join(".gitignore"), "*.rs.bk\n").expect("written");
        git(root, &["add", "."]);
    }

    /// Out of rustfmt's form, and of rule 24's order.
    const UNFORMED: &str = "#[derive(Clone, Debug)]\nstruct   S ;\n";

    /// Verifies: REQ-CI-28. Technique: breakers, each a symbolic link the
    /// working tree holds among a crate's sources whatever its name, red
    /// without the fix -- a directory of modules linked out of the
    /// repository (`mod part;`), and a file no `.rs` names that a `#[path]`
    /// module is, both not yet tracked; one that Git ignores; the tracked
    /// link to a Rust file.
    /// Oracle: specification -- the fix ends in 1 naming the link, and
    /// neither it nor rustfmt, which is not started, writes what the link
    /// points at.
    #[test]
    fn the_fix_writes_through_no_linked_module_and_starts_no_rustfmt() {
        for (lib, link, target) in [
            ("mod part;\n", "part", "mod.rs"),
            (
                "#[path = \"data.txt\"]\nmod data;\n",
                "data.txt",
                "data.txt",
            ),
            ("#[path = \"x.rs.bk\"]\nmod x;\n", "x.rs.bk", "x.rs.bk"),
            ("mod linked;\n", "linked.rs", "linked.rs"),
        ] {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            workspace(root, lib);
            let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
            let outside = elsewhere.path().join(target);
            std::fs::write(&outside, UNFORMED).expect("written");
            let pointed = if target == "mod.rs" {
                elsewhere.path().to_owned()
            } else {
                outside.clone()
            };
            std::os::unix::fs::symlink(&pointed, root.join("crates/a/src").join(link))
                .expect("linked");
            if link == "linked.rs" {
                git(root, &["add", "."]);
            }
            let ended = fix(root, &Output::new(false));
            assert_eq!(
                std::fs::read_to_string(&outside).expect("read"),
                UNFORMED,
                "nothing written through {link}"
            );
            assert_eq!(
                format!("{ended:?}"),
                format!("{:?}", std::process::ExitCode::FAILURE),
                "{link}"
            );
            let Err(Error::Linked(found)) = fixed(root) else {
                panic!("{link} is no finding");
            };
            assert_eq!(
                found
                    .iter()
                    .map(|finding| (finding.path.as_str(), finding.rule))
                    .collect::<Vec<_>>(),
                [(format!("crates/a/src/{link}").as_str(), "C-UNSAFE-1")]
            );
        }
    }

    /// Verifies: REQ-CI-28. Technique: equivalence partitioning over where
    /// the link stands, a fault each -- a tracked crate's source directory
    /// (beneath the crates' place), the crates' place itself, and the
    /// directory above the fuzz targets' place -- replaced in the working
    /// tree by a link to a directory outside the repository that holds a
    /// file out of order. Oracle: specification -- the fix fails naming the
    /// link, and writes nothing beneath it.
    #[test]
    fn the_fix_writes_beneath_no_linked_parent_of_a_tracked_file() {
        for (link, inside) in [
            ("crates/a/src", "lib.rs"),
            ("crates", "a/src/lib.rs"),
            ("fuzz", "targets/x.rs"),
        ] {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            workspace(root, UNFORMED);
            let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
            let outside = elsewhere.path().join(inside);
            std::fs::create_dir_all(outside.parent().expect("in a directory")).expect("made");
            std::fs::write(&outside, UNFORMED).expect("written");
            let replaced = root.join(link);
            if replaced.exists() {
                std::fs::remove_dir_all(&replaced).expect("removed");
            }
            std::os::unix::fs::symlink(elsewhere.path(), &replaced).expect("linked");
            let refused = fixed(root).expect_err("a linked parent");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {link}"
                )
            );
            let ended = fix(root, &Output::new(false));
            assert_eq!(
                format!("{ended:?}"),
                format!("{:?}", std::process::ExitCode::FAILURE),
                "{link}"
            );
            assert_eq!(
                std::fs::read_to_string(&outside).expect("read"),
                UNFORMED,
                "nothing written beneath {link}"
            );
        }
    }
}
