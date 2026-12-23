// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks, as a person types them
//! (decision 0200).
//!
//! - `cargo xtask ci [--strict] [--tier commit|feature|release] [--plan]
//!   [--list] [stage ...]` -- the pipeline, as `ci/run-all.sh` always took
//!   it, with the same stages, tiers and exit codes: 0 everything ran and
//!   passed, 2 every job passed but something was skipped, 1 a job failed,
//!   3 a usage error;
//! - `cargo xtask judge <history> <tier>` and `judge --replay <history>
//!   <tier>` -- the judge of times ([`crate::judge`]);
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
use atomos_syscall_process::fs::OpenHow;

use crate::deadline::{self, Bounds};
use crate::history::{self, Places, Row};
use crate::machine::{self, Told};
use crate::model::{Stage, Tier, kept_word};
use crate::plan::{self, Asked, Plan};
use crate::process::{self, Program};
use crate::run::{self, Done, Outcome, Setting};
use crate::snapshot::{self, Snapshots};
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
/// is started with: each job is a stage of `ci/legacy.sh`, which runs only
/// as one, or the rules, which start no program.
pub const NO_BUS: &str = "unix:path=/dev/null/atomos-tests-are-given-no-bus";

/// What the commit tier is meant to take, whole (F11): a run past it is
/// said, and kept with its time, and is not failed.
pub const COMMIT_TARGET: Duration = Duration::from_secs(180);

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
        "recipes" => crate::recipes::main(rest),
        "gating" => gating(rest),
        "deadlines" => deadlines(rest),
        "suites" => suites(rest),
        "control-groups" => crate::control_groups::main(rest),
        "adopted" => crate::adopted::main(rest),
        "conservation" => conservation(rest),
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

/// What `cargo xtask help` says.
fn usage() -> String {
    format!(
        "usage: cargo xtask <task>\n\n\
         tasks:\n\
         \x20 ci [--strict] [--tier commit|feature|release] [--plan] [--list] [stage ...]\n\
         \x20                    the pipeline (CONTRIBUTING.md \u{a7}10)\n\
         \x20 ci --fix [lint]    the lint stage's derive order and import groups mended in the\n\
         \x20                    working tree, then cargo fmt\n\
         \x20 judge <history> <tier>, judge --replay <history> <tier>\n\
         \x20                    a run's times judged against a machine's history\n\
         \x20 recipes warm <atomos> <examples> <shared> <history> <tier>, recipes held <shared>\n\
         \x20                    the acceptance tests' recipes built before them, and held after\n\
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
         \x20                    where a file differs\n\n\
         {}\n\
         ATOMOS_AFFECTED_BASE: what the commit and feature tiers compare with\n\
         ATOMOS_FLAKES_BASE, ATOMOS_FLAKES_ROUNDS, ATOMOS_FLAKES_ROWS: what the flakes stage\n\
         \x20 compares with (default: main), how many rounds it runs (default: 42), and the rows\n\
         \x20 of ci/flakes.py its rounds take, by number (default: all six)\n\
         ATOMOS_CI_CORES: the cores a run may use (default: the machine's, at most CARGO_BUILD_JOBS)\n\
         ATOMOS_CI_HISTORY: where the times are kept (default: $XDG_STATE_HOME/atomos-ci/<machine>)\n\n\
         exit: 0 all ran and passed, 2 passed with skips, 1 failed, 3 usage\n",
        plan::listed()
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
}

/// Why a run could not start, or not go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory the driver was started in could not be read.
    #[error("the working directory could not be read")]
    Unplaced(#[source] std::io::Error),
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
    /// sweep, the hold, the revision's statement.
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
    /// The hold of the build directories could not be followed.
    #[error("the hold of the build directories could not be followed")]
    Unfollowed(#[source] std::io::Error),
    /// The build directories could not be held.
    #[error("the build directories could not be held for the run: {why}")]
    Unheld {
        /// What the holder said, or that it said nothing.
        why: String,
    },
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
    /// The driver was asked to end before its jobs started: in the sweep,
    /// the hold or the statement of the revision.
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
    let mut asked = Asked::default();
    let mut planned = false;
    let mut words = arguments.iter().peekable();
    while let Some(word) = words.peek() {
        match word.as_str() {
            "--strict" => asked.strict = true,
            "--plan" => planned = true,
            "--tier" => {
                words.next();
                asked.tier = Some(words.peek().ok_or(Misused::NoTier)?.parse::<Tier>()?);
            }
            "--list" | "-l" | "--help" | "-h" => return Ok(Command::List),
            option if option.starts_with("--") => return Err(Misused::Option(option.to_owned())),
            _ => break,
        }
        words.next();
    }
    let rest: Vec<&String> = words.collect();
    if let [first, second, ..] = rest.as_slice() {
        // Only the commit stage takes arguments, a message's file or a
        // range: a typo in a second stage's name is a usage error, never an
        // argument that runs a shorter pipeline.
        if first.as_str() == Stage::Commit.word() && second.parse::<Stage>().is_err() {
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
    Ok(if planned {
        Command::Plan(asked)
    } else {
        Command::Run(asked)
    })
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
        Command::Plan(asked) => match planned(&asked) {
            Ok((plan, _)) => {
                atomos_output::answer(&plan.said());
                ExitCode::SUCCESS
            }
            Err(error) => failed(&output, &atomos_error::said(&error)),
        },
        Command::Run(asked) => {
            // A run is the reaper's, which starts the driver beneath it
            // (crate::reaper); the driver is the one it started.
            let Some(reaper) = std::env::var_os(process::REAPER) else {
                return crate::reaper::reaped(arguments);
            };
            if let Err(error) = crate::reaper::bound(&reaper.to_string_lossy()) {
                return failed(&output, &atomos_error::said(&error));
            }
            let interrupted = noted();
            match pipeline(&asked, &output, &interrupted) {
                Ok(code) => code,
                Err(error) => match error.signal() {
                    Some(signal) => {
                        output.error(&atomos_error::said(&error));
                        ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
                    }
                    None => failed(&output, &atomos_error::said(&error)),
                },
            }
        }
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
    atomos_syscall_process::fs::openat2(Some(directory.as_fd()), &path, how)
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

/// The entries the owner table generates (§7a rule 17) written into
/// `clippy.toml` and `deny.toml` of the working tree at `root`, where they
/// are not the table's: the paths written, and what stops one. Each file is
/// read and written beneath `directory`, the tree's root opened, through no
/// symbolic link, as the Rust files are ([`beneath`]). A repository without
/// the table has nothing of it to write.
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
    let fixed = owners::fixed(&table, &borrowed);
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

/// The plan of `asked` on this machine, and the repository's root.
fn planned(asked: &Asked) -> Result<(Plan, PathBuf), Error> {
    let here = std::env::current_dir().map_err(Error::Unplaced)?;
    let root = crate::repository::root(&here)?;
    let machine = machine::measured(&Told::from_environment())?;
    Ok((plan::plan(asked, &machine), root))
}

/// A run of the pipeline: its status.
fn pipeline(
    asked: &Asked,
    output: &Output,
    interrupted: &Arc<AtomicI32>,
) -> Result<ExitCode, Error> {
    let (plan, root) = planned(asked)?;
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
    if plan.tier == Tier::Release {
        for kind in snapshot::Kind::ALL {
            if plan.jobs.iter().any(|job| job.stage == kind.judged_by()) {
                // Given the checkout, whose adopted crates and pinned
                // release the advisories' refresh records.
                let given = snapshot::adopted::Given::Checkout(root.clone());
                let refreshed = snapshot::refresh(kind, places.of(kind).as_deref(), &given)
                    .map_err(|error| atomos_error::said(&error));
                match refreshed {
                    Ok(said) => said.iter().for_each(|line| output.note(line)),
                    Err(why) => {
                        output.error(&format!(
                            "the release tier refreshes its snapshots first: {why}"
                        ));
                        return Ok(ExitCode::FAILURE);
                    }
                }
            }
        }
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
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from);
    let runs = target.join("ci");
    run::pruned(&runs, run::KEPT_RUNS - 1).map_err(|source| Error::Unpruned {
        path: runs.clone(),
        source,
    })?;
    let directory = runs.join(run_name());
    let hook = asked.stages == [Stage::Commit] && !asked.arguments.is_empty();
    if plan.whole {
        swept(&root, output)?;
    }
    // Ended when it is dropped, however the run ends, rather than left to
    // the reaper (process::Started).
    let holder = held(&root, &directory)?;
    let mut environment = vec![
        ("ATOMOS_CI_TIER".to_owned(), plan.tier.word().to_owned()),
        ("ATOMOS_CI_KEPT".to_owned(), kept_word(plan.kept).to_owned()),
        (
            "ATOMOS_CI_HISTORY".to_owned(),
            history.display().to_string(),
        ),
        (
            "ATOMOS_CI_STRICT".to_owned(),
            if plan.strict { "1" } else { "0" }.to_owned(),
        ),
        ("ATOMOS_CI_RUN".to_owned(), directory.display().to_string()),
        ("DBUS_SYSTEM_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("DBUS_SESSION_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
    ];
    // The driver's own program, which a stage asks to judge its times; a
    // stage told none refuses to run, as it does outside the driver.
    let driver = std::env::current_exe().unwrap_or_default();
    environment.push(("ATOMOS_CI_DRIVER".to_owned(), driver.display().to_string()));
    if !hook {
        environment.extend(revision(&root)?);
    }
    environment.extend(snapshots.environment());
    let jobserver = jobserver::Client::new(plan.machine.cores).map_err(Error::Jobserver)?;
    // The base the run was given, read once: the driver's own jobs that
    // judge a block are handed it (run::Setting::base); the stages of
    // ci/legacy.sh inherit it with the caller's environment.
    let base = std::env::var(crate::repository::BASE).ok();
    let began = std::time::Instant::now();
    let done = run::execute(
        &plan,
        &Setting {
            root: &root,
            directory: &directory,
            environment: &environment,
            base: base.as_deref(),
            jobserver: &jobserver,
            output,
            interrupted,
            keep_going: false,
            deadline: &deadline_of,
            snapshots: &snapshots,
        },
    )
    .map_err(Error::Run)?;
    drop(holder);
    let took = began.elapsed();
    let commit = short_commit(&root);
    kept(&plan, &done, &history, &commit, took)?;
    let signal = interrupted.load(Ordering::SeqCst);
    Ok(summarised(&plan, &done, output, (took, signal), &directory))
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

/// The build directories swept, as every whole run starts.
fn swept(root: &Path, output: &Output) -> Result<(), Error> {
    let said = Program::new("bash")
        .arg(root.join("ci/legacy.sh"))
        .arg("--sweep")
        .current_dir(root)
        .output(Duration::from_mins(20))?;
    output.relayed(&String::from_utf8_lossy(&said.output));
    output.relayed(&String::from_utf8_lossy(&said.errors));
    Ok(())
}

/// The build directories held for the run: `ci/build-sweep.py hold` holds
/// the run lock shared while the driver lives, and says `HELD` once it
/// does; a run that cannot hold it does not start, since a sweep could
/// then take away the programs it runs.
fn held(root: &Path, directory: &Path) -> Result<process::Started, Error> {
    std::fs::create_dir_all(directory).map_err(unmade(directory))?;
    let log_path = directory.join("hold.log");
    let log = std::fs::File::create(&log_path).map_err(unmade(&log_path))?;
    let mut holder = Program::new("python3")
        .arg("-I")
        .arg(root.join("ci/build-sweep.py"))
        .arg("hold")
        .arg(root)
        .arg(std::process::id().to_string())
        .current_dir(root)
        .start(&log, None)?;
    let deadline = std::time::Instant::now() + Duration::from_mins(13);
    loop {
        if let Some(signal) = atomos_syscall_process::process::noted_signal() {
            holder.stop().map_err(Error::Unfollowed)?;
            return Err(Error::Interrupted(signal.as_raw()));
        }
        let (said, _) = process::grown(&log_path, 0).map_err(Error::Unfollowed)?;
        let said = String::from_utf8_lossy(&said);
        if said.lines().any(|line| line == "HELD") {
            return Ok(holder);
        }
        let ended = holder.ended().map_err(Error::Unfollowed)?;
        if ended || std::time::Instant::now() >= deadline {
            holder.stop().map_err(Error::Unfollowed)?;
            return Err(Error::Unheld {
                why: if said.trim().is_empty() {
                    "no answer from ci/build-sweep.py hold".to_owned()
                } else {
                    said.trim().to_owned()
                },
            });
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the holder's log for HELD, of its end and of the signals noted; the \
                      events would be the line read from a pipe of its output, its pidfd and a \
                      signal descriptor"
        )]
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The revision the run builds (decision 0068): `ci/revision.py` computes
/// it with Git itself, and every cargo the run starts compiles it in.
fn revision(root: &Path) -> Result<Vec<(String, String)>, Error> {
    let said = Program::new("python3")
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

/// The file of a machine's history its stages' times are kept in, and each
/// job's deadline drawn from.
const STAGES: &str = "stages.tsv";

/// The run's times kept: each stage whose jobs all ended, by the time from
/// its first job's start to its last's end -- `hung` where a job of it ran
/// past its deadline, as the deadline rule counts it, `failed` where one
/// failed otherwise -- and a whole run's own.
fn kept(
    plan: &Plan,
    done: &[Done],
    history: &Path,
    commit: &str,
    took: Duration,
) -> Result<(), history::Error> {
    let when = |at: SystemTime| {
        at.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
            .to_string()
    };
    let tier = kept_word(plan.kept).to_owned();
    let stages = history.join(STAGES);
    let mut seen: Vec<Stage> = Vec::new();
    for job in &plan.jobs {
        if seen.contains(&job.stage) {
            continue;
        }
        seen.push(job.stage);
        let of_stage: Vec<&Done> = plan
            .jobs
            .iter()
            .zip(done)
            .filter(|(other, _)| other.stage == job.stage)
            .map(|(_, done)| done)
            .collect();
        let finished = of_stage.iter().all(|done| {
            matches!(
                done.outcome,
                Outcome::Passed | Outcome::Skipped(_) | Outcome::Failed(_) | Outcome::Overran(_)
            )
        });
        if !finished {
            continue;
        }
        let ran: Vec<(SystemTime, Duration)> =
            of_stage.iter().filter_map(|done| done.ran).collect();
        let first = ran
            .iter()
            .map(|(at, _)| *at)
            .min()
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let last = ran
            .iter()
            .map(|(at, took)| *at + *took)
            .max()
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let result = if of_stage
            .iter()
            .any(|done| matches!(done.outcome, Outcome::Overran(_)))
        {
            deadline::HUNG
        } else if of_stage
            .iter()
            .any(|done| matches!(done.outcome, Outcome::Failed(_)))
        {
            "failed"
        } else {
            deadline::PASSED
        };
        history::append(
            &stages,
            &Row {
                when: when(last),
                tier: tier.clone(),
                commit: commit.to_owned(),
                seconds: last.duration_since(first).unwrap_or_default().as_secs_f64(),
                result: result.to_owned(),
                name: job.stage.word().to_owned(),
            },
        )?;
    }
    let passed = done
        .iter()
        .all(|done| matches!(done.outcome, Outcome::Passed | Outcome::Skipped(_)));
    if plan.whole && passed {
        history::append(
            &stages,
            &Row {
                when: when(SystemTime::now()),
                tier: tier.clone(),
                commit: commit.to_owned(),
                seconds: took.as_secs_f64(),
                result: deadline::PASSED.to_owned(),
                name: format!("the {tier} tier"),
            },
        )?;
    }
    Ok(())
}

/// The run's summary said, and its status.
fn summarised(
    plan: &Plan,
    done: &[Done],
    output: &Output,
    (took, signal): (Duration, i32),
    directory: &Path,
) -> ExitCode {
    let mut summary = Summary::new(if plan.whole {
        format!("The {} tier", plan.tier.word())
    } else {
        "The stages named".to_owned()
    });
    for (job, done) in plan.jobs.iter().zip(done) {
        let time = done
            .ran
            .map_or_else(String::new, |(_, took)| atomos_output::duration(took));
        let how = match &done.outcome {
            Outcome::Skipped(reasons) => format!("passed, {} skipped", reasons.len()),
            other => other
                .failure()
                .map_or_else(|| other.word().to_owned(), |why| format!("failed: {why}")),
        };
        summary.row([job.id(), how, time]);
    }
    let skipped: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| match &done.outcome {
            Outcome::Skipped(reasons) => reasons
                .iter()
                .map(|reason| format!("{}: {reason}", job.stage))
                .collect(),
            _ => Vec::new(),
        })
        .collect();
    if !skipped.is_empty() {
        summary.section(format!("{} check(s) did not run", skipped.len()));
        for reason in &skipped {
            summary.row([reason.as_str()]);
        }
    }
    output.summary(&summary);
    if plan.whole && plan.tier == Tier::Commit && took > COMMIT_TARGET {
        output.note(&format!(
            "the commit tier took {} s, more than the {} s it is meant to take at most; tell the owner",
            took.as_secs(),
            COMMIT_TARGET.as_secs()
        ));
    }
    if signal != 0 {
        output.error(&format!(
            "the run was ended by signal {signal}; every job's group was ended with it"
        ));
        return ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX));
    }
    let failed = plan
        .jobs
        .iter()
        .zip(done)
        .find_map(|(job, done)| done.outcome.failure().map(|why| (job, why)));
    if let Some((job, why)) = failed {
        output.error(&format!(
            "the pipeline failed at {}: {why}; its log is above, and in {}; rerun it alone with: cargo xtask ci {}",
            job.id(),
            directory.display(),
            job.stage
        ));
        return ExitCode::FAILURE;
    }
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
    if plan.strict && !skipped.is_empty() {
        // A strict run fails where a check did not run, whichever job let
        // it pass (CONTRIBUTING.md 10).
        output.error(&format!(
            "the run is strict, and {} check(s) did not run",
            skipped.len()
        ));
        return ExitCode::FAILURE;
    }
    if skipped.is_empty() {
        output.note("every job ran and passed");
        ExitCode::SUCCESS
    } else {
        output.note("every job that ran passed, but the run is not complete: rerun with --strict to treat a skip as a failure");
        ExitCode::from(2)
    }
}

/// `cargo xtask judge`.
fn judge(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let (replay, rest) = match arguments.split_first() {
        Some((first, rest)) if first == "--replay" => (true, rest),
        _ => (false, arguments),
    };
    let [path, tier] = rest else {
        usage_error("judge takes a history and a tier: judge [--replay] <history> <tier>");
        return ExitCode::from(USAGE);
    };
    let history = match history::read_file(Path::new(path)) {
        Ok(history) => history,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if replay {
        atomos_output::answer(&crate::judge::replay(&history, tier));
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
    match crate::judge::judge(&history, tier, &results) {
        Ok(answer) => {
            atomos_output::answer(&answer);
            ExitCode::SUCCESS
        }
        Err(error) => failed(&output, &atomos_error::said(&error)),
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
        COMMIT_TARGET, Command, Error, Misused, NO_BUS, fix, fixed, kept, read_command, read_setup,
        summarised,
    };
    use crate::deadline::{Basis, Deadline};
    use crate::machine::Machine;
    use crate::model::{Stage, Tier};
    use crate::plan::{self, Asked, GIB};
    use crate::run::{Done, Outcome, Overrun};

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
        )
    }

    /// A job that ran as long as the commit tier is meant to, as `outcome`
    /// says.
    fn done(outcome: Outcome) -> Done {
        Done {
            outcome,
            ran: Some((SystemTime::now(), COMMIT_TARGET)),
        }
    }

    #[test]
    fn a_run_s_status_is_its_signal_s_its_failure_s_or_its_skips() {
        let output = Output::new(false);
        let directory = std::path::Path::new("/run/ci");
        let whole = planned(&Asked::default());
        let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        let status = |plan: &plan::Plan, done: &[Done], took: Duration, signal: i32| {
            format!(
                "{:?}",
                summarised(plan, done, &output, (took, signal), directory)
            )
        };
        let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
        // A commit tier past its target is said, and passes.
        assert_eq!(status(&whole, &passed, COMMIT_TARGET * 2, 0), code(0));
        assert_eq!(status(&whole, &passed, Duration::ZERO, 15), code(143));
        let mut ended = passed.clone();
        ended[1] = done(Outcome::Cancelled);
        ended[2] = Done {
            outcome: Outcome::NotRun,
            ran: None,
        };
        ended[3] = done(Outcome::Failed("it ended with status 1".to_owned()));
        assert_eq!(status(&whole, &ended, Duration::ZERO, 0), code(1));
        // A job cancelled, or never run, with no signal to the run and no
        // failure: no pass, and no skip either.
        ended[3] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
        assert_eq!(status(&whole, &ended, Duration::ZERO, 0), code(1));
        ended[2] = done(Outcome::Passed);
        assert_eq!(status(&whole, &ended, Duration::ZERO, 0), code(1));
        ended[1] = done(Outcome::Passed);
        assert_eq!(status(&whole, &ended, Duration::ZERO, 0), code(2));
        let strict = planned(&Asked {
            strict: true,
            ..Asked::default()
        });
        assert_eq!(status(&strict, &ended, Duration::ZERO, 0), code(1));
    }

    #[test]
    fn a_stage_is_kept_once_its_jobs_ended_and_a_whole_tier_once_it_passed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let whole = planned(&Asked::default());
        let read = || {
            std::fs::read_to_string(directory.path().join("stages.tsv"))
                .unwrap_or_default()
                .lines()
                .map(|line| line.split('\t').map(str::to_owned).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        // The lint stage's rules cancelled: lint is not kept, nor the tier.
        let rules = whole
            .jobs
            .iter()
            .position(|job| job.name == "rules")
            .expect("the lint stage's rules");
        ended[rules] = done(Outcome::Cancelled);
        ended[0] = done(Outcome::Failed("it ended with status 1".to_owned()));
        kept(&whole, &ended, directory.path(), "abc1234", COMMIT_TARGET).expect("kept");
        let rows = read();
        let mut stages: Vec<Stage> = whole.jobs.iter().map(|job| job.stage).collect();
        stages.dedup();
        assert_eq!(rows.len(), stages.len() - 1, "{rows:?}");
        assert_eq!(
            (
                rows[0][1].as_str(),
                rows[0][4].as_str(),
                rows[0][5].as_str()
            ),
            ("commit", "failed", "commit")
        );
        assert!(
            rows.iter()
                .all(|row| row[2] == "abc1234" && row[5] != "lint")
        );
        // Every job ended well: each stage kept, and the tier's own time.
        let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        std::fs::remove_file(directory.path().join("stages.tsv")).expect("removed");
        kept(&whole, &passed, directory.path(), "abc1234", COMMIT_TARGET).expect("kept");
        let rows = read();
        assert_eq!(
            rows.last().map(|row| (row[3].as_str(), row[5].as_str())),
            Some(("180.0", "the commit tier"))
        );
        // A job that never ran keeps no time of its own.
        let never: Vec<Done> = whole
            .jobs
            .iter()
            .map(|_| Done {
                outcome: Outcome::Failed("never started".to_owned()),
                ran: None,
            })
            .collect();
        kept(
            &whole,
            &never,
            &directory.path().join("other"),
            "-",
            Duration::ZERO,
        )
        .expect("kept");
        let other =
            std::fs::read_to_string(directory.path().join("other/stages.tsv")).expect("read");
        assert!(
            other.lines().all(|line| line.contains("\t0.0\tfailed\t")),
            "{other}"
        );
        // A history that cannot be written fails.
        let blocked = directory.path().join("stages.tsv");
        assert!(kept(&whole, &passed, &blocked, "-", Duration::ZERO).is_err());
    }

    // Requirement: decision 0144's point 4 -- a run that hung is counted,
    // "the one that hung took its deadline at least", so that a stage that
    // grew on purpose fails once and is given three times as long the next
    // time -- and decision 0200, a job past its deadline fails the run.
    // Technique: state transition (an overrun kept, then drawn from).
    // Oracle: the rule's text.
    #[test]
    fn a_stage_whose_job_overran_is_kept_as_hung_and_fails_the_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let whole = planned(&Asked::default());
        let overran = Outcome::Overran(Overrun {
            deadline: Deadline {
                within: Duration::from_mins(5),
                basis: Basis::Floor,
            },
            ran: COMMIT_TARGET,
            log: directory.path().join("docs-style.log"),
            given_up: false,
        });
        let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
        // The docs stage's two jobs: one overran, one failed otherwise.
        for (index, job) in whole.jobs.iter().enumerate() {
            if job.stage == Stage::Docs {
                ended[index] = done(if job.name == "rules" {
                    Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
                } else {
                    overran.clone()
                });
            }
        }
        let output = Output::new(false);
        assert_eq!(
            format!(
                "{:?}",
                summarised(
                    &whole,
                    &ended,
                    &output,
                    (Duration::ZERO, 0),
                    directory.path()
                )
            ),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
        kept(&whole, &ended, directory.path(), "abc1234", COMMIT_TARGET).expect("kept");
        let rows = crate::history::read_file(&directory.path().join("stages.tsv")).expect("read");
        let docs = rows
            .iter()
            .find(|row| row.name == "docs")
            .expect("the docs stage kept");
        assert_eq!(docs.result, "hung");
        assert!(
            rows.iter()
                .all(|row| row.name == "docs" || row.result == "ok")
        );
        assert!(!rows.iter().any(|row| row.name == "the commit tier"));
        // The next run's deadline counts it: three times what it took.
        assert_eq!(
            crate::deadline::of_job(
                Stage::Docs,
                "commit",
                &rows,
                &crate::deadline::Work::default()
            )
            .within,
            COMMIT_TARGET * 3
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
        assert_eq!(
            read(&["--strict", "--tier", "feature"]),
            Ok(Command::Run(Asked {
                strict: true,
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
                [(format!("crates/a/src/{link}").as_str(), "\u{a7}3")]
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
