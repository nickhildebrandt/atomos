// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask bench`: the performance of atomos measured -- its builds
//! and `atomos test`, whole and by phase -- as a comparison of two
//! versions on the same machine, the release before and the candidate,
//! their runs taken in turn (roadmap M15.49, research performance-2026-12
//! §10; decision 0059's stage 3: "the release before and the candidate,
//! alternating within the same run, repeated, and reported only where the
//! difference is significant; every measurement names the load of the
//! machine it ran on").
//!
//! It is the instrument every block that makes atomos faster measures
//! itself with, before and after, and the stage-3 gate that holds what they
//! gained: the `bench` stage of the release tier runs it with the release
//! before (`main`) as the one version and the tree under test as the other.
//!
//! - **What is measured**: the [scenarios](scenario), each a project of
//!   `examples/` and a state of the cache, with the network taken out of
//!   what is compared.
//! - **How**: each version's programs as a release builds them, in a
//!   checkout of its own (`<checkout>/target/release`), on copies of its
//!   own examples -- no version is asked to build another's configuration,
//!   which before 1.0 it may not read -- with the same keys for both. The
//!   runs of a scenario alternate between the versions, the one that goes
//!   first changing every round (A B, B A, ...), so that a load that rises
//!   or falls over the run weighs on both alike.
//! - **What each run says**: its wall time; its processor time, user and
//!   system, of every program it started (where parallelism hides a
//!   regression in the wall time, it shows here); the threads the machine's
//!   other work kept busy meanwhile and the load average, [`host`]; and its
//!   timeline (`ATOMOS_TIMINGS`, [`timeline`]): every step's time, summed by
//!   phase.
//! - **The verdict**, per scenario, on the time its row of the table of
//!   budgets names, `ci/budgets.tsv` ([`bounds`]; decision 0279 section
//!   4): the shift between the versions and its exact 99 % interval
//!   ([`atomos_statistics::compared`]); slower where the whole interval is
//!   above the row's shift, its least change (3 %, 10 % for a run of
//!   seconds), the same only where it lies wholly within it either way, and
//!   undecided where it reaches past it. Every row judges processor time
//!   today: on a shared machine the wall time varies with the others' load
//!   far more than any change resolves (measurement 0191), and is said
//!   beside it with its own interval. A scenario slower is measured again,
//!   as many rounds more, and fails the bench only where that is slower
//!   too: so that one run's chance -- each judged scenario's, at most half a
//!   percent -- does not hold a release. A shift the owner granted for this
//!   release before (its row's `accepted: +<n> % for <commit>`, the bench's
//!   `--base`) is said with its grant.
//!   Phases are said, never judged: compared one by one, a few dozen of
//!   them would find a difference by chance in every run.
//! - **The archive held still**: every run of either version fetches
//!   Debian's archive through the bench's own copy of it ([`archive`]),
//!   which keeps the first answer of each address, so that the archive
//!   does not move while the bench runs.
//! - **A project that needs an operator**: the bench operates each
//!   version's copy of it ([`operator`]), with a key of the run's own, its
//!   writes held to what `atomos` refuses for.
//!
//! The exit status is the CI's: 0 every scenario compared and none slower,
//! 1 a scenario slower or a candidate's run failed, 2 none slower and one
//! not compared, 3 a usage error. What could not be compared -- one the
//! version before could not run, one measured and not judged -- fails no
//! candidate, and is no pass either: each is written to `left-out.tsv`
//! with its cause, one of a fixed set, which the bench stage says as a
//! skip -- a release passes over one only with the owner's consent
//! (Q-322). A scenario that waits for a row of the roadmap
//! ([`Scenario::outstanding`]) is not measured, said so, and written to
//! `outstanding.tsv` with its row: it changes no status, and the row's own
//! test turns red once it lands.

pub mod archive;
pub mod bounds;
pub mod host;
pub mod operator;
pub mod scenario;
pub mod synthetic;
pub mod timeline;

use std::fmt::Write as _;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::{Output, Summary};
use atomos_statistics::{Level, Sample, Verdict, compared};

use crate::process::{self, Program};
use scenario::{Lock, Rounds, Scenario, Start};

/// What `cargo xtask bench help` says.
pub const USAGE: &str = "\
usage: cargo xtask bench --before <checkout> --candidate <checkout> --into <directory>
                         [--rounds <n>] [--warm-rounds <n>] [--scenario <name>]...
                         [--base <commit>] [--seed-room <GiB>]
       cargo xtask bench --list
       cargo xtask bench --synthetic <scale> --into <directory>
       cargo xtask bench --measure-synthetic <atomos> --into <directory> [--rounds <n>]

  --before <checkout>     the version compared with: a checkout whose target/release holds
                          the programs a release ships, built as a release builds them
  --candidate <checkout>  the version measured, likewise; the same as --before measures
                          the bench's own noise
  --into <directory>      where the runs, their logs, timelines and caches go: a directory
                          not there yet, or empty
  --rounds <n>            runs a version of each scenario of minutes, an even count from 6
                          to 50, so that each version goes first as often (default 6)
  --warm-rounds <n>       runs a version of each scenario of seconds, likewise (default 12)
  --scenario <name>       this scenario alone; named again, these alone (default: all)
  --base <commit>         the release before's commit in full, which a shift the
                          candidate's ci/budgets.tsv accepts for one release names
  --seed-room <GiB>       the room a seed is counted as, a project's cache with everything
                          fetched and its images: the bench refuses a directory whose file
                          system cannot hold each seed and a run's copy (default 6)
  --list                  the scenarios, what each measures, and what any waits for
  --synthetic <scale>     the synthetic heavy user project at <scale>, 1 to 64, written into
                          --into's directory, not there yet: sixteen machines a scale
  --measure-synthetic <atomos>
                          the synthetic project at scales 1, 2, 4 and 8 written into --into's
                          directory and planned by <atomos> validate --plan --rounds times a
                          scale, the scales in turn: each scale's steps and processor time, and
                          the exponents of their growth (ci/budgets.tsv, synthetic-*)

exit: 0 none slower, 1 slower twice in the time its row judges or a candidate's run failed,
2 none slower and a scenario not compared (left-out.tsv says why), 3 usage
";

/// The confidence of every interval.
pub const CONFIDENCE: Level = Level::percent::<99>();

/// The longest a run may take before it is ended and failed: an hour, as
/// the effect stage gives an acceptance test it never measured.
const DEADLINE: Duration = Duration::from_secs(3600);

/// The runs a version a scenario may be given, an even count of them: the
/// versions take turns going first (A B, then B A), and an even count lets
/// each go first as often, so that a load that rises or falls over the
/// scenario weighs on both alike. From six -- five are the fewest that give
/// 99 % ([`atomos_statistics::compared`]), six the fewest even -- to fifty, the most whose
/// arrangements a `u128` counts (C(100, 50) is some 1e29) and the bench
/// computes in a moment.
const ROUNDS: std::ops::RangeInclusive<usize> = 6..=50;

/// The runs a version of a scenario of minutes, where the command line
/// names none: the fewest [`ROUNDS`] allows.
const DEFAULT_ROUNDS: usize = 6;

/// The runs a version of a scenario of seconds, where the command line
/// names none: twice as many, as a run of seconds is noisier and cheap.
const DEFAULT_WARM_ROUNDS: usize = 2 * DEFAULT_ROUNDS;

/// A usage error's status.
const USAGE_STATUS: u8 = 3;

/// The status of a comparison in which nothing was slower and something was
/// not compared: the CI's for a run with skips.
const LEFT_OUT_STATUS: u8 = 2;

/// A command line of the bench, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The usage.
    Help,
    /// The scenarios.
    List,
    /// A comparison.
    Run(Asked),
    /// The synthetic heavy user project measured ([`synthetic`]).
    Measure {
        /// The `atomos` that plans it.
        atomos: PathBuf,
        /// The directory it is written into.
        into: PathBuf,
        /// The runs a scale.
        rounds: usize,
    },
    /// The synthetic heavy user project written ([`synthetic`]).
    Synthetic {
        /// Its scale.
        scale: usize,
        /// The directory it is written into.
        into: PathBuf,
    },
}

/// What a comparison was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The version compared with.
    pub before: PathBuf,
    /// The version measured.
    pub candidate: PathBuf,
    /// Where everything goes.
    pub into: PathBuf,
    /// The longest a run may take: an hour, as the command line is read.
    pub deadline: Duration,
    /// Runs a version of a scenario of minutes.
    pub rounds: usize,
    /// Runs a version of a scenario of seconds.
    pub warm_rounds: usize,
    /// The scenarios named, by their names; none for every one.
    pub scenarios: Vec<String>,
    /// The commit of the release before, in full, which a shift accepted
    /// for one release names.
    pub base: Option<String>,
    /// The room a seed is counted as, in bytes.
    pub seed_room: u64,
}

/// A usage error of the bench.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// An option without its value.
    #[error("{0} names nothing")]
    Unvalued(String),
    /// A word that is no option.
    #[error("unknown option: {0}")]
    Option(String),
    /// A count that is none, odd, or outside 6 to 50.
    #[error("{option} takes an even count from 6 to 50, not {value}")]
    Count {
        /// The option.
        option: String,
        /// What it was given.
        value: String,
    },
    /// A scenario that is none.
    #[error("no scenario is named {0} (cargo xtask bench --list)")]
    Scenario(String),
    /// A version not named.
    #[error("--before, --candidate and --into are each to be named")]
    Unnamed,
    /// A scale that is no whole number from 1 to [`atomos_synthetic::LARGEST`].
    #[error("--synthetic takes a scale from 1 to 64, not {0}")]
    Scale(String),
    /// The synthetic project asked with a comparison's options, or without
    /// its directory.
    #[error("--synthetic and --measure-synthetic take --into alone, and --rounds")]
    Synthetic,
    /// A room that is no whole number of gibibytes up to a tebibyte.
    #[error("--seed-room takes a whole number of gibibytes from 0 to 1024, not {0}")]
    Room(String),
}

/// The bench's command line read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(arguments: &[String]) -> Result<Command, Misused> {
    let (mut before, mut candidate, mut into) = (None, None, None);
    let mut base = None;
    let (mut rounds, mut warm_rounds) = (DEFAULT_ROUNDS, DEFAULT_WARM_ROUNDS);
    let mut scenarios = Vec::new();
    let mut seed_room = SEED_ROOM;
    let mut synthetic = None;
    let mut measure = None;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let mut value = || {
            words
                .next()
                .cloned()
                .ok_or_else(|| Misused::Unvalued(word.clone()))
        };
        match word.as_str() {
            "help" | "--help" | "-h" => return Ok(Command::Help),
            "--list" => return Ok(Command::List),
            "--before" => before = Some(PathBuf::from(value()?)),
            "--candidate" => candidate = Some(PathBuf::from(value()?)),
            "--into" => into = Some(PathBuf::from(value()?)),
            "--rounds" => rounds = count(word, &value()?)?,
            "--warm-rounds" => warm_rounds = count(word, &value()?)?,
            "--base" => base = Some(value()?),
            "--measure-synthetic" => measure = Some(PathBuf::from(value()?)),
            "--synthetic" => {
                let given = value()?;
                synthetic = Some(
                    given
                        .parse::<usize>()
                        .ok()
                        .filter(|scale| (1..=atomos_synthetic::LARGEST).contains(scale))
                        .ok_or(Misused::Scale(given))?,
                );
            }
            "--seed-room" => {
                let given = value()?;
                seed_room = given
                    .parse::<u64>()
                    .ok()
                    .filter(|gibibytes| *gibibytes <= 1024)
                    .ok_or(Misused::Room(given))?
                    * GIB;
            }
            "--scenario" => {
                let name = value()?;
                if scenario::named(&name).is_none() {
                    return Err(Misused::Scenario(name));
                }
                scenarios.push(name);
            }
            other => return Err(Misused::Option(other.to_owned())),
        }
    }
    if let Some(atomos) = measure {
        return match (&before, &candidate, synthetic, into) {
            (None, None, None, Some(into)) => Ok(Command::Measure {
                atomos,
                into,
                rounds,
            }),
            _ => Err(Misused::Synthetic),
        };
    }
    if let Some(scale) = synthetic {
        return match (&before, &candidate, into) {
            (None, None, Some(into)) => Ok(Command::Synthetic { scale, into }),
            _ => Err(Misused::Synthetic),
        };
    }
    let (Some(before), Some(candidate), Some(into)) = (before, candidate, into) else {
        return Err(Misused::Unnamed);
    };
    Ok(Command::Run(Asked {
        before,
        candidate,
        into,
        deadline: DEADLINE,
        rounds,
        warm_rounds,
        scenarios,
        base,
        seed_room,
    }))
}

/// A count of [`ROUNDS`], even.
fn count(option: &str, value: &str) -> Result<usize, Misused> {
    value
        .parse::<usize>()
        .ok()
        .filter(|count| ROUNDS.contains(count) && count % 2 == 0)
        .ok_or_else(|| Misused::Count {
            option: option.to_owned(),
            value: value.to_owned(),
        })
}

/// `cargo xtask bench`: its status.
pub fn main(arguments: &[String]) -> ExitCode {
    process::fixed_mask();
    let output = Output::new(false);
    match read(arguments) {
        Err(error) => {
            output.error(&atomos_error::said(&error));
            output.relayed(USAGE);
            ExitCode::from(USAGE_STATUS)
        }
        Ok(Command::Help) => {
            atomos_output::answer(USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::List) => {
            atomos_output::answer(&listed());
            ExitCode::SUCCESS
        }
        Ok(Command::Synthetic { scale, into }) => match synthetic::write(scale, &into) {
            Ok(files) => {
                atomos_output::answer(&format!(
                    "the synthetic project at scale {scale}: {files} files in {}\n",
                    into.display()
                ));
                ExitCode::SUCCESS
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                ExitCode::FAILURE
            }
        },
        Ok(Command::Measure {
            atomos,
            into,
            rounds,
        }) => match synthetic::measured(&atomos, (&synthetic::SCALES, rounds), &into) {
            Ok(points) => {
                atomos_output::answer(&synthetic::said(&points));
                ExitCode::SUCCESS
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                ExitCode::FAILURE
            }
        },
        Ok(Command::Run(asked)) => {
            // Noted, as the driver notes them, so that a run asked to end
            // ends its runs' groups first; where the kernel would not take
            // the handlers, a signal ends the bench as it ends any program
            // (task.rs, `noted`).
            let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
            match compare(&asked, &output) {
                Ok(code) => code,
                Err(error) => {
                    output.error(&atomos_error::said(&error));
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// The scenarios, a line each: name, project, what it starts from, what
/// it measures, and what it waits for.
#[must_use]
pub fn listed() -> String {
    let mut said = String::new();
    for scenario in &scenario::ALL {
        let measured = scenario
            .arguments(Path::new("<cache>"), Lock::Taken)
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            said,
            "{:<22} examples/{:<16} {:<14} atomos {measured}{}",
            scenario.name,
            scenario.project,
            start_word(scenario.start),
            scenario
                .outstanding
                .map_or_else(String::new, |outstanding| format!(
                    "\n{:<22} not measured until {}: {}",
                    "", outstanding.carrier, outstanding.why
                )),
        );
    }
    said
}

/// How a start is written.
fn start_word(start: Start) -> &'static str {
    match start {
        Start::Pool => "cold",
        Start::Full => "warm",
        Start::ArchiveMoved => "archive-moved",
        Start::KernelUpdated => "kernel-updated",
    }
}

/// Why a comparison could not go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A version's programs are not where they are looked for.
    #[error(
        "{} is not there: the {arm} version's programs are built as a release builds them, \
         into its checkout's target/release (the effect stage, or `{}`)",
        path.display(),
        atomos_programs::BUILT_BY
    )]
    Unbuilt {
        /// Which version.
        arm: &'static str,
        /// What was looked for.
        path: PathBuf,
    },
    /// A file or directory of the bench's could not be made, read or
    /// removed.
    #[error("{} could not be {what}", path.display())]
    File {
        /// It.
        path: PathBuf,
        /// What was done to it.
        what: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A program the bench runs to prepare could not run, or failed.
    #[error("{said} failed: {why}")]
    Prepared {
        /// The program and its arguments.
        said: String,
        /// What it said, or how it ended.
        why: String,
    },
    /// A program could not be started or waited for.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// The directory asked for holds something already.
    #[error("{} holds something already: the bench writes into a directory of its own", .0.display())]
    Occupied(PathBuf),
    /// The file system of the directory asked for has too little room.
    #[error(
        "{} has {} GiB free, and the bench's {seeds} seed(s) and a run's copy need {} GiB \
         there: a directory on the machine's large disk, never one on its system disk",
        into.display(),
        room / GIB,
        need / GIB
    )]
    Cramped {
        /// The directory.
        into: PathBuf,
        /// Its file system's room, in bytes.
        room: u64,
        /// The seeds the run makes.
        seeds: usize,
        /// What they and a run's copy need, in bytes.
        need: u64,
    },
    /// What `df` said of the directory asked for does not read.
    #[error("df says no room of {} as `--output=avail` writes it: {said:?}", into.display())]
    Roomless {
        /// The directory.
        into: PathBuf,
        /// What it said.
        said: String,
    },
    /// The kernel's accounts a run's load is measured by could not be read.
    #[error(
        "the kernel's accounts -- /proc/self/stat, /proc/stat, /proc/loadavg -- do not read as \
         proc(5) writes them"
    )]
    Unaccounted,
    /// The candidate's table of budgets does not read, or holds a shift
    /// spent.
    #[error(transparent)]
    Bounds(#[from] bounds::Error),
    /// A scenario measured has no row of its shift in the candidate's
    /// table of budgets.
    #[error(
        "{scenario} has no row of its shift, bench:{scenario}, in {}: the bench judges a \
         scenario by its row alone",
        table.display()
    )]
    Unbudgeted {
        /// The scenario.
        scenario: &'static str,
        /// The table.
        table: PathBuf,
    },
    /// The archive could not be served.
    #[error(transparent)]
    Archive(#[from] archive::Error),
    /// The candidate's copy of a project could not be operated.
    #[error("the candidate's examples/{project} could not be operated")]
    Operated {
        /// The project.
        project: &'static str,
        /// Why.
        #[source]
        source: operator::Unoperated,
    },
    /// A run's timeline is there and does not read: that run failed.
    #[error("{} does not read", path.display())]
    Timeline {
        /// The timeline.
        path: PathBuf,
        /// Why.
        #[source]
        source: timeline::Unread,
    },
}

/// A file error, named.
fn file(path: &Path, what: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File { path, what, source }
}

/// One of the two versions: no `Debug`, which would print its passphrase
/// (§5d.48).
#[derive(Clone)]
struct Arm {
    /// `before` or `candidate`.
    word: &'static str,
    /// Its checkout.
    checkout: PathBuf,
    /// Its `atomos`.
    atomos: PathBuf,
    /// Its own directory under the bench's.
    work: PathBuf,
    /// The archive its runs fetch through: the value of their
    /// `http_proxy`.
    proxy: String,
    /// The passphrase of the administrator's key of an operated project,
    /// drawn for the bench's run.
    passphrase: String,
}

/// One measured run.
#[derive(Debug, Clone)]
struct Measurement {
    /// Its wall time, in seconds.
    wall: f64,
    /// What it took of the machine, and shared it with.
    host: host::Shared,
    /// Its timeline, summed by phase.
    phases: Vec<(String, f64)>,
    /// Its timeline's steps and spans.
    timed: Vec<timeline::Timed>,
}

impl Measurement {
    /// The outcomes of its build's steps: the steps of the plan -- the
    /// stages around them run in every build.
    fn steps(&self) -> impl Iterator<Item = &str> {
        self.timed
            .iter()
            .filter(|timed| timed.phase == "step")
            .filter_map(|timed| timed.outcome.as_deref())
    }

    /// The steps whose result the cache held: the cache's hit rate
    /// (decision 0059's stage 3), and so the work a run did.
    fn cached(&self) -> usize {
        self.steps().filter(|outcome| *outcome == "cached").count()
    }
}

/// How a scenario came out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Came {
    /// Compared, and not slower than its row's shift.
    Held,
    /// Compared, and slower.
    Slower,
    /// The candidate's run failed.
    Failed,
    /// Not compared: why, one of the fixed causes below.
    LeftOut(String),
}

/// The causes a scenario is not compared for, as `left-out.tsv` and the
/// bench stage's skips say them: a fixed set (docs/ci.md), each a skip the
/// owner consents to or not (Q-322). The version before could not run it --
/// no example of it, no seed, or a run that failed.
const BEFORE_FAILED: &str = "the version before could not run it";
/// Neither version could be seeded for it.
const UNSEEDED: &str = "neither version could be seeded for it";
/// The archive moved between the two versions' seeds.
const ARCHIVE_MOVED: &str = "the archive moved between the two versions' seeds";
/// A test whose claims did not all hold: its runs did unlike work.
const CLAIMS_FAILED: &str = "measured, not judged: not every claim of its test held";
/// Runs of one version that found the cache unlike each other.
const CACHE_DIFFERED: &str =
    "measured, not judged: the runs of one version found the cache differently";

/// Whether a scenario's runs are its first, or measured again to confirm
/// that it is slower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Its first runs.
    First,
    /// As many again, numbered on after the first.
    Again,
}

impl Pass {
    /// How `verdicts.tsv` writes it.
    fn word(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Again => "again",
        }
    }
}

/// What every scenario of a comparison is measured with.
struct Judging<'a> {
    /// The two versions.
    arms: &'a [Arm; 2],
    /// Their seeds.
    seeded: &'a Seeded,
    /// What was asked.
    asked: &'a Asked,
    /// Where it is said.
    output: &'a Output,
}

impl Judging<'_> {
    /// The runs a version of `scenario`.
    fn rounds(&self, scenario: &Scenario) -> usize {
        match scenario.rounds {
            Rounds::Asked => self.asked.rounds,
            Rounds::Warm => self.asked.warm_rounds,
        }
    }
}

/// The comparison `asked` for: its status.
fn compare(asked: &Asked, output: &Output) -> Result<ExitCode, Error> {
    let chosen: Vec<&'static Scenario> = if asked.scenarios.is_empty() {
        scenario::ALL.iter().collect()
    } else {
        scenario::ALL
            .iter()
            .filter(|scenario| asked.scenarios.iter().any(|name| name == scenario.name))
            .collect()
    };
    let mut arms = [
        arm("before", &asked.before, &asked.into)?,
        arm("candidate", &asked.candidate, &asked.into)?,
    ];
    let runnable: Vec<&'static Scenario> = chosen
        .iter()
        .copied()
        .filter(|scenario| scenario.outstanding.is_none())
        .collect();
    let planned = planned(&chosen, asked)?;
    emptied(asked, seeds(&runnable) * arms.len())?;
    let store = asked.into.join("archive");
    let archive = archive::Archive::served(&store)?;
    let passphrase = drawn()?;
    for arm in &mut arms {
        arm.proxy = archive.proxy();
        arm.passphrase.clone_from(&passphrase);
    }
    output.note(&format!(
        "the machine: {}; {}",
        host::machine(),
        if asked.before == asked.candidate {
            "the same version twice: the bench's own noise"
        } else {
            "the version before and the candidate, in turn"
        }
    ));
    for arm in &arms {
        for project in projects(&runnable) {
            if let Some(why) = laid_out(arm, project, &runnable, &asked.into.join("keys"))? {
                output.note(&format!(
                    "the {} version's scenarios of examples/{project} are not measured: {why}",
                    arm.word
                ));
            }
        }
    }
    let seeded = seeded(&arms, &runnable, asked.deadline, output)?;
    let judging = Judging {
        arms: &arms,
        seeded: &seeded,
        asked,
        output,
    };
    let mut came = Vec::new();
    let mut rows = Rows::default();
    for plan in &planned {
        let (scenario, bound) = match plan {
            Planned::Waiting(scenario, outstanding) => {
                output.note(&format!(
                    "{}: not measured until {}: {}",
                    scenario.name, outstanding.carrier, outstanding.why
                ));
                rows.outstanding(scenario.name, *outstanding);
                rows.written(&asked.into)?;
                continue;
            }
            Planned::Measured(scenario, bound) => (*scenario, bound),
        };
        let outcome = confirmed((scenario, bound), &judging, &mut rows)?;
        if let Came::LeftOut(cause) = &outcome {
            rows.left(scenario.name, cause);
        }
        came.push(outcome);
        // Written after each scenario, so that a bench ended early keeps
        // every run it made.
        rows.written(&asked.into)?;
    }
    let (fetched, kept) = archive.counted();
    output.note(&format!(
        "the archive: {fetched} file(s) fetched from it once, {kept} answer(s) given from what \
         was kept"
    ));
    drop(archive);
    // The seeds and the archive's copy, gigabytes each, are the runs'
    // alone, and the administrators' keys the run's; the runs' logs and
    // timelines stay.
    for place in [
        arms[0].work.join("seeds"),
        arms[1].work.join("seeds"),
        arms[0].work.join("operator"),
        arms[1].work.join("operator"),
        store,
    ] {
        if place.exists() {
            std::fs::remove_dir_all(&place).map_err(file(&place, "removed"))?;
        }
    }
    Ok(status(&came))
}

/// A scenario chosen: one that waits for a row of the roadmap, or one
/// measured, with the bound its row of the candidate's table gives it.
enum Planned {
    /// Not measured until its row lands.
    Waiting(&'static Scenario, scenario::Outstanding),
    /// Measured, and judged by its bound.
    Measured(&'static Scenario, bounds::Bounded),
}

/// The scenarios `chosen`, each with its bound read from the candidate's
/// table of budgets where it is measured.
///
/// # Errors
///
/// The table not read, or a scenario measured that has no row of it.
fn planned(chosen: &[&'static Scenario], asked: &Asked) -> Result<Vec<Planned>, Error> {
    let table = asked.candidate.join(atomos_conformance::budgets::LIST);
    let bounded = bounds::read(&table, asked.base.as_deref())?;
    chosen
        .iter()
        .map(|&scenario| match scenario.outstanding {
            Some(outstanding) => Ok(Planned::Waiting(scenario, outstanding)),
            None => bounded
                .get(scenario.name)
                .cloned()
                .map(|bound| Planned::Measured(scenario, bound))
                .ok_or_else(|| Error::Unbudgeted {
                    scenario: scenario.name,
                    table: table.clone(),
                }),
        })
        .collect()
}

/// The status of a comparison whose scenarios came out as `came` says.
fn status(came: &[Came]) -> ExitCode {
    if came
        .iter()
        .any(|came| matches!(came, Came::Slower | Came::Failed))
    {
        ExitCode::FAILURE
    } else if came.iter().any(|came| matches!(came, Came::LeftOut(_))) {
        ExitCode::from(LEFT_OUT_STATUS)
    } else {
        ExitCode::SUCCESS
    }
}

/// `scenario` measured, and measured again where it came out slower: slower
/// only where both runs of it say so, so that one run's chance does not hold
/// a release.
fn confirmed(
    (scenario, bound): (&'static Scenario, &bounds::Bounded),
    judging: &Judging<'_>,
    rows: &mut Rows,
) -> Result<Came, Error> {
    let first = measured_scenario((scenario, bound), judging, Pass::First, rows)?;
    if first != Came::Slower {
        return Ok(first);
    }
    judging.output.note(&format!(
        "{}: slower in processor time -- measured again, as many rounds more, before it fails",
        scenario.name
    ));
    Ok(
        match measured_scenario((scenario, bound), judging, Pass::Again, rows)? {
            Came::Held => {
                judging.output.note(&format!(
                    "{}: not slower when measured again: the first runs' chance, and held",
                    scenario.name
                ));
                Came::Held
            }
            again => again,
        },
    )
}

/// A gibibyte, in bytes.
const GIB: u64 = 1 << 30;

/// The room one seed is counted as unless `--seed-room` says otherwise, a
/// project's cache with everything fetched and its images, and so a run's
/// copy of it: 13 GB held four seeds -- the studio and the office, each
/// version's -- on atomos-build5 on 2026-12-23, when they filled a system
/// disk of 32 GB. Six gibibytes, with room to spare for a project that
/// grows.
const SEED_ROOM: u64 = 6 * GIB;

/// The seeds `scenarios` are measured from, in one version: each project's
/// build, and its tested build where a scenario tests.
fn seeds(scenarios: &[&'static Scenario]) -> usize {
    let mut seeds: Vec<String> = scenarios
        .iter()
        .flat_map(|scenario| [scenario.project.to_owned(), scenario.seed()])
        .collect();
    seeds.sort_unstable();
    seeds.dedup();
    seeds.len()
}

/// The room on the file system of `into`, as `df` says it.
fn room(into: &Path) -> Result<u64, Error> {
    let said = Program::new("df")
        .args(["--output=avail", "--block-size=1", "--"])
        .arg(into)
        .output(Duration::from_secs(60))?;
    let text = String::from_utf8_lossy(&said.output).into_owned();
    host::room_of(&text)
        .filter(|_| said.exit.success())
        .ok_or_else(|| Error::Roomless {
            into: into.to_owned(),
            said: text + &String::from_utf8_lossy(&said.errors),
        })
}

/// The directory `asked` names made, and found empty and with room for
/// `seeds` seeds, before anything is written into it.
fn emptied(asked: &Asked, seeds: usize) -> Result<(), Error> {
    std::fs::create_dir_all(&asked.into).map_err(file(&asked.into, "made"))?;
    if std::fs::read_dir(&asked.into)
        .map_err(file(&asked.into, "read"))?
        .next()
        .is_some()
    {
        return Err(Error::Occupied(asked.into.clone()));
    }
    roomy(&asked.into, (room(&asked.into)?, asked.seed_room), seeds)
}

/// Whether the room on the file system of `into`, `room` bytes, holds
/// `seeds` seeds of `seed_room` bytes and one run's copy of one: a refusal
/// before anything is laid out, where it does not, rather than a disk
/// filled under every other user of it.
fn roomy(into: &Path, (room, seed_room): (u64, u64), seeds: usize) -> Result<(), Error> {
    let copies = u64::try_from(seeds).map_or(u64::MAX, |seeds| seeds.saturating_add(1));
    let need = seed_room.saturating_mul(copies);
    if room < need {
        return Err(Error::Cramped {
            into: into.to_owned(),
            room,
            seeds,
            need,
        });
    }
    Ok(())
}

/// The version `word` at `checkout`, its programs looked for.
fn arm(word: &'static str, checkout: &Path, into: &Path) -> Result<Arm, Error> {
    let atomos = checkout.join("target/release/atomos");
    if !atomos.is_file() {
        return Err(Error::Unbuilt {
            arm: word,
            path: atomos,
        });
    }
    Ok(Arm {
        word,
        checkout: checkout.to_owned(),
        atomos,
        work: into.join(word),
        proxy: String::new(),
        passphrase: String::new(),
    })
}

/// A passphrase drawn for the bench's run: 128 bits of the kernel's
/// random numbers, written as a number of 39 decimal digits.
fn drawn() -> Result<String, Error> {
    let source = Path::new("/dev/urandom");
    let mut bytes = [0_u8; 16];
    std::io::Read::read_exact(
        &mut File::open(source).map_err(file(source, "read"))?,
        &mut bytes,
    )
    .map_err(file(source, "read"))?;
    Ok(format!("{:039}", u128::from_le_bytes(bytes)))
}

/// Where the administrator's key of a version's operated `project` is: in
/// the version's own directory of the run.
fn operator_key(arm: &Arm, project: &str) -> PathBuf {
    arm.work.join("operator").join(project).join("id_atomos")
}

/// The projects `scenarios` measure, each once, in their order.
fn projects(scenarios: &[&'static Scenario]) -> Vec<&'static str> {
    let mut projects: Vec<&'static str> = Vec::new();
    for scenario in scenarios {
        if !projects.contains(&scenario.project) {
            projects.push(scenario.project);
        }
    }
    projects
}

/// Where a version's copy of `project` is.
fn project_of(arm: &Arm, project: &str) -> PathBuf {
    arm.work.join("projects").join(project)
}

/// A version's copy of `project`, from its own checkout, with the keys
/// every build signs with -- the same for both versions, made once in
/// `keys` as `atomos init` makes a machine's (the manual's "The keys of a
/// build", "Signed for Secure Boot") -- the settings files its scenarios
/// write, and operated where its scenarios are: why not, where the version has no such project
/// or the version before could not be operated.
fn laid_out(
    arm: &Arm,
    project: &'static str,
    scenarios: &[&'static Scenario],
    keys: &Path,
) -> Result<Option<String>, Error> {
    let source = arm.checkout.join("examples").join(project);
    if !source.is_dir() {
        return Ok(Some(format!("it has no examples/{project}")));
    }
    let copy = project_of(arm, project);
    let projects = arm.work.join("projects");
    std::fs::create_dir_all(&projects).map_err(file(&projects, "made"))?;
    prepared(&Program::new("cp").arg("-a").arg(&source).arg(&copy))?;
    let mut machines: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&copy).map_err(file(&copy, "read"))? {
        let name = entry.map_err(file(&copy, "read"))?.file_name();
        machines.extend(
            name.to_str()
                .and_then(|name| name.strip_suffix(".atomos.yaml"))
                .map(str::to_owned),
        );
    }
    for machine in machines {
        let made = keys.join(project).join(&machine);
        if !made.join("pcr-policy.key").exists() {
            signing_keys(&made)?;
        }
        let into = copy.join("atomos.project.keys");
        std::fs::create_dir_all(&into).map_err(file(&into, "made"))?;
        prepared(
            &Program::new("cp")
                .arg("-a")
                .arg(&made)
                .arg(into.join(&machine)),
        )?;
    }
    // The project's scenarios asked for, and its seed's, which every one
    // of them starts from whether it was asked for or not.
    let ours: Vec<&'static Scenario> = scenarios
        .iter()
        .copied()
        .filter(|scenario| scenario.project == project)
        .chain(scenario::seeding(project))
        .collect();
    for scenario in &ours {
        if let scenario::Measured::Build {
            settings: Some((name, text)),
            ..
        } = scenario.measured
        {
            let path = copy.join(name);
            std::fs::write(&path, text).map_err(file(&path, "written"))?;
        }
    }
    let Some(operation) = ours.iter().find_map(|scenario| scenario.operated) else {
        return Ok(None);
    };
    let operated = operator::Operator {
        atomos: &arm.atomos,
        project: &copy,
        key: &operator_key(arm, project),
        passphrase: &arm.passphrase,
        strict: arm.word == "candidate",
    }
    .operated(operation);
    match operated {
        Ok(()) => Ok(None),
        Err(source) if arm.word == "candidate" => Err(Error::Operated { project, source }),
        // The version before asked for what the candidate's data does not
        // answer: its copy removed, so that nothing of it is seeded.
        Err(why) => {
            std::fs::remove_dir_all(&copy).map_err(file(&copy, "removed"))?;
            Ok(Some(format!(
                "it could not be operated: {}",
                atomos_error::said(&why)
            )))
        }
    }
}

/// A machine's two signing keys in `keys`, as `atomos init` makes them: the
/// db key, RSA-2048 as PKCS #8, its certificate self-signed beside it, and
/// the PCR policy key, RSA-2048 of the exponent 65537 (OpenSSL's own).
fn signing_keys(keys: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(keys).map_err(file(keys, "made"))?;
    let rsa = |name: &str| {
        Program::new("openssl")
            .args(["genpkey", "-quiet", "-algorithm", "RSA"])
            .args(["-pkeyopt", "rsa_keygen_bits:2048", "-out"])
            .arg(keys.join(name))
    };
    prepared(&rsa("secure-boot-db.key"))?;
    prepared(
        &Program::new("openssl")
            .args(["req", "-quiet", "-new", "-x509", "-key"])
            .arg(keys.join("secure-boot-db.key"))
            .args(["-subj", "/CN=atomos bench", "-days", "3650", "-out"])
            .arg(keys.join("secure-boot-db.crt")),
    )?;
    prepared(&rsa("pcr-policy.key"))?;
    prepared(&Program::new("chmod").arg("-R").arg("go=").arg(keys))
}

/// A program of the bench's preparation run to its end: an error where it
/// failed.
fn prepared(program: &Program) -> Result<(), Error> {
    let said = program.output(Duration::from_secs(600))?;
    if said.exit.success() {
        return Ok(());
    }
    Err(Error::Prepared {
        said: program.said(),
        why: String::from_utf8_lossy(&said.errors).trim().to_owned(),
    })
}

/// The seeds a comparison's scenarios start from.
#[derive(Debug, Default)]
struct Seeded {
    /// By seed name and version, where its cache is.
    seeds: Vec<(String, &'static str, PathBuf)>,
    /// The projects whose two versions' builds pinned unlike states of the
    /// archive, and so were not kept.
    moved: Vec<&'static str>,
}

/// Every seed `scenarios` start from, made for each version, the versions
/// in turn. A project's build first, which a tested seed is made from; and
/// the two versions' builds of a project kept only where their lock lists
/// pin one state of the archive, where both name theirs.
fn seeded(
    arms: &[Arm; 2],
    scenarios: &[&'static Scenario],
    deadline: Duration,
    output: &Output,
) -> Result<Seeded, Error> {
    let mut needed: Vec<&'static Scenario> = Vec::new();
    for scenario in scenarios {
        let wanted = scenario::seeding(scenario.project)
            .into_iter()
            .chain(scenario.tests().then_some(*scenario));
        for wanted in wanted {
            if !needed.iter().any(|known| known.seed() == wanted.seed()) {
                needed.push(wanted);
            }
        }
    }
    needed.sort_by_key(|scenario| scenario.tests());
    let mut seeds: Vec<(String, &'static str, PathBuf)> = Vec::new();
    let mut moved: Vec<&'static str> = Vec::new();
    for scenario in needed {
        for arm in arms {
            let seed = arm.work.join("seeds").join(scenario.seed());
            let built = seeds
                .iter()
                .find(|(name, word, _)| name == scenario.project && *word == arm.word)
                .map(|(_, _, built)| built.clone());
            match (scenario.tests(), built) {
                // Its project, or the project's build, is missing: said.
                _ if !project_of(arm, scenario.project).is_dir() => continue,
                (true, None) => continue,
                (true, Some(built)) => copied(&built, &seed, |_| true)?,
                (false, _) => std::fs::create_dir_all(&seed).map_err(file(&seed, "made"))?,
            }
            let directory = arm.work.join("seeding").join(scenario.seed());
            let (measured, ended) = ran(
                arm,
                (scenario, Lock::Written),
                (&seed, &directory),
                deadline,
            )?;
            if let Ended::Failed(why) = ended {
                output.note(&format!(
                    "{} could not be seeded for the {} version: {why}",
                    scenario.seed(),
                    arm.word
                ));
                continue;
            }
            output.note(&format!(
                "{} seeded for the {} version in {:.1} s, everything fetched (said, never judged)",
                scenario.seed(),
                arm.word,
                measured.wall
            ));
            seeds.push((scenario.seed(), arm.word, seed));
        }
        let [before, candidate] = arms
            .each_ref()
            .map(|arm| archive_of(&project_of(arm, scenario.project)));
        if let (Some(before), Some(candidate)) = (before, candidate)
            && before != candidate
        {
            output.note(&format!(
                "{}: the archive moved between the two versions' builds -- {before} and \
                 {candidate} pinned -- so that neither is compared",
                scenario.project
            ));
            seeds.retain(|(name, _, _)| *name != scenario.seed());
            moved.push(scenario.project);
        }
    }
    Ok(Seeded { seeds, moved })
}

/// The state of the archive the lock list of the project at `project`
/// pins, its `archive` line: none where it names none.
fn archive_of(project: &Path) -> Option<String> {
    std::fs::read_to_string(project.join("atomos.project.lock"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("archive "))
        .map(str::to_owned)
}

/// The entries of `from` that `keep` keeps, copied into `into`, a
/// directory made for them, as copies sharing their blocks where the file
/// system can (`cp --reflink=auto`): a seed's cache is gigabytes, and every
/// run takes one.
fn copied(from: &Path, into: &Path, keep: impl Fn(&str) -> bool) -> Result<(), Error> {
    std::fs::create_dir_all(into).map_err(file(into, "made"))?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(from).map_err(file(from, "read"))? {
        let entry = entry.map_err(file(from, "read"))?;
        if entry.file_name().to_str().is_some_and(&keep) {
            entries.push(entry.path());
        }
    }
    entries.sort();
    prepared(
        &Program::new("cp")
            .args(["-a", "--reflink=auto"])
            .args(&entries)
            .arg(into),
    )
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ended {
    /// It did all its work, and exited 0.
    Done,
    /// A test that asked every claim, not every one of which held: its work
    /// done, its claims the effect stage's to judge.
    Claimed,
    /// It failed: why, said.
    Failed(String),
}

impl Ended {
    /// How it is written in `runs.tsv`.
    fn word(&self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Claimed => "claims-failed",
            Self::Failed(_) => "failed",
        }
    }
}

/// One run of `scenario` by `arm`, its lock list as `lock` says, its cache
/// at `cache`, its log and timeline in `directory`, ended at `deadline`:
/// what it measured, and how it ended.
fn ran(
    arm: &Arm,
    (scenario, lock): (&Scenario, Lock),
    (cache, directory): (&Path, &Path),
    deadline: Duration,
) -> Result<(Measurement, Ended), Error> {
    std::fs::create_dir_all(directory).map_err(file(directory, "made"))?;
    let log_path = directory.join("said.log");
    let log = File::create(&log_path).map_err(file(&log_path, "made"))?;
    let timings = directory.join("timeline.json");
    // Its plain-HTTP fetches through the bench's archive, whatever the
    // machine spares from its proxies.
    let mut program = Program::new(&arm.atomos)
        .args(scenario.arguments(cache, lock))
        .current_dir(project_of(arm, scenario.project))
        .env(atomos_output::timeline::VARIABLE, &timings)
        .env("http_proxy", &arm.proxy)
        .env_remove("no_proxy")
        .env_remove("NO_PROXY");
    // An operated project's every command, as its administrator.
    if scenario.operated.is_some() {
        program = program
            .env("ATOMOS_ADMIN_KEY", operator_key(arm, scenario.project))
            .input(format!("{}\n", arm.passphrase));
    }
    let before = host::now().ok_or(Error::Unaccounted)?;
    let mut started = program.start(&log, None)?;
    let finished = started.finished(deadline, None);
    // To its end, however late the look that learnt it.
    let took = started.elapsed();
    let after = host::now().ok_or(Error::Unaccounted)?;
    let own = started.account().and_then(host::own_of);
    // A run past its deadline is its version's failure; anything else
    // that kept it from running, the bench's.
    let exit = match finished {
        Err(error @ process::Error::Overran { .. }) => Err(atomos_error::said(&error)),
        other => Ok(other?),
    };
    // Its own account, read before it was reaped: what it took of the
    // processors, and its children; a run that overran was ended, and
    // took what it took.
    let cpu = if exit.is_ok() {
        own.ok_or(Error::Unaccounted)?
    } else {
        own.unwrap_or_default()
    };
    // None where the version knows no timeline yet: its runs are timed
    // whole.
    let text = match std::fs::read_to_string(&timings) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        read => read.map_err(file(&timings, "read"))?,
    };
    let read = timeline::read(&text).map_err(|source| Error::Timeline {
        path: timings.clone(),
        source,
    });
    let timed = read.as_ref().map_or_else(|_| Vec::new(), Clone::clone);
    let ended = match (exit, read) {
        (Err(why), _) => Ended::Failed(why),
        (Ok(_), Err(error)) => Ended::Failed(atomos_error::said(&error)),
        (Ok(exit), Ok(_)) if exit.success() => Ended::Done,
        (Ok(exit), Ok(_)) if completed(scenario, exit, &timed) => Ended::Claimed,
        (Ok(exit), Ok(_)) => Ended::Failed(format!(
            "it ended with status {}, as {} says",
            exit.status(),
            log_path.display()
        )),
    };
    Ok((
        Measurement {
            wall: took.as_secs_f64(),
            host: host::shared(before, after, took, cpu),
            phases: timeline::by_phase(&timed),
            timed,
        },
        ended,
    ))
}

/// Whether a run that did not exit 0 did all its work all the same: a
/// test that asked every claim, of which not every one held. Its exit
/// status says the claims (the manual's "How a machine is tested"), which are the effect
/// stage's to judge. Known by its timeline: its test's route whole, and no
/// step of it failed.
fn completed(scenario: &Scenario, exit: process::Exit, timed: &[timeline::Timed]) -> bool {
    scenario.tests()
        && exit == process::Exit::Code(1)
        && timed
            .iter()
            .any(|event| event.phase == "route" && event.name.starts_with("Test "))
        && timed
            .iter()
            .all(|event| event.outcome.as_deref() != Some("failed"))
}

/// What the runs said, kept for the files the bench writes.
#[derive(Debug, Default)]
struct Rows {
    /// `runs.tsv`: a run a line.
    runs: String,
    /// `phases.tsv`: a step of a run a line.
    phases: String,
    /// `verdicts.tsv`: a scenario's measure a line.
    verdicts: String,
    /// `left-out.tsv`: a scenario not compared a line.
    left: String,
    /// `outstanding.tsv`: a scenario not measured a line, with the row of
    /// the roadmap it waits for.
    outstanding: String,
}

impl Rows {
    /// The files written into `into`.
    fn written(&self, into: &Path) -> Result<(), Error> {
        for (name, header, body) in [
            (
                "runs.tsv",
                "scenario\tversion\tround\twall_s\tcpu_s\tother_threads\tload1_at_start\tsteps\tcached\tended\n",
                &self.runs,
            ),
            (
                "phases.tsv",
                "scenario\tversion\tround\troute\tphase\tmodule\toutcome\tname\tbegan_s\ttook_s\n",
                &self.phases,
            ),
            (
                "verdicts.tsv",
                "scenario\tpass\tmeasure\tbefore_median_s\tcandidate_median_s\tfactor\tlow\t\
                 high\tconfidence\tleast\tverdict\tgate\n",
                &self.verdicts,
            ),
            ("left-out.tsv", "scenario\tcause\n", &self.left),
            (
                "outstanding.tsv",
                "scenario\tcarrier\twhy\n",
                &self.outstanding,
            ),
        ] {
            let path = into.join(name);
            std::fs::write(&path, format!("{header}{body}")).map_err(file(&path, "written"))?;
        }
        Ok(())
    }

    /// A scenario not compared, and why.
    fn left(&mut self, scenario: &str, cause: &str) {
        let _ = writeln!(self.left, "{scenario}\t{}", tsv(cause));
    }

    /// A scenario not measured, and the row it waits for.
    fn outstanding(&mut self, scenario: &str, outstanding: scenario::Outstanding) {
        let _ = writeln!(
            self.outstanding,
            "{scenario}\t{}\t{}",
            outstanding.carrier,
            tsv(outstanding.why)
        );
    }

    /// A run, and its timeline's steps.
    fn run(
        &mut self,
        (scenario, arm, round): (&str, &str, usize),
        run: &Measurement,
        ended: &Ended,
    ) {
        // The cache's hit rate (decision 0059's stage 3): the steps of the
        // build's plan, and those of them whose result the cache held.
        let _ = writeln!(
            self.runs,
            "{scenario}\t{arm}\t{round}\t{:.3}\t{:.2}\t{:.2}\t{:.2}\t{}\t{}\t{}",
            run.wall,
            run.host.cpu,
            run.host.others,
            run.host.load,
            run.steps().count(),
            run.cached(),
            ended.word()
        );
        for timed in &run.timed {
            let _ = writeln!(
                self.phases,
                "{scenario}\t{arm}\t{round}\t{}\t{}\t{}\t{}\t{}\t{:.6}\t{:.6}",
                tsv(&timed.route),
                tsv(&timed.phase),
                tsv(timed.module.as_deref().unwrap_or("-")),
                tsv(timed.outcome.as_deref().unwrap_or("-")),
                tsv(&timed.name),
                timed.began,
                timed.took
            );
        }
    }
}

/// A field of a tab-separated file: no tab or line end in it.
fn tsv(field: &str) -> String {
    field.replace(['\t', '\n', '\r'], " ")
}

/// How a scenario comes out where `arm` could not do its part: failed
/// where it is the candidate, else not compared.
fn fell(arm: &Arm) -> Came {
    if arm.word == "candidate" {
        Came::Failed
    } else {
        Came::LeftOut(BEFORE_FAILED.to_owned())
    }
}

/// The seeds of both versions `scenario` starts from: how it comes out
/// where either has none, or one without a place of the cache.
fn seeds_of(scenario: &Scenario, judging: &Judging<'_>) -> Result<Vec<PathBuf>, Came> {
    let (seeds, output) = (&judging.seeded.seeds, judging.output);
    let mut seeded: Vec<PathBuf> = Vec::new();
    for arm in judging.arms {
        let Some((_, _, seed)) = seeds
            .iter()
            .find(|(name, word, _)| *name == scenario.seed() && *word == arm.word)
        else {
            // A version alone without its seed is the one that fell; both
            // without theirs, nothing of either's doing can be told.
            let alone = seeds
                .iter()
                .any(|(name, word, _)| *name == scenario.seed() && *word != arm.word);
            output.note(&format!(
                "{}: not compared -- no seed of {}",
                scenario.name,
                if alone { arm.word } else { "either version" }
            ));
            let moved = judging.seeded.moved.contains(&scenario.project);
            return Err(match (alone, moved) {
                (true, _) => fell(arm),
                (false, true) => Came::LeftOut(ARCHIVE_MOVED.to_owned()),
                (false, false) => Came::LeftOut(UNSEEDED.to_owned()),
            });
        };
        if let Some(place) = scenario::PLACES
            .iter()
            .find(|place| !seed.join(place).exists())
        {
            output.note(&format!(
                "{}: not compared -- the {} version's cache has no {place}, which \
                 docs/build/cache.md names: {}",
                scenario.name,
                arm.word,
                seed.display()
            ));
            return Err(fell(arm));
        }
        seeded.push(seed.clone());
    }
    Ok(seeded)
}

/// The runs of one scenario, the versions in turn, each ended at the
/// deadline, compared: how it came out, its summary said. Its rounds are
/// numbered from nought, and on after the first where it is measured again.
fn measured_scenario(
    (scenario, bound): (&'static Scenario, &bounds::Bounded),
    judging: &Judging<'_>,
    pass: Pass,
    rows: &mut Rows,
) -> Result<Came, Error> {
    let (arms, output) = (judging.arms, judging.output);
    let seeded = match seeds_of(scenario, judging) {
        Ok(seeded) => seeded,
        Err(came) => return Ok(came),
    };
    let rounds = judging.rounds(scenario);
    let first = if pass == Pass::Again { rounds } else { 0 };
    let into = &judging.asked.into;
    let mut runs: [Vec<Measurement>; 2] = [Vec::new(), Vec::new()];
    let mut claimed = false;
    for round in first..first + rounds {
        // A B, then B A: whichever went first goes second the next round,
        // and as often as the other, the rounds being even.
        let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for index in order {
            let arm = &arms[index];
            let directory = into
                .join("runs")
                .join(scenario.name)
                .join(format!("{round}-{}", arm.word));
            let cache = directory.join("cache");
            let start = scenario.start;
            copied(&seeded[index], &cache, |place| {
                start.kept().map_or_else(
                    || !start.dropped().contains(&place),
                    |kept| kept.contains(&place),
                )
            })?;
            let ran = ran(
                arm,
                (scenario, Lock::Taken),
                (&cache, &directory),
                judging.asked.deadline,
            );
            std::fs::remove_dir_all(&cache).map_err(file(&cache, "removed"))?;
            let (measured, ended) = ran?;
            rows.run((scenario.name, arm.word, round), &measured, &ended);
            match ended {
                Ended::Done => {}
                Ended::Claimed => claimed = true,
                Ended::Failed(why) => {
                    output.note(&format!(
                        "{}: the {} version's run {round} failed: {why}",
                        scenario.name, arm.word
                    ));
                    return Ok(fell(arm));
                }
            }
            runs[index].push(measured);
        }
    }
    if let Some(came) = unjudged(scenario, (arms, &runs, claimed), (into, output)) {
        return Ok(came);
    }
    Ok(judged(scenario, &runs, (bound, pass), (output, rows)))
}

/// Why runs of `scenario` compare nothing, where they do not: a test whose
/// claims did not all hold (`claimed`), or runs of one version that found
/// the cache unlike each other.
fn unjudged(
    scenario: &Scenario,
    (arms, runs, claimed): (&[Arm; 2], &[Vec<Measurement>; 2], bool),
    (into, output): (&Path, &Output),
) -> Option<Came> {
    let at = into.join("runs").join(scenario.name);
    if claimed {
        // A test stops at its first claim that does not hold: such runs did
        // less than the others, and their times compare nothing.
        output.note(&format!(
            "{}: measured, not judged -- not every claim held in every run (the effect \
             stage's to judge), and a test that stops early did less: {}",
            scenario.name,
            at.display()
        ));
        return Some(Came::LeftOut(CLAIMS_FAILED.to_owned()));
    }
    // Runs of one version that found the cache unlike each other did unlike
    // work -- a prober built in one and taken in another -- and their times
    // compare nothing.
    let arm = arms.iter().zip(runs).find_map(|(arm, runs)| {
        let mut cached = runs.iter().map(Measurement::cached);
        let first = cached.next();
        cached.any(|count| Some(count) != first).then_some(arm.word)
    })?;
    output.note(&format!(
        "{}: measured, not judged -- the {arm} version's runs found the cache differently, \
         and so did unlike work: {}",
        scenario.name,
        at.display()
    ));
    Some(Came::LeftOut(CACHE_DIFFERED.to_owned()))
}

/// What a run is judged by: its wall time, or its processor time.
type Measure = fn(&Measurement) -> f64;

/// A scenario's runs compared and said: slower where the time its row of
/// the table of budgets names, `bound`, is beyond the row's shift; the
/// other time said beside it, with its interval, and never judged
/// (measurement 0191: on a shared machine the wall time varies with the
/// others' load far beyond what a change shows).
fn judged(
    scenario: &Scenario,
    runs: &[Vec<Measurement>; 2],
    (bound, pass): (&bounds::Bounded, Pass),
    (output, rows): (&Output, &mut Rows),
) -> Came {
    let mut summary = Summary::new(match pass {
        Pass::First => format!("Bench {}", scenario.name),
        Pass::Again => format!("Bench {}, measured again", scenario.name),
    });
    let mut came = Came::Held;
    let mut used = None;
    let measures: [(&str, Measure, bool); 2] = [
        ("wall", |run| run.wall, !bound.processor),
        ("cpu", |run| run.host.cpu, bound.processor),
    ];
    for (measure, of, gates) in measures {
        let [before, candidate] =
            [0, 1].map(|index| runs[index].iter().map(of).collect::<Vec<f64>>());
        // None where a run took nought, which only a program that waits and
        // does nothing takes of the processor: said, not judged.
        let shift = compared(&before, &candidate, CONFIDENCE).ok();
        let verdict = shift.map(|shift| shift.verdict(bound.least));
        // Where the row's own shift alone fails it, the shift accepted for
        // this release judges it, and says that it was needed.
        let accepted = bound
            .accepted
            .as_ref()
            .zip(shift)
            .filter(|_| matches!(verdict, Some(Verdict::Slower)))
            .map(|(accepted, shift)| (accepted, shift.verdict(accepted.least)));
        let gate = match (gates, verdict, accepted) {
            (false, ..) => "said",
            (true, Some(Verdict::Slower), Some((accepted, judged)))
                if !matches!(judged, Verdict::Slower) =>
            {
                used = Some(accepted);
                "accepted"
            }
            (true, Some(Verdict::Slower), _) => {
                came = Came::Slower;
                "slower"
            }
            (true, ..) => "held",
        };
        let word = verdict.map_or("unjudged", Verdict::word);
        let (before_median, candidate_median) = (median(&before), median(&candidate));
        let interval = shift.map_or(String::from("-\t-\t-\t-"), |shift| {
            format!(
                "{:.4}\t{:.4}\t{:.4}\t{:.4}",
                shift.factor, shift.low, shift.high, shift.confidence
            )
        });
        let _ = writeln!(
            rows.verdicts,
            "{}\t{}\t{measure}\t{before_median:.3}\t{candidate_median:.3}\t{interval}\t{:.2}\t\
             {word}\t{gate}",
            scenario.name,
            pass.word(),
            bound.least,
        );
        summary.row([
            measure.to_owned(),
            format!("{before_median:.2} s"),
            format!("{candidate_median:.2} s"),
            shift.map_or(String::from("a run took nought"), |shift| {
                format!(
                    "\u{d7}{:.3} [{:.3}, {:.3}]",
                    shift.factor, shift.low, shift.high
                )
            }) + " "
                + word
                + if gates { "" } else { " (said, not judged)" },
        ]);
    }
    if let Some(accepted) = used.filter(|_| came == Came::Held) {
        output.note(&format!(
            "{}: slower than its own shift of {:.0} %, and held within the {:.0} % ci/budgets.tsv \
             accepts for this release by {}: {}",
            scenario.name,
            bound.least * 100.0,
            accepted.least * 100.0,
            accepted.justified,
            accepted.reason
        ));
    }
    let others: Vec<f64> = runs.iter().flatten().map(|run| run.host.others).collect();
    let loads: Vec<f64> = runs.iter().flatten().map(|run| run.host.load).collect();
    summary.section("The machine's other load over the runs");
    summary.row([
        "load".to_owned(),
        format!(
            "others kept {:.1} threads busy (median; {:.1} to {:.1}), load average {:.1} at \
             the runs' starts",
            median(&others),
            others.iter().copied().fold(f64::INFINITY, f64::min),
            others.iter().copied().fold(0.0, f64::max),
            median(&loads)
        ),
    ]);
    phases_said(runs, &mut summary);
    output.summary(&summary);
    came
}

/// The median of `values`, as every measure is said
/// ([`atomos_statistics::Sample::median`]): nought of none.
fn median(values: &[f64]) -> f64 {
    Sample::new(values).map_or(0.0, |sample| sample.median())
}

/// Each phase's median time for both versions, and the factor between
/// them: said, never judged.
fn phases_said(runs: &[Vec<Measurement>; 2], summary: &mut Summary) {
    let mut names: Vec<String> = Vec::new();
    for run in runs.iter().flatten() {
        for (phase, _) in &run.phases {
            if !names.contains(phase) {
                names.push(phase.clone());
            }
        }
    }
    if names.is_empty() {
        summary.row([
            "phases".to_owned(),
            "no timeline: a version that writes none".to_owned(),
        ]);
        return;
    }
    summary.section("Phases, median over the runs (said, not judged)");
    for name in names {
        let [before, candidate] = [0, 1].map(|index| {
            runs[index]
                .iter()
                .map(|run| {
                    run.phases
                        .iter()
                        .find(|(phase, _)| *phase == name)
                        .map_or(0.0, |(_, took)| *took)
                })
                .collect::<Vec<f64>>()
        });
        let factor = compared(&before, &candidate, CONFIDENCE).map_or_else(
            |_| "-".to_owned(),
            |shift| format!("\u{d7}{:.3}", shift.factor),
        );
        summary.row([
            name,
            format!("{:.2} s", median(&before)),
            format!("{:.2} s", median(&candidate)),
            factor,
        ]);
    }
}

#[cfg(test)]
mod tests {
    //! The bench run end to end on two planted versions of `atomos`, a
    //! shell script each that builds nothing, writes a timeline and sleeps
    //! as long as it is told: the comparison's verdicts, its files and its
    //! exit status held to the bench's definitions (roadmap M15.49).

    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{Asked, Command, Misused, read};

    /// Requirement: a version whose programs are not built is named with
    /// where they were looked for and the one command that builds them
    /// (decision 0318). Technique: a checkout with no target. Oracle:
    /// `atomos_programs::BUILT_BY`.
    #[test]
    fn a_version_not_built_is_said_with_the_command_that_builds_it() {
        let checkout = tempfile::tempdir().expect("a directory of the test's own");
        let refused = super::arm("before", checkout.path(), checkout.path())
            .err()
            .expect("not built");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} is not there: the before version's programs are built as a release builds \
                 them, into its checkout's target/release (the effect stage, or `{}`)",
                checkout.path().join("target/release/atomos").display(),
                atomos_programs::BUILT_BY
            )
        );
    }

    /// A planted `atomos`'s timeline: one step of the fetch phase.
    const TIMED: &str = r#"printf '[\n{"name":"Read package indexes","cat":"fetch","ph":"X","ts":0,"dur":%s,"pid":1,"tid":1,"args":{"route":"Build kiosk01","outcome":"ran"}}' 1000 > "$ATOMOS_TIMINGS""#;

    /// A timeline of two steps, the second's result the cache's.
    const CACHED: &str = r#"printf '[\n{"name":"Read package indexes","cat":"fetch","ph":"X","ts":0,"dur":1000,"pid":1,"tid":1,"args":{"route":"Build kiosk01","outcome":"ran"}},\n{"name":"Install packages","cat":"step","ph":"X","ts":1000,"dur":10,"pid":1,"tid":1,"args":{"route":"Build kiosk01","outcome":"cached","module":"kiosk"}}' > "$ATOMOS_TIMINGS""#;

    /// A timeline cut off inside its first event.
    const UNREADABLE: &str = r#"printf '[\n{' > "$ATOMOS_TIMINGS""#;

    /// Every place of the cache a build makes.
    const PLACES: &str =
        r#"mkdir -p "$cache/steps" "$cache/recipes" "$cache/packages" "$cache/blobs""#;

    /// A planted version of `atomos`: shell commands that write its
    /// timeline, make its cache's places, and end it. Each run's arguments
    /// are kept in its project's `asked.log`.
    #[derive(Clone)]
    struct Planted {
        /// Writes the timeline.
        timed: String,
        /// Makes the cache's places.
        made: String,
        /// Ends it.
        then: String,
    }

    impl Planted {
        /// One that sleeps `sleep` seconds and exits `status`.
        fn new(sleep: &str, status: u8) -> Self {
            Self {
                timed: TIMED.to_owned(),
                made: PLACES.to_owned(),
                then: format!("sleep {sleep}; exit {status}"),
            }
        }

        /// Its timeline written by `timed` instead.
        fn timed(mut self, timed: &str) -> Self {
            self.timed = timed.to_owned();
            self
        }

        /// Its places made by `made` instead.
        fn made(mut self, made: &str) -> Self {
            self.made = made.to_owned();
            self
        }

        /// Ended by `then` instead.
        fn then(mut self, then: &str) -> Self {
            self.then = then.to_owned();
            self
        }

        /// Keeping a processor busy for `count` turns of a loop before it
        /// ends: some fifty thousand a hundredth of a second, the kernel's
        /// tick.
        fn busy(mut self, count: u32) -> Self {
            self.then = format!(
                "i=0; while [ $i -lt {count} ]; do i=$((i + 1)); done; {}",
                self.then
            );
            self
        }

        /// Its checkout in `root`: its `atomos`, and the lobby's project.
        fn checkout(&self, root: &Path) -> PathBuf {
            let programs = root.join("target/release");
            std::fs::create_dir_all(&programs).expect("made");
            atomos_testkit::executable::write(
                programs.join("atomos"),
                format!(
                    "#!/bin/sh\n\
                     verb=$1; printf '%s\\n' \"$*\" >> asked.log\n\
                     cache=; while [ $# -gt 0 ]; do [ \"$1\" = --cache ] && cache=$2; shift; done\n\
                     {}\n{}\n{}\n",
                    self.timed, self.made, self.then
                ),
                0o755,
            );
            // The repository's own table of budgets, every scenario's
            // shift, which the candidate is judged by.
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::copy(
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv"),
                root.join(atomos_conformance::budgets::LIST),
            )
            .expect("the repository's table of budgets copied");
            let project = root.join("examples/lobby");
            std::fs::create_dir_all(&project).expect("made");
            std::fs::write(project.join("atomos.project.yaml"), "name: lobby\n").expect("written");
            std::fs::write(project.join("kiosk01.atomos.yaml"), "description: kiosk\n")
                .expect("written");
            root.to_owned()
        }
    }

    /// The bench run as a person runs it: its status, and the files it
    /// wrote, by name.
    fn benched(asked: &Asked) -> (u8, impl Fn(&str) -> String + use<>) {
        let base = asked
            .base
            .iter()
            .flat_map(|base| ["--base".to_owned(), base.clone()]);
        let arguments: Vec<String> = [
            "--before",
            &asked.before.display().to_string(),
            "--candidate",
            &asked.candidate.display().to_string(),
            "--into",
            &asked.into.display().to_string(),
            "--rounds",
            &asked.rounds.to_string(),
            "--warm-rounds",
            &asked.warm_rounds.to_string(),
            "--seed-room",
            &(asked.seed_room / super::GIB).to_string(),
        ]
        .iter()
        .map(|word| (*word).to_owned())
        .chain(
            asked
                .scenarios
                .iter()
                .flat_map(|name| ["--scenario".to_owned(), name.clone()]),
        )
        .chain(base)
        .collect();
        let into = asked.into.clone();
        (status(super::main(&arguments)), move |name: &str| {
            std::fs::read_to_string(into.join(name)).unwrap_or_default()
        })
    }

    /// An exit code as its number.
    fn status(code: std::process::ExitCode) -> u8 {
        [0, 1, 2, 3]
            .into_iter()
            .find(|status| code == std::process::ExitCode::from(*status))
            .expect("one of the bench's statuses")
    }

    fn asked(root: &Path, (before, candidate): (&Path, &Path), scenarios: &[&str]) -> Asked {
        Asked {
            before: before.to_owned(),
            candidate: candidate.to_owned(),
            into: root.join("into"),
            deadline: super::DEADLINE,
            rounds: 6,
            warm_rounds: 6,
            scenarios: scenarios.iter().map(|name| (*name).to_owned()).collect(),
            base: None,
            seed_room: 0,
        }
    }

    #[test]
    fn a_candidate_clearly_slower_fails_once_measured_again_and_says_so_with_the_load() {
        // Technique: example, a planted regression eight times the version
        // before's processor time. Oracle: the verdict's definition -- the
        // whole interval of the processor time above 1.03, measured again
        // and above again; the wall time said, never the gate -- the CI's
        // exit status 1, the files every result names its runs, phases and
        // verdicts in, the rounds in turn and each version first as often,
        // and `--locked` (the manual's "Debian underneath", "The lock
        // list"): the seed writes the lock list, every measured run takes it.
        let root = tempfile::tempdir().expect("a directory");
        let before = Planted::new("0", 0)
            .busy(50_000)
            .checkout(&root.path().join("before"));
        let candidate = Planted::new("0", 0)
            .busy(400_000)
            .timed(CACHED)
            .checkout(&root.path().join("candidate"));
        let (status, file) = benched(&asked(root.path(), (&before, &candidate), &["lobby-cold"]));
        assert_eq!(status, 1);
        let verdicts = file("verdicts.tsv");
        assert!(
            verdicts.starts_with("scenario\tpass\tmeasure\t"),
            "{verdicts}"
        );
        for pass in ["first", "again"] {
            let line = |measure: &str| {
                verdicts
                    .lines()
                    .find(|line| line.starts_with(&format!("lobby-cold\t{pass}\t{measure}\t")))
                    .unwrap_or_default()
            };
            assert!(line("cpu").ends_with("\tslower\tslower"), "{verdicts}");
            assert!(line("wall").ends_with("\tsaid"), "{verdicts}");
        }
        let runs = file("runs.tsv");
        assert!(runs.starts_with(
            "scenario\tversion\tround\twall_s\tcpu_s\tother_threads\tload1_at_start\tsteps\tcached\tended\n"
        ));
        assert_eq!(
            runs.lines().count(),
            1 + 24,
            "six rounds of two, twice: {runs}"
        );
        assert!(
            runs.lines()
                .skip(1)
                .all(|line| line.ends_with(if line.contains("\tbefore\t") {
                    "\t0\t0\tdone"
                } else {
                    "\t1\t1\tdone"
                })),
            "{runs}"
        );
        let order: Vec<(&str, &str)> = runs
            .lines()
            .skip(1)
            .map(|line| {
                let mut fields = line.split('\t').skip(1);
                (
                    fields.next().expect("version"),
                    fields.next().expect("round"),
                )
            })
            .collect();
        assert_eq!(
            order[..4],
            [
                ("before", "0"),
                ("candidate", "0"),
                ("candidate", "1"),
                ("before", "1")
            ],
            "the versions in turn, the first changing every round"
        );
        assert_eq!(order[12], ("before", "6"), "measured again, numbered on");
        let firsts = order
            .iter()
            .step_by(2)
            .filter(|(version, _)| *version == "before");
        assert_eq!(
            firsts.count(),
            6,
            "each version first in six rounds of twelve"
        );
        assert!(
            file("phases.tsv").contains(
                "lobby-cold\tbefore\t0\tBuild kiosk01\tfetch\t-\tran\tRead package indexes"
            ),
            "{}",
            file("phases.tsv")
        );
        assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
        laid_out_and_seeded_once(root.path(), 12);
    }

    /// The versions as the bench laid them out under `root`'s `into`: the
    /// keys made once for both, the settings file written, the seed made
    /// without `--locked` and each of the `measured` runs with it, and the
    /// seeds and the archive's copy removed when it was done.
    fn laid_out_and_seeded_once(root: &Path, measured: usize) {
        let project = root.join("into/before/projects/lobby");
        for key in ["secure-boot-db.key", "secure-boot-db.crt", "pcr-policy.key"] {
            assert!(
                project
                    .join("atomos.project.keys/kiosk01")
                    .join(key)
                    .is_file(),
                "{key}"
            );
        }
        let commands = std::fs::read_to_string(project.join("asked.log")).expect("its runs");
        let commands: Vec<&str> = commands.lines().collect();
        assert_eq!(commands.len(), 1 + measured, "{commands:?}");
        assert!(
            commands[0]
                .starts_with("build kiosk01.atomos.yaml --settings kiosk01.settings.yaml --yes")
        );
        assert!(
            !commands[0].contains("--locked")
                && commands[1..].iter().all(|line| line.contains(" --locked "))
        );
        assert!(
            root.join("into/candidate/projects/lobby/kiosk01.settings.yaml")
                .is_file()
        );
        for removed in ["into/before/seeds", "into/archive"] {
            assert!(!root.join(removed).exists(), "{removed} removed when done");
        }
    }

    #[test]
    fn a_slowdown_not_seen_again_holds_and_one_accepted_for_this_release_is_said() {
        // Technique: state transition -- a candidate slow in its first six
        // measured runs alone -- and a decision table over the shift the
        // candidate's table of budgets accepts: one beyond the slowdown,
        // one below it, one spent. Oracle: the rerun's rule (slower only
        // where both are) and C-BUDGETS-2's (a shift accepted up to its
        // bound, for its release before alone), and the CI's statuses.
        let root = tempfile::tempdir().expect("a directory");
        // Both versions count their runs the same way, so that their
        // programs differ in the loop's turns alone: a counter in one of
        // them only cost a tick of processor time on a loaded machine and
        // made the rerun slower. Measured again, the candidate does half
        // the turns the version before does -- not slower by a margin the
        // interval cannot miss, not at the edge of the factor.
        let counted = |first: u32, again: u32| {
            format!(
                "n=$(cat runs 2>/dev/null || echo 0); echo $((n + 1)) > runs; \
                 if [ $n -ge 1 ] && [ $n -le 6 ]; then count={first}; else count={again}; fi; \
                 i=0; while [ $i -lt $count ]; do i=$((i + 1)); done"
            )
        };
        let before = Planted::new("0", 0)
            .then(&counted(50_000, 50_000))
            .checkout(&root.path().join("before"));
        let once = Planted::new("0", 0)
            .then(&counted(400_000, 25_000))
            .checkout(&root.path().join("once"));
        let (status, file) = benched(&asked(
            &root.path().join("a"),
            (&before, &once),
            &["lobby-cold"],
        ));
        assert_eq!(status, 0, "{}", file("verdicts.tsv"));
        let verdicts = file("verdicts.tsv");
        assert!(verdicts.contains("\tfirst\tcpu\t") && verdicts.contains("\tagain\tcpu\t"));
        assert!(
            verdicts
                .lines()
                .any(|line| line.contains("\tagain\tcpu\t") && line.ends_with("\theld")),
            "{verdicts}"
        );
        let base = "0123456789abcdef0123456789abcdef01234567";
        for (name, shift, written, expected) in [
            ("b", "+10000 %", base, 0),
            ("c", "+50 %", base, 1),
            (
                "d",
                "+10000 %",
                "ffffffffffffffffffffffffffffffffffffffff",
                1,
            ),
        ] {
            // The candidate's table accepts the lobby's cold build `shift`
            // slower for the release before `written`, by the owner's grant.
            let slow = Planted::new("0", 0)
                .busy(400_000)
                .checkout(&root.path().join(format!("{name}-slow")));
            accepting(&slow, "lobby-cold", shift, written);
            let mut asked = asked(&root.path().join(name), (&before, &slow), &["lobby-cold"]);
            asked.base = Some(base.to_owned());
            let (status, file) = benched(&asked);
            assert_eq!(status, expected, "{name}");
            if name == "b" {
                assert!(
                    file("verdicts.tsv")
                        .lines()
                        .any(|line| line.contains("\tfirst\tcpu\t") && line.ends_with("\taccepted")),
                    "{}",
                    file("verdicts.tsv")
                );
                assert!(
                    !file("verdicts.tsv").contains("\tagain\t"),
                    "accepted is not measured again"
                );
            }
            if name == "d" {
                assert_eq!(
                    file("runs.tsv"),
                    "",
                    "a spent row stops the bench before it runs"
                );
            }
        }
        // A candidate no slower than the row's own shift is held by it, and
        // said as held: the acceptance was not needed.
        let even = Planted::new("0", 0)
            .then(&counted(50_000, 50_000))
            .checkout(&root.path().join("e-even"));
        accepting(&even, "lobby-cold", "+10000 %", base);
        let mut asked_even = asked(&root.path().join("e"), (&before, &even), &["lobby-cold"]);
        asked_even.base = Some(base.to_owned());
        let (status, file) = benched(&asked_even);
        assert_eq!(status, 0, "{}", file("verdicts.tsv"));
        assert!(
            file("verdicts.tsv")
                .lines()
                .any(|line| line.contains("\tfirst\tcpu\t") && line.ends_with("\theld")),
            "{}",
            file("verdicts.tsv")
        );
    }

    /// The table of budgets of the checkout at `checkout` made to accept
    /// `scenario` `shift` slower for the release before `base`, by the
    /// owner's grant Q-900, beside its row's own shift, the rest as the
    /// repository's.
    fn accepting(checkout: &Path, scenario: &str, shift: &str, base: &str) {
        let table = checkout.join(atomos_conformance::budgets::LIST);
        let text = std::fs::read_to_string(&table).expect("the table");
        let id = format!("bench-{scenario}\t");
        let mut found = false;
        let rows: Vec<String> = text
            .lines()
            .map(|line| {
                if !line.starts_with(&id) {
                    return line.to_owned();
                }
                found = true;
                let mut columns: Vec<String> = line.split('\t').map(str::to_owned).collect();
                let why = columns.pop().expect("its why");
                columns.extend([
                    format!("accepted: {shift} for {base}"),
                    "granted: Q-900".to_owned(),
                    why,
                ]);
                columns.join("\t")
            })
            .collect();
        assert!(found, "{id}is a row of the repository's table");
        std::fs::write(&table, rows.join("\n") + "\n").expect("written");
    }

    #[test]
    fn runs_of_one_version_that_found_the_cache_differently_are_not_judged() {
        // Technique: fault injection, a version whose runs take the cache
        // in turns and not. Oracle: the bench's rule -- runs that did
        // unlike work compare nothing -- said in left-out.tsv by its fixed
        // cause, and the CI's status 2 for a run with a skip.
        let root = tempfile::tempdir().expect("a directory");
        let good = Planted::new("0", 0)
            .timed(CACHED)
            .checkout(&root.path().join("good"));
        let fickle = Planted::new("0", 0)
            .timed(&format!(
                "n=$(cat turns 2>/dev/null || echo 0); echo $((n + 1)) > turns; \
                 if [ $((n % 2)) = 0 ]; then {CACHED}; else {TIMED}; fi"
            ))
            .checkout(&root.path().join("fickle"));
        let (status, file) = benched(&asked(root.path(), (&good, &fickle), &["lobby-warm"]));
        assert_eq!(status, 2);
        assert!(!file("verdicts.tsv").contains("lobby-warm\t"));
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\nlobby-warm\t{}\n", super::CACHE_DIFFERED)
        );
    }

    #[test]
    fn a_failed_candidate_fails_and_a_failed_before_or_an_outstanding_scenario_is_said() {
        // Technique: fault injection, each side's run failing. Oracle: the
        // exit statuses -- 1 for the candidate's failure, 2 for what could
        // not be compared and is not the candidate's, and none changed by
        // a scenario that waits for its row -- left-out.tsv's fixed causes,
        // which the bench stage says as skips, and outstanding.tsv's rows.
        let root = tempfile::tempdir().expect("a directory");
        let good = Planted::new("0", 0).checkout(&root.path().join("good"));
        let broken = Planted::new("0", 1).checkout(&root.path().join("broken"));
        let in_runs = Planted::new("0", 0)
            .then(r#"[ -d "$cache/blobs" ] && exit 2; exit 0"#)
            .checkout(&root.path().join("in-runs"));
        for (name, (before, candidate), expected, cause) in [
            ("a", (&good, &broken), 1, None),
            ("b", (&broken, &good), 2, Some(super::BEFORE_FAILED)),
            ("c", (&good, &in_runs), 1, None),
            ("d", (&in_runs, &good), 2, Some(super::BEFORE_FAILED)),
            ("e", (&broken, &broken), 2, Some(super::UNSEEDED)),
        ] {
            let (status, file) = benched(&asked(
                &root.path().join(name),
                (before, candidate),
                &["lobby-cold"],
            ));
            assert_eq!(status, expected, "{name}");
            assert!(!file("verdicts.tsv").contains("lobby-cold\t"), "{name}");
            let left = cause.map_or(String::new(), |cause| format!("lobby-cold\t{cause}\n"));
            assert_eq!(
                file("left-out.tsv"),
                format!("scenario\tcause\n{left}"),
                "{name}"
            );
        }
        let (status, file) = benched(&asked(
            &root.path().join("f"),
            (&good, &good),
            &["lobby-cold", "office-test"],
        ));
        assert_eq!(
            status, 0,
            "a scenario that waits for its row changes no status"
        );
        assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
        assert!(
            file("outstanding.tsv").starts_with(
                "scenario\tcarrier\twhy\noffice-test\tM3.198\tthe office's machines name no socket"
            ),
            "{}",
            file("outstanding.tsv")
        );
        assert!(!file("runs.tsv").contains("office-test"));
        let missing = root.path().join("nothing");
        let (status, _) = benched(&asked(&root.path().join("g"), (&missing, &good), &[]));
        assert_eq!(status, 1, "a version with no programs");
    }

    #[test]
    fn a_version_without_the_project_or_a_place_of_the_cache_fails_only_as_the_candidate() {
        // Technique: fault injection, a version that lacks what a scenario
        // needs -- its example, a place of the cache docs/build/cache.md
        // names. Oracle: the exit statuses, as for a failed run.
        let root = tempfile::tempdir().expect("a directory");
        let good = Planted::new("0", 0).checkout(&root.path().join("good"));
        let projectless = Planted::new("0", 0).checkout(&root.path().join("projectless"));
        std::fs::remove_dir_all(projectless.join("examples/lobby")).expect("removed");
        let recipeless = Planted::new("0", 0)
            .made(r#"mkdir -p "$cache/steps" "$cache/packages" "$cache/blobs""#)
            .checkout(&root.path().join("recipeless"));
        for (name, (before, candidate), expected) in [
            ("a", (&projectless, &good), 2),
            ("b", (&good, &projectless), 1),
            ("c", (&recipeless, &good), 2),
            ("d", (&good, &recipeless), 1),
        ] {
            let (status, file) = benched(&asked(
                &root.path().join(name),
                (before, candidate),
                &["lobby-warm"],
            ));
            assert_eq!(status, expected, "{name}");
            assert!(!file("verdicts.tsv").contains("lobby-warm\t"), "{name}");
        }
    }

    #[test]
    fn the_archive_moving_between_the_two_seeds_leaves_the_project_uncompared() {
        // Technique: example, each version's lock list pinning an archive
        // state, the same and another, and two scenarios of one project.
        // Oracle: the scenario's premise -- both versions build the same
        // packages -- the lock list's `archive` line
        // (docs/build/packages.md), and one seed a project.
        let root = tempfile::tempdir().expect("a directory");
        let pinned = |state: &str, at: &str| {
            Planted::new("0", 0)
                .made(&format!(
                    "{PLACES}; echo 'archive {state}' > atomos.project.lock"
                ))
                .checkout(&root.path().join(at))
        };
        let (one, same, other) = (
            pinned("a1", "one"),
            pinned("a1", "same"),
            pinned("b2", "other"),
        );
        let (status, file) = benched(&asked(
            &root.path().join("a"),
            (&one, &other),
            &["lobby-cold"],
        ));
        assert_eq!(status, 2);
        assert!(!file("verdicts.tsv").contains("lobby-cold\t"));
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\nlobby-cold\t{}\n", super::ARCHIVE_MOVED)
        );
        let (status, file) = benched(&asked(
            &root.path().join("b"),
            (&one, &same),
            &["lobby-cold", "lobby-warm"],
        ));
        assert_eq!(status, 0);
        let verdicts = file("verdicts.tsv");
        assert!(
            verdicts.contains("lobby-cold\tfirst\twall\t")
                && verdicts.contains("lobby-warm\tfirst\twall\t"),
            "two scenarios of one project, from its one seed: {verdicts}"
        );
        let seeded =
            std::fs::read_to_string(root.path().join("b/into/before/projects/lobby/asked.log"))
                .expect("its runs");
        assert_eq!(
            seeded
                .lines()
                .filter(|line| !line.contains("--locked"))
                .count(),
            1,
            "seeded once: {seeded}"
        );
    }

    #[test]
    fn a_timeline_that_does_not_read_fails_its_run_and_none_at_all_is_timed_whole() {
        // Technique: fault injection, a timeline cut off inside its first
        // event in the seed's run and in a measured run, on either side,
        // and none written. Oracle: §6a, nothing silent -- such a run
        // failed (the candidate's: 1; the version before's: said, 2) --
        // and the bench's rule for a version that writes no timeline yet:
        // its runs measured whole, no phase of them.
        let root = tempfile::tempdir().expect("a directory");
        let good = Planted::new("0", 0).checkout(&root.path().join("good"));
        let cut = Planted::new("0", 0)
            .timed(UNREADABLE)
            .checkout(&root.path().join("cut"));
        let cut_in_runs = Planted::new("0", 0)
            .timed(&format!(
                r#"if [ -d "$cache/blobs" ]; then {UNREADABLE}; else {TIMED}; fi"#
            ))
            .checkout(&root.path().join("cut-in-runs"));
        let untimed = Planted::new("0", 0)
            .timed("true")
            .checkout(&root.path().join("untimed"));
        for (name, (before, candidate), expected) in [
            ("a", (&good, &cut), 1),
            ("b", (&cut, &good), 2),
            ("c", (&good, &cut_in_runs), 1),
            ("d", (&cut_in_runs, &good), 2),
        ] {
            let (status, file) = benched(&asked(
                &root.path().join(name),
                (before, candidate),
                &["lobby-cold"],
            ));
            assert_eq!(status, expected, "{name}");
            assert!(!file("verdicts.tsv").contains("lobby-cold\t"), "{name}");
        }
        let (status, file) = benched(&asked(
            &root.path().join("e"),
            (&untimed, &untimed),
            &["lobby-cold"],
        ));
        assert_eq!(status, 0);
        assert!(file("verdicts.tsv").contains("lobby-cold\tfirst\twall\t"));
        assert_eq!(file("phases.tsv").lines().count(), 1, "its header alone");
    }

    #[test]
    fn a_run_past_its_deadline_fails_as_its_version_fails() {
        // Technique: fault injection, a run that would take half a minute,
        // against a deadline of a third of a second. Oracle: the deadline's
        // rule -- the run ended and failed, the candidate's failing the
        // bench, which a run let take its time would not -- and the exit
        // statuses.
        let root = tempfile::tempdir().expect("a directory");
        let good = Planted::new("0", 0).checkout(&root.path().join("good"));
        let hung = Planted::new("30", 0).checkout(&root.path().join("hung"));
        for (name, (before, candidate), expected) in
            [("a", (&good, &hung), 1), ("b", (&hung, &good), 2)]
        {
            let mut asked = asked(
                &root.path().join(name),
                (before, candidate),
                &["lobby-cold"],
            );
            asked.deadline = Duration::from_millis(300);
            let code =
                super::compare(&asked, &atomos_output::Output::new(false)).expect("compared");
            assert_eq!(status(code), expected, "{name}");
        }
    }

    #[test]
    fn the_bench_writes_into_a_directory_of_its_own_and_stops_where_it_cannot_prepare() {
        // Technique: fault injection -- a directory that holds something
        // already, one that cannot be made, an example that cannot be
        // copied. Oracle: §6a, each an error said, status 1, and nothing
        // mixed into an earlier bench's files.
        let root = tempfile::tempdir().expect("a directory");
        let good = Planted::new("0", 0).checkout(&root.path().join("good"));
        let (status, _) = benched(&asked(
            &root.path().join("a"),
            (&good, &good),
            &["lobby-cold"],
        ));
        assert_eq!(status, 0);
        let (status, file) = benched(&asked(
            &root.path().join("a"),
            (&good, &good),
            &["lobby-cold"],
        ));
        assert_eq!(status, 1, "its directory holds the first bench's");
        assert_eq!(
            file("runs.tsv").lines().count(),
            1 + 12,
            "the first bench's, untouched"
        );
        std::fs::write(root.path().join("b"), "a file").expect("written");
        let (status, _) = benched(&asked(
            &root.path().join("b"),
            (&good, &good),
            &["lobby-cold"],
        ));
        assert_eq!(status, 1, "a directory under a file");
        let unreadable = Planted::new("0", 0).checkout(&root.path().join("unreadable"));
        let secret = unreadable.join("examples/lobby/unreadable.yaml");
        std::fs::write(&secret, "x").expect("written");
        std::fs::set_permissions(&secret, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("unreadable");
        let (status, _) = benched(&asked(
            &root.path().join("c"),
            (&good, &unreadable),
            &["lobby-cold"],
        ));
        assert_eq!(status, 1, "cp could not copy the example");
    }

    #[test]
    fn a_test_alone_is_seeded_from_its_project_s_build_and_failed_claims_are_not_judged() {
        // Technique: example and fault injection, `atomos test` named
        // alone, its claims holding and not. Oracle: the seed's rule -- a
        // tested seed is made from the project's build, laid out with its
        // settings -- `atomos test`'s
        // status 1 for claims that did not hold (its help), and the
        // bench's rule for such runs: measured, not judged.
        let root = tempfile::tempdir().expect("a directory");
        let route = r#"printf '[\n{"name":"Test kiosk01.efi","cat":"route","ph":"X","ts":0,"dur":5,"pid":1,"tid":1}' > "$ATOMOS_TIMINGS""#;
        let tested = |status: u8, at: &str| {
            Planted::new("0", 0)
                .timed(&format!(
                    r#"if [ "$verb" = test ]; then {route}; else {TIMED}; fi"#
                ))
                .then(&format!(r#"[ "$verb" = test ] && exit {status}; exit 0"#))
                .checkout(&root.path().join(at))
        };
        let (held, unheld) = (tested(0, "held"), tested(1, "unheld"));
        let unbuilt = Planted::new("0", 1).checkout(&root.path().join("unbuilt"));
        let (status, file) = benched(&asked(
            &root.path().join("a"),
            (&held, &held),
            &["lobby-test"],
        ));
        assert_eq!(status, 0);
        assert!(
            file("verdicts.tsv").contains("lobby-test\tfirst\twall\t"),
            "{}",
            file("verdicts.tsv")
        );
        assert!(
            root.path()
                .join("a/into/candidate/projects/lobby/kiosk01.settings.yaml")
                .is_file(),
            "the seed's settings, though its build was not asked for"
        );
        let (status, file) = benched(&asked(
            &root.path().join("b"),
            (&unheld, &unheld),
            &["lobby-test"],
        ));
        assert_eq!(status, 2);
        assert!(!file("verdicts.tsv").contains("lobby-test\t"));
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\nlobby-test\t{}\n", super::CLAIMS_FAILED)
        );
        assert!(
            file("runs.tsv")
                .lines()
                .skip(1)
                .all(|line| line.ends_with("\tclaims-failed"))
        );
        let (status, _) = benched(&asked(
            &root.path().join("c"),
            (&held, &unbuilt),
            &["lobby-test"],
        ));
        assert_eq!(
            status, 1,
            "the candidate's build, which its test is seeded from, failed"
        );
    }

    #[test]
    fn a_test_that_asked_every_claim_is_measured_whatever_its_claims_say() {
        // Technique: decision table over the exit status, the scenario's
        // kind, the test's route and a failed step. Oracle: `atomos
        // test`'s exit status 1 for claims that did not hold (its help),
        // and the timeline's outcomes.
        use crate::process::Exit;
        let event = |phase: &str, name: &str, outcome: Option<&str>| super::timeline::Timed {
            route: "Test kiosk01.efi".to_owned(),
            name: name.to_owned(),
            phase: phase.to_owned(),
            module: None,
            outcome: outcome.map(str::to_owned),
            began: 0.0,
            took: 1.0,
        };
        let route = event("route", "Test kiosk01.efi", None);
        let asked = event("other", "Wait for its answers", Some("ran"));
        let broke = event("other", "Start the prober on 1 wire", Some("failed"));
        let test = super::scenario::named("lobby-test").expect("named");
        let build = super::scenario::named("lobby-cold").expect("named");
        let whole = [route.clone(), asked.clone()];
        assert!(super::completed(test, Exit::Code(1), &whole));
        assert!(!super::completed(test, Exit::Code(1), &[route, broke]));
        assert!(!super::completed(test, Exit::Code(1), &[asked]));
        assert!(!super::completed(test, Exit::Code(2), &whole));
        assert!(!super::completed(test, Exit::Signal(9), &whole));
        assert!(!super::completed(build, Exit::Code(1), &whole));
    }

    #[test]
    fn a_directory_whose_disk_cannot_hold_the_seeds_is_refused_before_anything_is_laid_out() {
        // Technique: boundary values of the room -- one byte short of each
        // seed and a run's copy, and exactly that -- and fault injection,
        // a directory df cannot answer for. Oracle: the rule the bench
        // keeps since a run filled a build machine's system disk: room for
        // every seed it makes and one copy, or nothing written.
        let into = Path::new("/srv/bench");
        let seed = 6_u64 << 30;
        assert!(super::roomy(into, (seed * 5, seed), 4).is_ok());
        assert!(matches!(
            super::roomy(into, (seed * 5 - 1, seed), 4),
            Err(super::Error::Cramped { seeds: 4, need, .. }) if need == seed * 5
        ));
        let said = super::roomy(into, (seed, seed), 4)
            .expect_err("cramped")
            .to_string();
        assert!(
            said.starts_with("/srv/bench has 6 GiB free, and the bench's 4 seed(s)"),
            "{said}"
        );
        assert!(super::roomy(into, (0, 0), 10).is_ok());
        // Each project's build, and a tested build where a scenario tests.
        let named = |names: &[&str]| -> Vec<&'static super::Scenario> {
            names
                .iter()
                .map(|name| super::scenario::named(name).expect("named"))
                .collect()
        };
        assert_eq!(super::seeds(&named(&["office-cold", "office-warm"])), 1);
        assert_eq!(
            super::seeds(&named(&["lobby-cold", "lobby-test", "studio-warm"])),
            3
        );
        assert_eq!(super::seeds(&[]), 0);
        // df answers for a directory there is, and not for one there is not.
        let here = tempfile::tempdir().expect("a directory");
        assert!(super::room(here.path()).expect("df answers") > 0);
        assert!(matches!(
            super::room(&here.path().join("nowhere")),
            Err(super::Error::Roomless { .. })
        ));
        // As a person runs it: a tebibyte a seed fits no test's disk, and
        // the refusal leaves the directory as it found it, empty.
        let version = Planted::new("0", 0).checkout(&here.path().join("version"));
        let mut cramped = asked(
            &here.path().join("a"),
            (&version, &version),
            &["lobby-cold"],
        );
        cramped.seed_room = 1024 << 30;
        let (status, _) = benched(&cramped);
        assert_eq!(status, 1, "the bench could not run");
        assert_eq!(
            std::fs::read_dir(here.path().join("a/into"))
                .expect("made")
                .count(),
            0,
            "nothing laid out"
        );
    }

    #[test]
    fn the_synthetic_project_is_written_where_asked_and_never_over_a_directory() {
        // Technique: example-based, and a boundary: the directory there
        // already. Oracle: USAGE -- a directory not there yet -- and the
        // CI's statuses, 0 written, 1 refused.
        let root = tempfile::tempdir().expect("a directory");
        let into = root.path().join("synthetic");
        let asked = [
            "--synthetic".to_owned(),
            "1".to_owned(),
            "--into".to_owned(),
            into.display().to_string(),
        ];
        assert_eq!(super::main(&asked), std::process::ExitCode::SUCCESS);
        assert!(into.join("atomos.project.yaml").is_file());
        assert_eq!(
            super::main(&asked),
            std::process::ExitCode::FAILURE,
            "written over"
        );
    }

    #[test]
    fn a_scenario_measured_without_its_row_of_the_candidate_s_table_is_refused() {
        // Technique: fault injection, the candidate's row taken out.
        // Oracle: C-BUDGETS-1 -- every scenario has its row -- and the
        // bench's refusal, before anything is laid out; a scenario that
        // waits for a row of the roadmap needs none.
        let root = tempfile::tempdir().expect("a directory");
        let version = Planted::new("0", 0).checkout(&root.path().join("version"));
        let table = version.join(atomos_conformance::budgets::LIST);
        let text = std::fs::read_to_string(&table).expect("the table");
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with("bench-lobby-cold\t"))
            .collect();
        std::fs::write(&table, kept.join("\n") + "\n").expect("written");
        let asked = asked(
            &root.path().join("a"),
            (&version, &version),
            &["lobby-cold"],
        );
        let lobby = super::scenario::named("lobby-cold").expect("named");
        let refused = super::planned(&[lobby], &asked)
            .err()
            .map(|error| atomos_error::said(&error));
        assert!(
            refused
                .as_deref()
                .is_some_and(|said| said.contains("lobby-cold")),
            "{refused:?}"
        );
        let waiting = super::scenario::ALL
            .iter()
            .find(|scenario| scenario.outstanding.is_some())
            .expect("a scenario waits for a row");
        assert!(matches!(
            super::planned(&[waiting], &asked).as_deref(),
            Ok([super::Planned::Waiting(..)])
        ));
    }

    #[test]
    fn the_synthetic_project_is_asked_by_its_scale_and_its_directory_alone() {
        // Technique: boundary values of the scale, 0, 1 to 64 and 65, and
        // equivalence classes of the options beside it. Oracle: USAGE --
        // a scale from 1 to 64, --into alone beside it.
        let words =
            |line: &str| -> Vec<String> { line.split_whitespace().map(str::to_owned).collect() };
        assert_eq!(
            read(&words("--synthetic 8 --into /s")),
            Ok(Command::Synthetic {
                scale: 8,
                into: PathBuf::from("/s")
            })
        );
        assert_eq!(
            read(&words("--synthetic 0 --into /s")),
            Err(Misused::Scale("0".into()))
        );
        assert_eq!(
            read(&words("--synthetic 65 --into /s")),
            Err(Misused::Scale("65".into()))
        );
        assert_eq!(read(&words("--synthetic 1")), Err(Misused::Synthetic));
        assert_eq!(
            read(&words("--measure-synthetic /a --into /m --rounds 8")),
            Ok(Command::Measure {
                atomos: PathBuf::from("/a"),
                into: PathBuf::from("/m"),
                rounds: 8
            })
        );
        for refused in [
            "--measure-synthetic /a",
            "--measure-synthetic /a --into /m --synthetic 1",
            "--measure-synthetic /a --into /m --candidate /c",
        ] {
            assert_eq!(read(&words(refused)), Err(Misused::Synthetic), "{refused}");
        }
        assert_eq!(
            read(&words("--synthetic 1 --into /s --before /b")),
            Err(Misused::Synthetic)
        );
    }

    #[test]
    fn the_command_line_reads_as_its_usage_says() {
        // Technique: equivalence classes of the grammar, and boundary
        // values of the counts, odd and even. Oracle: USAGE -- an even
        // count from 6 to 50, the release before's commit -- and its
        // statuses: 0 for help and the list, 3 for a usage error.
        let words =
            |line: &str| -> Vec<String> { line.split_whitespace().map(str::to_owned).collect() };
        assert_eq!(read(&words("--list")), Ok(Command::List));
        assert_eq!(read(&words("help")), Ok(Command::Help));
        let Ok(Command::Run(asked)) = read(&words(
            "--before /b --candidate /c --into /i --rounds 50 --warm-rounds 6 --scenario office-cold \
             --base abc",
        )) else {
            panic!("a run");
        };
        assert_eq!((asked.rounds, asked.warm_rounds), (50, 6));
        assert_eq!(asked.scenarios, ["office-cold"]);
        assert_eq!(asked.before, Path::new("/b"));
        assert_eq!(asked.deadline, super::DEADLINE);
        assert_eq!(asked.base.as_deref(), Some("abc"));
        let Ok(Command::Run(defaults)) = read(&words("--before /b --candidate /c --into /i"))
        else {
            panic!("a run");
        };
        assert_eq!(
            (defaults.rounds, defaults.warm_rounds, defaults.base),
            (6, 12, None),
            "even counts, each version first as often"
        );
        assert_eq!(
            defaults.seed_room,
            6 << 30,
            "the room four seeds took, a quarter each"
        );
        // The room a seed is counted as: whole gibibytes, 0 to 1024.
        for (given, room) in [("0", 0), ("1024", 1024_u64 << 30)] {
            let Ok(Command::Run(asked)) = read(&words(&format!(
                "--before /b --candidate /c --into /i --seed-room {given}"
            ))) else {
                panic!("a run");
            };
            assert_eq!(asked.seed_room, room, "{given}");
        }
        for given in ["1025", "-1", "1.5", "six"] {
            assert_eq!(
                read(&words(&format!("--seed-room {given}"))),
                Err(Misused::Room(given.to_owned())),
                "{given}"
            );
        }
        assert_eq!(
            read(&words("--before /b --candidate /c --into /i --accepted /l")),
            Err(Misused::Option("--accepted".to_owned())),
            "the table of budgets is the candidate's own: no list is named"
        );
        assert_eq!(read(&words("--before /b")), Err(Misused::Unnamed));
        assert_eq!(
            read(&words("--before")),
            Err(Misused::Unvalued("--before".to_owned()))
        );
        assert_eq!(
            read(&words("--fast")),
            Err(Misused::Option("--fast".to_owned()))
        );
        for count in ["4", "5", "7", "49", "51", "52", "0", "five"] {
            assert!(
                matches!(
                    read(&words(&format!("--rounds {count}"))),
                    Err(Misused::Count { .. })
                ),
                "{count}"
            );
        }
        assert_eq!(
            read(&words("--scenario nowhere")),
            Err(Misused::Scenario("nowhere".to_owned()))
        );
        let listed = super::listed();
        assert_eq!(
            listed.lines().filter(|line| !line.starts_with(' ')).count(),
            super::scenario::ALL.len()
        );
        assert!(
            listed.contains("not measured until M3.198: the office's machines"),
            "{listed}"
        );
        assert!(listed.contains(" --locked "), "{listed}");
        assert_eq!(status(super::main(&words("help"))), 0);
        assert_eq!(status(super::main(&words("--list"))), 0);
        assert_eq!(status(super::main(&words("--fast"))), 3);
    }

    /// A planted `atomos` that a project needs an operator for: its
    /// administrator made and its vault entries generated as asked,
    /// `atomos validate` saying the refusals of the round's file,
    /// `refused.<n>`, a build of the desks refused for their socket, and
    /// every other command run only as the administrator, its passphrase
    /// on its standard input.
    const OPERATED: &str = r#"case "$verb" in
  admin|vault) printf '%s\n' "$ATOMOS_ADMIN_KEY" >> keys.log; exit 0 ;;
  validate)
    n=$(cat rounds 2>/dev/null || echo 0); echo $((n + 1)) > rounds
    [ -s "refused.$n" ] || exit 0
    cat "refused.$n" >&2; exit 1 ;;
esac
case "$(tail -n 1 asked.log)" in "build desk.atomos.yaml "*) echo 'error: ./desk.atomos.yaml:9:14: the network staff is bound to no socket, and this image is stateless' >&2; exit 1 ;; esac
[ -n "$ATOMOS_ADMIN_KEY" ] || exit 8
read -r passphrase && [ ${#passphrase} = 39 ] || exit 9"#;

    /// What the studio's `atomos validate` refuses, round by round, the
    /// version before's with `more` besides.
    fn studio_refusals(more: &str) -> [String; 2] {
        [
            format!(
                "error[choice-not-written]: ./router.atomos.yaml: `updates.reachable_from` is \
                 not written\nerror[choice-not-written]: ./files.atomos.yaml: it is not \
                 written\nerror[choice-not-written]: ./intranet.atomos.yaml: it is not \
                 written\nerror[finding-not-acknowledged]: ./desk.atomos.yaml: \
                 warning[unbuilt-receiver] holds the build\n{more}"
            ),
            "error: ./router.atomos.yaml:33:17: the vault holds no entry called \
             \"uplink-login\"\nerror: ./router.atomos.yaml:85:13: the vault holds no entry \
             called \"dyndns-password\"\n"
                .to_owned(),
        ]
    }

    /// A planted version in `root` with the repository's studio, operated
    /// by [`OPERATED`], its validation refusing as `refused` says.
    fn studio(root: &Path, refused: &[String; 2]) -> PathBuf {
        let checkout = Planted::new("0", 0)
            .timed(&format!("{OPERATED}\n{TIMED}"))
            .checkout(root);
        let project = checkout.join("examples/studio");
        let said = crate::process::Program::new("cp")
            .arg("-a")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/studio"))
            .arg(&project)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("copied");
        assert!(said.exit.success());
        for (round, refusals) in refused.iter().enumerate() {
            std::fs::write(project.join(format!("refused.{round}")), refusals).expect("written");
        }
        checkout
    }

    #[test]
    fn the_studio_is_operated_as_atomos_asks_and_measured_as_its_administrator() {
        // Technique: example, the studio's refusals as atomos said them on
        // a build machine. Oracle: the operator's rules (bench/operator.rs)
        // -- each write where its refusal asks, the administrator's key in
        // the run's own directory and removed when it is done, every
        // command given the run's passphrase -- and the statuses.
        let root = tempfile::tempdir().expect("a directory");
        let version = studio(&root.path().join("version"), &studio_refusals(""));
        let (status, file) = benched(&asked(root.path(), (&version, &version), &["studio-warm"]));
        assert_eq!(status, 0, "{}", file("runs.tsv"));
        assert!(file("verdicts.tsv").contains("studio-warm\tfirst\tcpu\t"));
        let copy = root.path().join("into/candidate/projects/studio");
        let read = |name: &str| std::fs::read_to_string(copy.join(name)).expect("read");
        assert!(read("desk.atomos.yaml").contains("socket: pci-0000:00:03.0\n"));
        assert!(
            read("router.atomos.yaml")
                .contains("updates: { reachable_from: [staff, servers, remote] }")
        );
        assert!(read("desk.atomos.yaml").contains("warning: unbuilt-receiver"));
        let keys = read("keys.log");
        assert!(
            keys.lines().count() == 3
                && keys.lines().all(|line| line
                    == root
                        .path()
                        .join("into/candidate/operator/studio/id_atomos")
                        .display()
                        .to_string()),
            "{keys}"
        );
        assert!(!root.path().join("into/candidate/operator").exists());
        assert!(!root.path().join("into/before/operator").exists());
    }

    #[test]
    fn a_version_that_asks_beyond_the_operator_s_data_fails_only_as_the_candidate() {
        // Technique: fault injection, a refusal no write of the data
        // answers, on either side. Oracle: the operator's rule -- the
        // candidate's data answers all its `atomos` asks, the version
        // before is operated as far as it reaches -- and the statuses: 1
        // for the candidate, 2 for the version before, whose scenarios of
        // the project are not compared.
        let root = tempfile::tempdir().expect("a directory");
        let good = studio(&root.path().join("good"), &studio_refusals(""));
        let more = studio(
            &root.path().join("more"),
            &studio_refusals("error[choice-not-written]: ./lab.atomos.yaml: it is not written\n"),
        );
        let (status, file) = benched(&asked(
            &root.path().join("a"),
            (&more, &good),
            &["studio-cold"],
        ));
        assert_eq!(status, 2);
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\nstudio-cold\t{}\n", super::BEFORE_FAILED)
        );
        assert!(!root.path().join("a/into/before/projects/studio").exists());
        let (status, file) = benched(&asked(
            &root.path().join("b"),
            (&good, &more),
            &["studio-cold"],
        ));
        assert_eq!(status, 1);
        assert_eq!(file("runs.tsv"), "", "stopped before any run");
    }
}
