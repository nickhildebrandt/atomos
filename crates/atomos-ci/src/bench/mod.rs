// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask scenario verify`: the performance of atomos measured -- its
//! builds and `atomos test`, whole and by phase, and its images' start,
//! memory and size (roadmap M0.44) -- as a comparison of two
//! versions on the same machine, the release before and the candidate,
//! their runs taken in turn (roadmap M15.49, research performance-2026-12
//! §10; decision 0059's stage 3: "the release before and the candidate,
//! alternating within the same run, repeated, and reported only where the
//! difference is significant; every measurement names the load of the
//! machine it ran on"). `cargo xtask scenario list` says the scenarios it
//! runs; `cargo xtask budget verify` measures a row of the table of budgets
//! one of the bench's instruments measures alone -- the instructions of a
//! checkout's `atomos validate` ([`instructions`]) and the growth of the
//! synthetic heavy user project ([`synthetic`]); `cargo xtask build
//! synthetic` writes that project. Each is declared here in the tree of
//! `cargo xtask` ([`crate::task::grammar`]).
//!
//! It is the instrument every block that makes atomos faster measures
//! itself with, before and after, and the stage-3 gate that holds what they
//! gained: the `bench` stage of the release tier runs it with the release
//! before (`main`) as the one version and the tree under test as the other
//! -- or, where no release is, with the base `ci/bench-base.tsv` pins
//! ([`base`], which chooses it and says why: `cargo xtask scenario why`).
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
//!   phase. A test keeps the consoles `atomos test` writes and reads what
//!   coming up took the machine under test, as its daemon says it
//!   ([`readings`]); a cold build says the bytes of every image it wrote.
//! - **The verdict**, per scenario, on each of its two times, the programs'
//!   processor time and wall time, each by its own row of the table of
//!   budgets, `ci/budgets.tsv` ([`bounds`]; decision 0279 section 4), and
//!   for a test on the machine's processor time too, until its test daemon
//!   started: the shift between the versions and its exact interval
//!   ([`atomos_statistics::compared`]), judged by the measure's
//!   [`Criterion`]. A processor time is slower where its whole 99 %
//!   interval is above its least change -- the row's shift for the
//!   programs' time (3 %, 10 % for a run of seconds; measurement 0191),
//!   [`scenario::MACHINE_LEAST`] for a machine's start -- the same only
//!   where it lies wholly within it either way, and undecided where it
//!   reaches past it. The wall time, what a person waits for, is slower
//!   where its estimate is above the row's shift (the owner's 2 %) and its
//!   95 % interval above no change (decision 0279, question 12.1), and
//!   undecided where its interval reaches past the shift and is wider than
//!   it either side: the rounds' own noise then sizes as many more as
//!   decide it, up to fifty, none where it asks for more than 200
//!   (`FUTILE`), and a wall time still undecided is not resolved, said and
//!   written to `left-out.tsv`. While its row is a measurement -- the gate
//!   off until measurement 0428's table, taken on the release machine as a
//!   release runs, shows that machine resolves the 2 % -- the wall time is
//!   counted against the owner's 2 % and said with its runs' spread and the
//!   rounds a version that would resolve it, and fails nothing (gate word
//!   `said`). Every other quantity a run says is said beside them with its
//!   own interval. A scenario slower is measured again, as many rounds more
//!   and as many as its wall time's noise asks for, and fails the bench
//!   only where the same time is slower again: so that one pass's chance
//!   does not hold a release. A slowdown decided on purpose -- its row's
//!   cell, `accepted: +<n> % by <decision> for <row> until <day>` -- judges
//!   its time where the row's own shift alone would fail it, and is said
//!   with its decision; once the release before holds its trade it is
//!   spent, past its last day it lapses, and either is said ([`bounds`]).
//!   Phases are said, never judged: compared one by one, a few dozen of
//!   them would find a difference by chance in every run.
//! - **The archive held still**: every run of either version fetches
//!   Debian's archive through the bench's own copy of it ([`archive`]),
//!   which keeps the first answer of each address, so that the archive
//!   does not move while the bench runs.
//! - **The candidate's own work, counted**: where every scenario is asked,
//!   the instructions its `atomos validate` executes over the schema's
//!   reference project and over the reference grown by desks, counted by
//!   Valgrind's callgrind and judged by their rows of the table of budgets,
//!   count gates ([`instructions`]); more than a row allows fails the bench
//!   as a scenario slower does.
//! - **A project that needs an operator**: the bench operates each
//!   version's copy of it ([`operator`]), with a key of the run's own, its
//!   writes held to what `atomos` refuses for.
//!
//! The exit status is the CI's: 0 every scenario compared and none slower,
//! 1 a scenario slower, the candidate's instructions more than their rows
//! allow, or a candidate's run failed, 4 none slower and one not compared
//! or its wall time not resolved, as a run with a skip, 3 a usage error.
//! What could not be compared -- one the version before could not run, one
//! measured and not judged -- fails no candidate, and is no pass either:
//! each is written to `left-out.tsv` with its cause, one of a fixed set,
//! which the bench stage says as a skip -- a release passes over one only
//! with the owner's consent (Q-322). A quantity of the images that waits
//! for a row of the roadmap ([`scenario::AWAITED`]) is not measured, said
//! so, and written to `outstanding.tsv` with its row: it changes no status,
//! and the row's own test turns red once it lands.

pub mod archive;
pub mod base;
pub mod bounds;
pub mod engine;
pub mod host;
pub mod instructions;
pub mod operator;
pub mod readings;
pub mod scenario;
pub mod synthetic;
pub mod timeline;

use std::fmt::Write as _;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::{Flag, Invocation};
use atomos_output::{Output, Summary, Table};
use atomos_quantity_notation::{Memory, Notation, Stored};
use atomos_statistics::{Criterion, Level, Sample, Verdict, compared};
use atomos_syscall_process::supervision;
use atomos_task_grammar::bench::{
    ATOMOS, BUDGET_VERIFY, BUILD_SYNTHETIC, ROUNDS_FLAG, SCALE, SCENARIO_FLAG, SCENARIO_LIST,
    SCENARIO_WHY, SEED_ROOM, WARM_ROUNDS,
};

use crate::process::{self, Program};
use crate::task::grammar::{BEFORE, CANDIDATE, INTO};
use crate::task::{self, Misread};
use scenario::{Lock, MACHINE_LEAST, Rounds, Scenario, Start};

/// The confidence of every interval but a wall time's: the processor's
/// ([`Criterion::Interval`]).
pub const CONFIDENCE: Level = Level::percent::<99>();

/// The most rounds a version a first stage may ask for and be given a
/// second: beyond it the wall time is said not resolved at once, with no
/// second stage, whose fifty rounds could not bring its interval within the
/// shift (the coordinator, 2026-12-26: four times the most the bench
/// takes).
const FUTILE: usize = 200;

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

/// The most gibibytes `--seed-room` takes: a tebibyte.
const MOST_SEED_ROOM: u64 = 1024;

/// The status of a comparison in which nothing was slower and something was
/// not compared: the CI's for a run with skips (decision 0424 point 4).
const LEFT_OUT_STATUS: u8 = crate::task::INCOMPLETE;

/// A command of the bench, as the tree read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// The scenarios (`scenario list`).
    List,
    /// A comparison (`scenario verify`).
    Run(Asked),
    /// The synthetic heavy user project measured ([`synthetic`]; `budget
    /// verify synthetic-processor-exponent`).
    Measure {
        /// The `atomos` that plans it.
        atomos: PathBuf,
        /// The directory it is written into.
        into: PathBuf,
        /// The runs a scale.
        rounds: usize,
    },
    /// The instructions the template engine executes on a template a
    /// checkout's `atomos-manual-build` pins counted, and judged
    /// ([`engine`]; `budget verify engine-instructions-*`).
    CountEngine {
        /// The checkout.
        checkout: PathBuf,
        /// The directory the count is made in.
        into: PathBuf,
        /// The row counted: the template, and its row of the budgets.
        row: (&'static str, &'static str),
    },
    /// The instructions a checkout's `atomos validate` executes over its
    /// reference project counted, and judged ([`instructions`]; `budget
    /// verify validate-instructions-reference`).
    Count {
        /// The checkout.
        checkout: PathBuf,
        /// The directory the count is made in.
        into: PathBuf,
    },
    /// The synthetic heavy user project written ([`synthetic`]; `build
    /// synthetic`).
    Synthetic {
        /// Its scale.
        scale: usize,
        /// The directory it is written into.
        into: PathBuf,
    },
    /// The base the release tier compares a checkout with ([`base`];
    /// `scenario why`).
    Base(PathBuf),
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
    /// The room a seed is counted as, in bytes.
    pub seed_room: u64,
}

/// Why a command line the tree took is refused all the same: what the
/// bench's counts, room and scale say, and the input a row of the budgets
/// is measured over, which the tree cannot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A count that is odd, or outside 6 to 50.
    #[error("{option} takes an even count from 6 to 50, not {value}")]
    Count {
        /// The option.
        option: String,
        /// What it was given.
        value: usize,
    },
    /// A room above a tebibyte.
    #[error("--seed-room takes a whole number of gibibytes from 0 to 1024, not {0}")]
    Room(u64),
    /// A scale that is no whole number from 1 to [`atomos_synthetic::LARGEST`].
    #[error("--scale takes a scale from 1 to 64, not {0}")]
    Scale(usize),
    /// A row of the budgets named with the input of the other.
    #[error("{row} is measured over {input}, which {flag} names")]
    Unfed {
        /// The row.
        row: &'static str,
        /// What it is measured over.
        input: &'static str,
        /// The flag that names it.
        flag: String,
    },
    /// The tree and the reading disagree: a fault of the program.
    #[error(transparent)]
    Misread(#[from] Misread),
}

/// A count of [`ROUNDS`], even, as `flag` was given it.
///
/// # Errors
///
/// [`Misused::Count`], [`Misused::Misread`].
fn count(invocation: &Invocation, flag: &'static Flag) -> Result<usize, Misused> {
    let value: usize = task::required(invocation, flag)?;
    if ROUNDS.contains(&value) && value % 2 == 0 {
        Ok(value)
    } else {
        Err(Misused::Count {
            option: flag.spelled(),
            value,
        })
    }
}

/// The place `flag` names, made whole against the bench's own directory:
/// every run starts in its project's, where a relative one would name
/// another place -- its timeline, its consoles, the version's programs. A
/// working directory that cannot be read leaves the path as given -- the
/// reader refuses an empty one, the one path `absolute` refuses besides --
/// and the run then fails where it first uses it, naming it.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for it or does not require
/// it.
fn place(invocation: &Invocation, flag: &'static Flag) -> Result<PathBuf, Misread> {
    let given: PathBuf = task::required(invocation, flag)?;
    Ok(std::path::absolute(&given).unwrap_or(given))
}

/// The comparison `invocation` asks for (`scenario verify`).
///
/// # Errors
///
/// [`Misused`]: a count or a room the bench does not take, or a fault of
/// the tree.
pub fn asked_of(invocation: &Invocation) -> Result<Asked, Misused> {
    let gibibytes: u64 = task::required(invocation, &SEED_ROOM)?;
    if gibibytes > MOST_SEED_ROOM {
        return Err(Misused::Room(gibibytes));
    }
    Ok(Asked {
        before: place(invocation, &BEFORE)?,
        candidate: place(invocation, &CANDIDATE)?,
        into: place(invocation, &INTO)?,
        deadline: DEADLINE,
        rounds: count(invocation, &ROUNDS_FLAG)?,
        warm_rounds: count(invocation, &WARM_ROUNDS)?,
        scenarios: task::every(invocation, &SCENARIO_FLAG)?,
        seed_room: gibibytes * GIB,
    })
}

/// The row of the budgets `budget verify` names, measured over the input
/// its flag names.
///
/// # Errors
///
/// [`Misused::Unfed`], the row named with the other row's input;
/// [`Misused::Count`]; [`Misused::Misread`].
fn budget_of(invocation: &Invocation) -> Result<Task, Misused> {
    let row: String = task::operand(invocation, 0)?;
    if let Some(engine_row) = engine::ROWS.iter().find(|(_, of)| *of == row) {
        if !invocation.flag(&CANDIDATE) {
            return Err(Misused::Unfed {
                row: engine_row.1,
                input: "a checkout's release build",
                flag: CANDIDATE.spelled(),
            });
        }
        Ok(Task::CountEngine {
            checkout: place(invocation, &CANDIDATE)?,
            into: place(invocation, &INTO)?,
            row: *engine_row,
        })
    } else if row == instructions::ROW {
        if !invocation.flag(&CANDIDATE) {
            return Err(Misused::Unfed {
                row: instructions::ROW,
                input: "a checkout's release build",
                flag: CANDIDATE.spelled(),
            });
        }
        Ok(Task::Count {
            checkout: place(invocation, &CANDIDATE)?,
            into: place(invocation, &INTO)?,
        })
    } else {
        if !invocation.flag(&ATOMOS) {
            return Err(Misused::Unfed {
                row: synthetic::ROW,
                input: "an atomos program",
                flag: ATOMOS.spelled(),
            });
        }
        Ok(Task::Measure {
            atomos: task::required(invocation, &ATOMOS)?,
            into: place(invocation, &INTO)?,
            rounds: count(invocation, &ROUNDS_FLAG)?,
        })
    }
}

/// The command `invocation` names, as the bench takes it.
///
/// # Errors
///
/// [`Misused`]: what the tree cannot say, or a fault of the tree.
pub fn task_of(invocation: &Invocation) -> Result<Task, Misused> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const SCENARIO_LIST) {
        Ok(Task::List)
    } else if std::ptr::eq(command, &raw const SCENARIO_WHY) {
        Ok(Task::Base(place(invocation, &CANDIDATE)?))
    } else if std::ptr::eq(command, &raw const BUDGET_VERIFY) {
        budget_of(invocation)
    } else if std::ptr::eq(command, &raw const BUILD_SYNTHETIC) {
        let scale: usize = task::required(invocation, &SCALE)?;
        if !(1..=atomos_synthetic::LARGEST).contains(&scale) {
            return Err(Misused::Scale(scale));
        }
        Ok(Task::Synthetic {
            scale,
            into: place(invocation, &INTO)?,
        })
    } else {
        // `scenario verify`, the last command of this module's tree.
        Ok(Task::Run(asked_of(invocation)?))
    }
}

/// `cargo xtask scenario list`, `scenario verify`, `scenario why`, `budget
/// verify` and `build synthetic`, as the tree read them, said on `output`,
/// the program's one display: the status.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    run_with(invocation, output, Path::new(instructions::VALGRIND))
}

/// A command of the bench, as the tree read it, a count's instructions
/// counted by `valgrind`: the status.
fn run_with(
    invocation: &Invocation,
    output: &Output,
    valgrind: &Path,
) -> Result<ExitCode, Misread> {
    process::fixed_mask();
    process::fixed_descriptors();
    let task = match task_of(invocation) {
        Ok(task) => task,
        Err(Misused::Misread(error)) => return Err(error),
        Err(error) => {
            output.error(&format!(
                "{}: {}",
                task::path_of(invocation),
                atomos_error::said(&error)
            ));
            return Ok(ExitCode::from(task::USAGE));
        }
    };
    Ok(match task {
        Task::List => {
            output.answer(&listed());
            ExitCode::SUCCESS
        }
        Task::Synthetic { scale, into } => match synthetic::write(scale, &into) {
            Ok(files) => {
                output.answer(&format!(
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
        Task::Measure {
            atomos,
            into,
            rounds,
        } => match synthetic::measured(&atomos, (&synthetic::SCALES, rounds), &into) {
            Ok(points) => {
                output.answer(&synthetic::said(&points));
                ExitCode::SUCCESS
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                ExitCode::FAILURE
            }
        },
        Task::CountEngine {
            checkout,
            into,
            row,
        } => engine_status(engine::counted(valgrind, &checkout, &into, &[row]), output),
        Task::Count { checkout, into } => match instructions::judged(valgrind, &checkout, &into) {
            Ok(judged) => {
                output.answer(&judged.said);
                if judged.verdict == instructions::Verdict::Held {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                ExitCode::FAILURE
            }
        },
        Task::Base(checkout) => match base::chosen(&checkout) {
            Ok(base) => {
                output.note(&base.to_string());
                output.answer(&format!("{}\n", base.commit));
                ExitCode::SUCCESS
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                ExitCode::FAILURE
            }
        },
        Task::Run(asked) => {
            // Noted, as the driver notes them, so that a run asked to end
            // ends its runs' groups first; where the kernel would not take
            // the handlers, a signal ends the bench as it ends any program
            // (task.rs, `noted`).
            let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
            match compare(&asked, output, valgrind) {
                Ok(code) => code,
                Err(error) => {
                    output.error(&atomos_error::said(&error));
                    ExitCode::FAILURE
                }
            }
        }
    })
}

/// The scenarios, a line each: name, project, what it starts from and what
/// it measures; then the images' quantities that wait for a row, each with
/// what it will measure and what it waits for.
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
            "{:<22} examples/{:<16} {:<14} atomos {measured}",
            scenario.name,
            scenario.project,
            start_word(scenario.start),
        );
    }
    for awaited in &scenario::AWAITED {
        let _ = writeln!(
            said,
            "{:<22} {}\n{:<22} not measured until {}: {}",
            awaited.name,
            awaited.quantity,
            "",
            awaited.outstanding.carrier,
            awaited.outstanding.why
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
    Program(#[from] supervision::Error),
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
    /// The kernel's randomness, which the run's passphrase is drawn from,
    /// could not be drawn.
    #[error("the kernel's randomness could not be drawn for the run's passphrase")]
    Undrawn(#[source] atomos_syscall_process::Errno),
    /// The machine the bench measures on could not be named: its memory
    /// does not read.
    #[error(transparent)]
    Machine(#[from] crate::machine::Error),
    /// The candidate's table of budgets does not read, or the release
    /// before's is there and does not.
    #[error(transparent)]
    Bounds(#[from] bounds::Error),
    /// A scenario measured has no row of one of its times' shifts in the
    /// candidate's table of budgets.
    #[error(
        "{scenario} has {missing}, bench:{scenario}, in {}: the bench judges each time of a \
         scenario by its row alone",
        table.display()
    )]
    Unbudgeted {
        /// The scenario.
        scenario: &'static str,
        /// The time without its row.
        missing: bounds::Missing,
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
    /// Callgrind's file of a count does not say the count's own part.
    #[error("{} does not say the count's own part", path.display())]
    Unowned {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: instructions::Unread,
    },
    /// The reference's project file is not grown by desks, for the count
    /// beside it.
    #[error(
        "{} is not grown by the desks the count of many machines adds",
        path.display()
    )]
    Ungrown {
        /// The project's file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_synthetic::Ungrown,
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
    /// What coming up took the machine under test, as its daemon said it:
    /// a run of a test.
    machine: Option<readings::Readings>,
    /// The bytes of each image the run built, by its machine's name: a cold
    /// build's ([`Scenario::sizes`]).
    images: Vec<(String, u64)>,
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
/// Runs of one version that found the cache unlike each other.
const CACHE_DIFFERED: &str =
    "measured, not judged: the runs of one version found the cache differently";

/// What the bench says of a scenario whose wall time's interval is still
/// wider than its shift either side once it took the rounds its noise asked
/// for, up to the most it takes: a slowdown of that size could hide in the
/// machine's noise (decision 0279, question 12.1: enough rounds that the
/// shift is told from noise).
const UNRESOLVED: &str =
    "measured, not resolved: its wall time's interval is wider than its shift on this noise";

/// What a pass found of a scenario's measures that gate: which it found
/// slower, by their names, and whether its wall time was left undecided.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Found {
    /// The names of the measures found slower.
    slowed: Vec<String>,
    /// Whether the wall time was not resolved.
    unresolved: bool,
}

/// Whether a scenario's runs are its first, or measured again to confirm
/// that it is slower.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pass {
    /// Its first runs: the rounds asked, and as many more as its wall
    /// time's noise asks for, up to the most the bench takes.
    First,
    /// As many again as the first took, numbered on after them, and as
    /// many more as its wall time's noise asks for, with what the first
    /// found: a measure fails only where both passes find it slower, and a
    /// wall time the first left not resolved stays so where only the
    /// second finds it slower.
    Again(usize, Found),
}

impl Pass {
    /// How `verdicts.tsv` writes it.
    fn word(&self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Again(..) => "again",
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

/// The comparison `asked` for, and where every scenario is asked, the
/// candidate's instructions counted by `valgrind` ([`instructions`]): its
/// status.
fn compare(asked: &Asked, output: &Output, valgrind: &Path) -> Result<ExitCode, Error> {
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
    let planned = planned(&chosen, asked, output)?;
    emptied(asked, seeds(&chosen) * arms.len())?;
    let store = asked.into.join("archive");
    let archive = archive::Archive::served(&store)?;
    let passphrase = drawn()?;
    for arm in &mut arms {
        arm.proxy = archive.proxy();
        arm.passphrase.clone_from(&passphrase);
    }
    output.note(&format!(
        "the machine: {}; {}",
        host::machine()?,
        if asked.before == asked.candidate {
            "the same version twice: the bench's own noise"
        } else {
            "the version before and the candidate, in turn"
        }
    ));
    for arm in &arms {
        for project in projects(&chosen) {
            if let Some(why) = laid_out(arm, project, &chosen, &asked.into.join("keys"))? {
                output.note(&format!(
                    "the {} version's scenarios of examples/{project} are not measured: {why}",
                    arm.word
                ));
            }
        }
    }
    let seeded = seeded(&arms, &chosen, asked.deadline, output)?;
    let judging = Judging {
        arms: &arms,
        seeded: &seeded,
        asked,
        output,
    };
    let mut came = Vec::new();
    let mut rows = Rows::default();
    for (scenario, bound) in &planned {
        let outcome = confirmed((*scenario, bound), &judging, &mut rows)?;
        if let Came::LeftOut(cause) = &outcome {
            rows.left(scenario.name, cause);
        }
        came.push(outcome);
        // Written after each scenario, so that a bench ended early keeps
        // every run it made.
        rows.written(&asked.into)?;
    }
    // The images' quantities no scenario can measure yet, said whenever
    // every scenario is compared.
    if asked.scenarios.is_empty() {
        awaited(output, &mut rows);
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
    // The candidate's own work, which needs no version before: counted
    // whenever every scenario is compared.
    if asked.scenarios.is_empty() {
        came.push(counted_candidate(asked, output, valgrind)?);
    }
    Ok(status(&came))
}

/// The instructions the candidate's `atomos validate` executes over its
/// reference project and over the reference grown by desks, counted by
/// `valgrind` ([`instructions::judged`]): held within their rows' bounds
/// where each bound follows its figure ([`instructions::Verdict`]);
/// beyond one, or a bound further above its figure than twice the bench's
/// margin, slower, failing the bench as a scenario slower does; the grown
/// reference not counted, a run of the candidate's that failed; each
/// count's own part said beside it, never judged.
fn counted_candidate(asked: &Asked, output: &Output, valgrind: &Path) -> Result<Came, Error> {
    let into = asked.into.join("instructions");
    let judged = instructions::judged(valgrind, &asked.candidate, &into)?;
    output.note(judged.said.trim_end());
    let rendered = engine::counted(
        valgrind,
        &asked.candidate,
        &asked.into.join("engine"),
        &engine::ROWS,
    )?;
    for count in &rendered {
        output.note(count.said().trim_end());
    }
    Ok(match judged.verdict {
        instructions::Verdict::Held if rendered.iter().all(|count| count.held()) => Came::Held,
        instructions::Verdict::Held | instructions::Verdict::Beyond => Came::Slower,
        instructions::Verdict::Uncounted => Came::Failed,
    })
}

/// The status of the engine's counts `counted` alone, each said: the CI's,
/// 0 where every count is within its bound, 1 where one is beyond it or
/// none was made.
fn engine_status(counted: Result<Vec<engine::Rendered>, Error>, output: &Output) -> ExitCode {
    match counted {
        Ok(counts) => {
            for rendered in &counts {
                output.answer(&rendered.said());
            }
            if counts.iter().all(|rendered| rendered.held()) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The images' quantities no scenario can measure yet, each said and
/// written to `outstanding.tsv` with the row it waits for.
fn awaited(output: &Output, rows: &mut Rows) {
    for awaited in &scenario::AWAITED {
        output.note(&format!(
            "{}: not measured until {}: {}",
            awaited.name, awaited.outstanding.carrier, awaited.outstanding.why
        ));
        rows.outstanding(awaited.name, awaited.outstanding);
    }
}

/// The scenarios `chosen`, each with the bounds its rows of the candidate's
/// table of budgets give its times, judged today: a cell that accepts
/// nothing -- spent or lapsed -- said to `output` before anything runs, and
/// what of the release before's table holds no cell, once.
///
/// # Errors
///
/// The table not read, or a scenario that has no row of one of its times.
fn planned(
    chosen: &[&'static Scenario],
    asked: &Asked,
    output: &Output,
) -> Result<Vec<(&'static Scenario, bounds::Judged)>, Error> {
    let table = asked.candidate.join(atomos_conformance::budgets::LIST);
    let bounds = bounds::read(
        &table,
        &asked.before.join(atomos_conformance::budgets::LIST),
        crate::verdict::today(),
    )?;
    if let Some(before) = &bounds.before {
        output.note(before);
    }
    chosen
        .iter()
        .map(|&scenario| {
            bounds
                .scenarios
                .get(scenario.name)
                .cloned()
                .unwrap_or_default()
                .whole()
                .map(|judged| {
                    for bound in [&judged.processor, &judged.wall] {
                        if let Some(idle) = bound.accepted.as_ref().and_then(idle) {
                            output.note(&format!("{}: {idle}", scenario.name));
                        }
                    }
                    (scenario, judged)
                })
                .map_err(|missing| Error::Unbudgeted {
                    scenario: scenario.name,
                    missing,
                    table: table.clone(),
                })
        })
        .collect()
}

/// What a cell, `accepted`, that accepts nothing says before its scenario
/// is measured: that it accepts nothing, why, and what to do; none where
/// it holds.
fn idle(accepted: &bounds::Accepted) -> Option<String> {
    accepted.idle.as_ref().map(|why| {
        format!(
            "its row's cell of ci/budgets.tsv, {}, accepts nothing: {why}",
            accepted.cell
        )
    })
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
/// only where both passes find the same measure slower, so that one pass's
/// chance does not hold a release.
fn confirmed(
    (scenario, bound): (&'static Scenario, &bounds::Judged),
    judging: &Judging<'_>,
    rows: &mut Rows,
) -> Result<Came, Error> {
    let began = Instant::now();
    let came = passes((scenario, bound), judging, rows)?;
    // What a release spends on it: said, so that a stage's time is read
    // scenario by scenario (measurement 0428).
    judging.output.note(&format!(
        "{}: measured in {:.0} s",
        scenario.name,
        began.elapsed().as_secs_f64()
    ));
    Ok(came)
}

/// `scenario`'s passes: its first, and where it came out slower its second.
fn passes(
    (scenario, bound): (&'static Scenario, &bounds::Judged),
    judging: &Judging<'_>,
    rows: &mut Rows,
) -> Result<Came, Error> {
    let (first, taken, found) = measured_scenario((scenario, bound), judging, &Pass::First, rows)?;
    if first != Came::Slower {
        return Ok(first);
    }
    judging.output.note(&format!(
        "{}: slower -- measured again, as many rounds more, before it fails",
        scenario.name
    ));
    Ok(
        match measured_scenario((scenario, bound), judging, &Pass::Again(taken, found), rows)?.0 {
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
/// randomness (`atomos_syscall_process::random::fill`), written as a number
/// of 39 decimal digits. A throwaway of one run, which guards the run's own
/// copies of the operated projects and nothing after it: the driver links
/// nothing of the product (decision 0200), so not the generator decision
/// 0074 names for what stays secret.
fn drawn() -> Result<String, Error> {
    let mut bytes = [0_u8; 16];
    atomos_syscall_process::random::fill(&mut bytes).map_err(Error::Undrawn)?;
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
/// `keys` as `atomos init` makes them: the project's db key in its keys,
/// each machine's PCR policy key in its own beneath (the manual's "The keys
/// of a build", "Signed for Secure Boot") -- the settings files its scenarios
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
    // The project's one db key in its keys, above its machines' own
    // (Q-405), and each machine's own two PCR policy keys beside it.
    let kept = keys.join(project);
    if !kept.join(SECURE_BOOT_KEY).exists() {
        db_key(&kept)?;
    }
    let into = copy.join("atomos.project.keys");
    std::fs::create_dir_all(&into).map_err(file(&into, "made"))?;
    prepared(
        &Program::new("cp")
            .arg("-a")
            .arg(kept.join(SECURE_BOOT_KEY))
            .arg(kept.join(SECURE_BOOT_CERTIFICATE))
            .arg(&into),
    )?;
    for machine in machines {
        let made = kept.join(&machine);
        if !made.join("pcr-policy-ready.key").exists() {
            policy_keys(&made)?;
        }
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
    for settings in ours
        .iter()
        .flat_map(|scenario| scenario.measured.settings())
    {
        let path = copy.join(settings.file);
        std::fs::write(&path, settings.text).map_err(file(&path, "written"))?;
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

/// What a project's db key is kept as in its keys, and its certificate
/// beside it.
const SECURE_BOOT_KEY: &str = "secure-boot-db.key";
const SECURE_BOOT_CERTIFICATE: &str = "secure-boot-db.crt";

/// An RSA-2048 key of OpenSSL's own exponent, 65537, as PKCS #8, at
/// `path`.
fn rsa(path: &Path) -> Program {
    Program::new("openssl")
        .args(["genpkey", "-quiet", "-algorithm", "RSA"])
        .args(["-pkeyopt", "rsa_keygen_bits:2048", "-out"])
        .arg(path)
}

/// A project's db key in its keys `keys`, as `atomos init` makes it: RSA-2048
/// as PKCS #8, its certificate self-signed beside it, both the builder's
/// alone.
fn db_key(keys: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(keys).map_err(file(keys, "made"))?;
    prepared(&rsa(&keys.join(SECURE_BOOT_KEY)))?;
    prepared(
        &Program::new("openssl")
            .args(["req", "-quiet", "-new", "-x509", "-key"])
            .arg(keys.join(SECURE_BOOT_KEY))
            .args(["-subj", "/CN=atomos bench", "-days", "3650", "-out"])
            .arg(keys.join(SECURE_BOOT_CERTIFICATE)),
    )?;
    prepared(&Program::new("chmod").arg("-R").arg("go=").arg(keys))
}

/// A machine's two PCR policy keys in its keys `keys`, as `atomos init`
/// makes them: the first and the `ready` phase's, each RSA-2048, the
/// builder's alone -- the `ready` phase's made last, so that a set without
/// it is made again whole.
fn policy_keys(keys: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(keys).map_err(file(keys, "made"))?;
    prepared(&rsa(&keys.join("pcr-policy.key")))?;
    prepared(&rsa(&keys.join("pcr-policy-ready.key")))?;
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
    // An operated project's every command, as its administrator: the key's
    // passphrase read from standard input, as `--passphrase-file -` names
    // it (CLI-026).
    if scenario.operated.is_some() {
        program = program
            .args(["--passphrase-file", "-"])
            .env("ATOMOS_ADMIN_KEY", operator_key(arm, scenario.project))
            .input(format!("{}\n", arm.passphrase));
    }
    // A test keeps its consoles, where its daemon says what coming up
    // took.
    let consoles = directory.join("consoles");
    if scenario.tests() {
        program = program.env(CONSOLES, &consoles);
    }
    // A cold build's images taken away first, so that what is there after
    // it is what it wrote.
    let project = project_of(arm, scenario.project);
    if lock == Lock::Taken && scenario.sizes() {
        images_cleared(&project)?;
    }
    let before = host::now().ok_or(Error::Unaccounted)?;
    let mut started = program.start(&log, None)?;
    let finished = started.finished(
        &mut atomos_syscall_process::supervision::Deadline::within(deadline),
        None,
    );
    // To its end, however late the look that learnt it.
    let took = started.elapsed();
    let after = host::now().ok_or(Error::Unaccounted)?;
    let own = started.account().and_then(host::own_of);
    // A run past its deadline is its version's failure; anything else
    // that kept it from running, the bench's.
    let exit = match finished {
        Err(error @ supervision::Error::Overran { .. }) => Err(atomos_error::said(&error)),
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
    let Afterwards {
        machine,
        images,
        ended,
    } = afterwards((scenario, lock, ended), (&consoles, &project))?;
    Ok((
        Measurement {
            wall: took.as_secs_f64(),
            host: host::shared(before, after, took, cpu),
            phases: timeline::by_phase(&timed),
            timed,
            machine,
            images,
        },
        ended,
    ))
}

/// What names the directory `atomos test` keeps its machines' consoles in
/// (the Manual's "How a machine is tested", "The machines' consoles").
const CONSOLES: &str = "ATOMOS_TEST_CONSOLES";

/// What a run left beyond its own account, and how it ended once that was
/// read.
struct Afterwards {
    /// What coming up took the machine under test.
    machine: Option<readings::Readings>,
    /// The bytes of each image it built, by its machine's name.
    images: Vec<(String, u64)>,
    /// How it ended.
    ended: Ended,
}

/// What a measured run that did its work left beyond its own account:
/// what coming up took the machine under test, where its scenario judges
/// the machine -- a run whose machine's start cannot be read failed, as its
/// work's measure is missing; a test whose claims did not all hold is read
/// as well, its start read before the first claim -- and the bytes of the
/// images a cold build wrote into `project`. A seed's run, and a run that
/// did not do its work, leave nothing.
fn afterwards(
    (scenario, lock, ended): (&Scenario, Lock, Ended),
    (consoles, project): (&Path, &Path),
) -> Result<Afterwards, Error> {
    if lock == Lock::Written || matches!(ended, Ended::Failed(_)) {
        return Ok(Afterwards {
            machine: None,
            images: Vec::new(),
            ended,
        });
    }
    let images = if scenario.sizes() {
        images_built(project)?
    } else {
        Vec::new()
    };
    if !scenario.tests() {
        return Ok(Afterwards {
            machine: None,
            images,
            ended,
        });
    }
    Ok(match machine_said(consoles) {
        Ok(said) => Afterwards {
            machine: Some(said),
            images,
            ended,
        },
        Err(unsaid) => Afterwards {
            machine: None,
            images,
            ended: Ended::Failed(atomos_error::said(&unsaid)),
        },
    })
}

/// The endings of an image's parts beside its UKI, `<machine>.efi`: the
/// boot loader, the system image and its verity partition (the Manual's
/// command reference, `atomos build --output`).
const PARTS: [&str; 4] = [".efi", ".loader.efi", ".root.raw", ".root-verity.raw"];

/// Every image's file in `project` -- a UKI or a part beside one --
/// removed: a run's copy of the project, whose images are the runs'.
fn images_cleared(project: &Path) -> Result<(), Error> {
    for entry in std::fs::read_dir(project).map_err(file(project, "read"))? {
        let path = entry.map_err(file(project, "read"))?.path();
        let imaged = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| PARTS.iter().any(|part| name.ends_with(part)));
        if imaged {
            std::fs::remove_file(&path).map_err(file(&path, "removed"))?;
        }
    }
    Ok(())
}

/// The bytes of every image in `project`, by its machine's name: its UKI
/// and every part of it beside it -- what the run wrote, its images
/// cleared before it ([`images_cleared`]) -- in the order of the names.
fn images_built(project: &Path) -> Result<Vec<(String, u64)>, Error> {
    let mut images: Vec<(String, u64)> = Vec::new();
    for entry in std::fs::read_dir(project).map_err(file(project, "read"))? {
        let entry = entry.map_err(file(project, "read"))?;
        let name = entry.file_name();
        let Some(machine) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".efi"))
            .filter(|machine| !machine.ends_with(".loader") && !machine.is_empty())
        else {
            continue;
        };
        let mut bytes = 0_u64;
        for part in PARTS {
            let path = project.join(format!("{machine}{part}"));
            if let Ok(metadata) = std::fs::metadata(&path) {
                bytes = bytes.saturating_add(metadata.len());
            }
        }
        images.push((machine.to_owned(), bytes));
    }
    images.sort();
    Ok(images)
}

/// Why the machine under test's readings were not taken from its daemon's
/// transcript.
#[derive(Debug, thiserror::Error)]
enum Unsaid {
    /// Not one transcript of a machine under test, the one a run keeps.
    #[error("{} holds {kept} transcript(s) of a machine under test, and one run keeps one", .consoles.display())]
    Kept {
        /// Where `atomos test` kept them.
        consoles: PathBuf,
        /// How many it held.
        kept: usize,
    },
    /// Its transcript could not be read.
    #[error("{} could not be read", .console.display())]
    Unreadable {
        /// The transcript.
        console: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Its transcript is torn: no reading is taken from what the daemon
    /// did not say as it is there.
    #[error("{}", .console.display())]
    Torn {
        /// The transcript.
        console: PathBuf,
        /// How.
        #[source]
        source: atomos_test_world::transcript::Torn,
    },
    /// Its transcript holds no readings that read.
    #[error("{}", .console.display())]
    Unread {
        /// The transcript.
        console: PathBuf,
        /// Why.
        #[source]
        source: readings::Unread,
    },
}

/// What coming up took the machine under test, as its daemon said it in
/// its transcript (docs/boot/testd.md, "Its transcript"): `image.transcript`
/// of the one run `atomos test` kept in `consoles` -- the prober's and a
/// neighbour's are other machines', and the console the people's, which
/// the kernel prints into.
fn machine_said(consoles: &Path) -> Result<readings::Readings, Unsaid> {
    let kept: Vec<PathBuf> = std::fs::read_dir(consoles)
        .into_iter()
        .flatten()
        .flatten()
        .map(|run| run.path().join("image.transcript"))
        .filter(|console| console.is_file())
        .collect();
    let [console] = kept.as_slice() else {
        return Err(Unsaid::Kept {
            consoles: consoles.to_path_buf(),
            kept: kept.len(),
        });
    };
    let bytes = std::fs::read(console).map_err(|source| Unsaid::Unreadable {
        console: console.clone(),
        source,
    })?;
    let said = atomos_test_world::transcript::read(&bytes)
        .and_then(atomos_test_world::transcript::Transcript::ended)
        .map_err(|source| Unsaid::Torn {
            console: console.clone(),
            source,
        })?;
    readings::read(&said).map_err(|source| Unsaid::Unread {
        console: console.clone(),
        source,
    })
}

/// Whether a run that did not exit 0 did all its work all the same: a
/// test that asked every claim, of which not every one held. Its exit
/// status says the claims (the manual's "How a machine is tested"), which are the effect
/// stage's to judge. Known by its timeline: its test's route whole, and no
/// step of it failed.
fn completed(scenario: &Scenario, exit: supervision::Exit, timed: &[timeline::Timed]) -> bool {
    scenario.tests()
        && exit == supervision::Exit::Code(1)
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
    /// `readings.tsv`: a reading of a run beyond its own account a line --
    /// what its machine said coming up took, the bytes of an image it built.
    readings: String,
    /// `verdicts.tsv`: a scenario's measure a line.
    verdicts: String,
    /// `left-out.tsv`: a scenario not compared a line.
    left: String,
    /// `outstanding.tsv`: a quantity not measured a line, by the name of
    /// the scenario it will be measured under, with the row of the roadmap
    /// it waits for.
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
                "readings.tsv",
                "scenario\tversion\tround\tquantity\tof\tvalue\n",
                &self.readings,
            ),
            (
                "verdicts.tsv",
                "scenario\tpass\tmeasure\tunit\tbefore_median\tcandidate_median\tfactor\tlow\t\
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

    /// A quantity not measured, by its scenario's name, and the row it
    /// waits for.
    fn outstanding(&mut self, name: &str, outstanding: scenario::Outstanding) {
        let _ = writeln!(
            self.outstanding,
            "{name}\t{}\t{}",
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
        let mut readings: Vec<(&str, &str, u64)> = Vec::new();
        if let Some(said) = &run.machine {
            readings.extend([
                ("started_ns", "-", said.started.clock),
                ("started_processor_ns", "-", said.started.processor),
            ]);
            if let Ok(ready) = &said.ready {
                readings.extend([
                    ("ready_ns", "-", ready.clock),
                    ("ready_processor_ns", "-", ready.processor),
                ]);
            }
            readings.extend(
                said.memory
                    .iter()
                    .flatten()
                    .map(|(unit, bytes)| ("pss_bytes", unit.as_str(), *bytes)),
            );
        }
        readings.extend(
            run.images
                .iter()
                .map(|(image, bytes)| ("image_bytes", image.as_str(), *bytes)),
        );
        for (quantity, of, value) in readings {
            let _ = writeln!(
                self.readings,
                "{scenario}\t{arm}\t{round}\t{quantity}\t{}\t{value}",
                tsv(of)
            );
        }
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
/// deadline, compared: how it came out, its summary said, the rounds a
/// version it took and which of its measures it found slower. Its rounds
/// are numbered from nought, and on after the first pass's where it is
/// measured again. A pass whose wall time gates and is undecided takes as
/// many rounds more as the noise of its runs asks for to decide it
/// ([`atomos_statistics::Shift::rounds_to_resolve`]), up to the most the
/// bench takes ([`ROUNDS`]) and none where it asks for more than
/// [`FUTILE`], and is judged on all of them.
fn measured_scenario(
    (scenario, bound): (&'static Scenario, &bounds::Judged),
    judging: &Judging<'_>,
    pass: &Pass,
    rows: &mut Rows,
) -> Result<(Came, usize, Found), Error> {
    let (arms, output) = (judging.arms, judging.output);
    let seeded = match seeds_of(scenario, judging) {
        Ok(seeded) => seeded,
        Err(came) => return Ok((came, 0, Found::default())),
    };
    let (first, mut rounds) = match pass {
        Pass::First => (0, judging.rounds(scenario)),
        Pass::Again(taken, _) => (*taken, *taken),
    };
    let into = &judging.asked.into;
    let mut taken = Taken::default();
    let mut numbered = first..first + rounds;
    // The rounds asked, and once as many more as the wall time's noise
    // asks for, up to the most the bench takes: two stages, never more.
    for second in [false, true] {
        if let Some(came) = took(
            (scenario, &seeded),
            numbered.clone(),
            judging,
            (&mut taken, rows),
        )? {
            return Ok((came, numbered.end - first, Found::default()));
        }
        rounds = numbered.end - first;
        if let Some(came) = unjudged(scenario, (arms, &taken.runs, taken.claimed), (into, output)) {
            return Ok((came, rounds, Found::default()));
        }
        let Some(wanted) = (!second && !taken.claimed && bound.wall.gates)
            .then(|| wall_rounds(&taken.runs, &bound.wall, rounds))
            .flatten()
            .filter(|&wanted| wanted <= FUTILE)
            .map(|wanted| wanted.min(*ROUNDS.end()))
            .filter(|&wanted| wanted > rounds)
        else {
            break;
        };
        output.note(&format!(
            "{}: its wall time's interval at {rounds} rounds a version is wider than its shift of \
             {:.0} % -- measured to {wanted}, as many as its runs' noise asks for to resolve it, \
             up to the most the bench takes",
            scenario.name,
            bound.wall.resolving() * 100.0
        ));
        numbered = first + rounds..first + wanted;
    }
    let (came, found) = judged(
        scenario,
        (&taken.runs, taken.claimed),
        (bound, pass),
        (output, rows),
    );
    Ok((came, rounds, found))
}

/// The runs a scenario's versions made, and whether a test among them
/// stopped at a claim that did not hold.
#[derive(Debug, Default)]
struct Taken {
    /// Each version's runs, the version before's first.
    runs: [Vec<Measurement>; 2],
    /// Whether a run's claims did not all hold.
    claimed: bool,
}

/// The rounds `numbered` of `scenario`, run from each version's seed in
/// `seeded`, the versions in turn, into `taken`, each run said in `rows`:
/// how the scenario comes out where a run failed, and none where every
/// run ended.
fn took(
    (scenario, seeded): (&'static Scenario, &[PathBuf]),
    numbered: std::ops::Range<usize>,
    judging: &Judging<'_>,
    (taken, rows): (&mut Taken, &mut Rows),
) -> Result<Option<Came>, Error> {
    let (into, output) = (&judging.asked.into, judging.output);
    for round in numbered {
        // A B, then B A: whichever went first goes second the next round,
        // and as often as the other, the rounds being even.
        let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for index in order {
            let arm = &judging.arms[index];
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
            // A reading said alone that its machine's console did not
            // hold whole: said, its measure left unjudged.
            for unread in measured.machine.iter().flat_map(readings::Readings::unread) {
                output.note(&format!(
                    "{}: the {} version's run {round}: {} (said, never judged)",
                    scenario.name,
                    arm.word,
                    atomos_error::said(unread)
                ));
            }
            match ended {
                Ended::Done => {}
                Ended::Claimed => taken.claimed = true,
                Ended::Failed(why) => {
                    output.note(&format!(
                        "{}: the {} version's run {round} failed: {why}",
                        scenario.name, arm.word
                    ));
                    return Ok(Some(fell(arm)));
                }
            }
            taken.runs[index].push(measured);
        }
    }
    Ok(None)
}

/// The rounds a version the wall time of `runs`, `rounds` a version, needs
/// to decide its verdict against `bound` -- its own shift, or the one it
/// accepts for this release: none where it is decided, or a run took
/// nought.
fn wall_rounds(
    runs: &[Vec<Measurement>; 2],
    bound: &bounds::Bounded,
    rounds: usize,
) -> Option<usize> {
    let [before, candidate] =
        [0, 1].map(|index| runs[index].iter().map(|run| run.wall).collect::<Vec<f64>>());
    compared(&before, &candidate, Criterion::Estimate.confidence())
        .ok()?
        .rounds_to_resolve(bound.resolving(), rounds)
}

/// What the bench says of `scenario`'s wall time counted and not gated, its
/// row a measurement: its `shift`, the spread of its runs `times`, and the
/// rounds a version that would decide the owner's shift, `wanted`, none
/// where its runs decide it.
fn counted(
    scenario: &Scenario,
    shift: Option<atomos_statistics::Shift>,
    times: (&[f64], &[f64]),
    wanted: Option<usize>,
) -> String {
    let spread = atomos_statistics::spread_within(times.0, times.1).unwrap_or_default();
    let shift = shift.map_or_else(
        || String::from("a run took nought"),
        |shift| {
            format!(
                "\u{d7}{:.3} [{:.3}, {:.3}]",
                shift.factor, shift.low, shift.high
            )
        },
    );
    let decided = wanted.map_or_else(
        || {
            format!(
                "resolved against {:.0} %",
                bounds::COUNTED_WALL_SHIFT * 100.0
            )
        },
        |wanted| {
            format!(
                "{wanted} rounds a version would resolve {:.0} % on this machine's noise",
                bounds::COUNTED_WALL_SHIFT * 100.0
            )
        },
    );
    format!(
        "{}: its wall time counted, not gated (its row a measurement): {shift} at 95 %, its runs \
         spread {:.1} %; {decided}",
        scenario.name,
        spread * 100.0,
    )
}

/// Why runs of `scenario` compare nothing, where they do not: runs of one
/// version that found the cache unlike each other. A test whose claims did
/// not all hold (`claimed`) is said so, and compared all the same on its
/// machine's start alone, which was read before the first claim was asked
/// ([`measures`]).
fn unjudged(
    scenario: &Scenario,
    (arms, runs, claimed): (&[Arm; 2], &[Vec<Measurement>; 2], bool),
    (into, output): (&Path, &Output),
) -> Option<Came> {
    let at = into.join("runs").join(scenario.name);
    if claimed {
        // A test stops at its first claim that does not hold: such runs did
        // less than the others, and the programs' times compare nothing.
        output.note(&format!(
            "{}: not every claim held in every run (the effect stage's to judge); the \
             programs' time said, not judged, as a test that stops early did less; the \
             machine's start, read before the first claim, judged all the same: {}",
            scenario.name,
            at.display()
        ));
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

/// The unit a measure is said in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// Seconds: of the wall clock, or of the processors.
    Seconds,
    /// Bytes stored: an image's.
    Bytes,
    /// Bytes of memory: what a machine's services hold.
    Memory,
}

impl Unit {
    /// How `verdicts.tsv` names it.
    fn word(self) -> &'static str {
        match self {
            Self::Seconds => "s",
            Self::Bytes | Self::Memory => "bytes",
        }
    }

    /// A value of it, as a summary says it.
    fn said(self, value: f64) -> String {
        match self {
            Self::Seconds => format!("{value:.2} s"),
            // By the one writer of a quantity (CONTRIBUTING §5d rule 55):
            // what is stored in decimal units, memory in binary ones.
            Self::Bytes => Stored(whole_bytes(value)).written(&Notation::ENGLISH),
            Self::Memory => Memory(whole_bytes(value)).written(&Notation::ENGLISH),
        }
    }

    /// A verdict on it, in its words: bytes are larger or smaller, never
    /// slower or faster.
    fn verdict(self, verdict: Verdict) -> &'static str {
        match (self, verdict) {
            (Self::Bytes | Self::Memory, Verdict::Slower) => "larger",
            (Self::Bytes | Self::Memory, Verdict::Faster) => "smaller",
            _ => verdict.word(),
        }
    }
}

/// A statistic of bytes back in whole bytes, as the one writer of a
/// quantity takes them: rounded, nought below nought.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a statistic of counts of bytes, rounded and at least nought: a cast from f64 to \
              u64 saturates, and an image's and a machine's memory are gigabytes"
)]
fn whole_bytes(value: f64) -> u64 {
    value.round().max(0.0) as u64
}

/// A count of bytes, as the statistic takes it.
#[expect(
    clippy::cast_precision_loss,
    reason = "bytes below 2^53, eight pebibytes, are exact in f64; an image's and a machine's \
              memory are gigabytes"
)]
fn of_bytes(bytes: u64) -> f64 {
    bytes as f64
}

/// A count of nanoseconds, in seconds.
#[expect(
    clippy::cast_precision_loss,
    reason = "nanoseconds below 2^53, a hundred days, are exact in f64; a start's are seconds"
)]
fn of_nanoseconds(nanoseconds: u64) -> f64 {
    nanoseconds as f64 * 1e-9
}

/// One quantity of a scenario's runs: what it is, in what unit, whether it
/// gates and from what change, and each version's values, a run each --
/// none where a run did not say it.
#[derive(Debug, Clone, PartialEq)]
struct Measure {
    /// Its name in `verdicts.tsv`: `cpu`, `machine-start-cpu`, `bytes:kiosk01`.
    name: String,
    /// Its unit.
    unit: Unit,
    /// Whether its verdict gates: processor time (CONTRIBUTING.md §5d rule
    /// 45) -- the programs', and a test's machine's start -- and the
    /// programs' wall time where its row is an A/B regression.
    gates: bool,
    /// The least relative change its verdict counts: the shift of the
    /// scenario's row of the table of budgets, or for the machine under test
    /// [`MACHINE_LEAST`].
    least: f64,
    /// How its shift is judged: by its interval, or a wall time by its
    /// estimate.
    criterion: Criterion,
    /// The row of the table of budgets that judges it, for the programs'
    /// times, whose shift it may accept for one release.
    row: Option<bounds::Bounded>,
    /// The version before's values and the candidate's.
    values: [Vec<Option<f64>>; 2],
}

impl Measure {
    /// Each version's values, where every run of it said one.
    fn said(&self) -> [Option<Vec<f64>>; 2] {
        self.values
            .clone()
            .map(|values| values.into_iter().collect::<Option<Vec<f64>>>())
    }

    /// The shift between the versions: none where a run did not say its
    /// value, or a value is nought -- a run that took no processor time, a
    /// machine whose units hold nothing.
    fn shift(&self) -> Option<atomos_statistics::Shift> {
        let [before, candidate] = self.said();
        compared(&before?, &candidate?, self.criterion.confidence()).ok()
    }

    /// The verdict against its least change, in the words of its unit, or
    /// `unjudged` where there is no shift.
    fn verdict(&self) -> &'static str {
        self.shift().map_or("unjudged", |shift| {
            self.unit.verdict(shift.judged(self.least, self.criterion))
        })
    }
}

/// The quantities of `scenario`'s `runs`: the wall time and the processor
/// time of the programs the run started, each judged by its own row of the
/// table of budgets, `bound`, by its own criterion, gating by the row's
/// shift -- the wall time's where its row is an A/B regression and not a
/// measurement -- unless a test's claims did not all hold (`claimed`), its
/// runs then having done unlike work; for a test, the processor time its machine spent coming up until
/// its daemon started -- the boot to `multi-user.target`, read before any
/// claim was asked, and gating so -- and, said, that moment's clock, the
/// processor time and clock once every claim was answered, and its units'
/// memory; and for a cold build each image's bytes, said.
fn measures(
    scenario: &Scenario,
    (runs, claimed): (&[Vec<Measurement>; 2], bool),
    bound: &bounds::Judged,
) -> Vec<Measure> {
    let of = |name: &str,
              unit: Unit,
              (gates, least): (bool, f64),
              value: &dyn Fn(&Measurement) -> Option<f64>| Measure {
        name: name.to_owned(),
        unit,
        gates,
        least,
        criterion: Criterion::Interval,
        row: None,
        values: [0, 1].map(|index| runs[index].iter().map(value).collect()),
    };
    let programs = bound.processor.least;
    let mut measures = vec![
        Measure {
            criterion: Criterion::Estimate,
            row: Some(bound.wall.clone()),
            ..of(
                "wall",
                Unit::Seconds,
                (!claimed && bound.wall.gates, bound.wall.least),
                &|run| Some(run.wall),
            )
        },
        Measure {
            row: Some(bound.processor.clone()),
            ..of(
                "cpu",
                Unit::Seconds,
                (!claimed && bound.processor.gates, programs),
                &|run| Some(run.host.cpu),
            )
        },
    ];
    if scenario.tests() {
        let said = (false, MACHINE_LEAST);
        measures.extend([
            of(
                "machine-start-cpu",
                Unit::Seconds,
                (true, MACHINE_LEAST),
                &|run| {
                    run.machine
                        .as_ref()
                        .map(|said| of_nanoseconds(said.started.processor))
                },
            ),
            of("machine-start", Unit::Seconds, said, &|run| {
                run.machine
                    .as_ref()
                    .map(|said| of_nanoseconds(said.started.clock))
            }),
            of("machine-ready-cpu", Unit::Seconds, said, &|run| {
                let ready = run.machine.as_ref()?.ready.as_ref().ok()?;
                Some(of_nanoseconds(ready.processor))
            }),
            of("machine-ready", Unit::Seconds, said, &|run| {
                let ready = run.machine.as_ref()?.ready.as_ref().ok()?;
                Some(of_nanoseconds(ready.clock))
            }),
            of("machine-memory", Unit::Memory, said, &|run| {
                Some(of_bytes(run.machine.as_ref()?.memory_total()?))
            }),
        ]);
    }
    let mut images: Vec<&str> = runs
        .iter()
        .flatten()
        .flat_map(|run| run.images.iter().map(|(image, _)| image.as_str()))
        .collect();
    images.sort_unstable();
    images.dedup();
    for image in images {
        measures.push(of(
            &format!("bytes:{image}"),
            Unit::Bytes,
            (false, programs),
            &|run| {
                run.images
                    .iter()
                    .find(|(built, _)| built == image)
                    .map(|(_, bytes)| of_bytes(*bytes))
            },
        ));
    }
    measures
}

/// A scenario's runs compared and said: slower where a measure that gates
/// ([`measures`]) is beyond its least change by its criterion -- for the
/// programs' times the shift of each one's row of the table of budgets,
/// `bound`, or where that alone would fail it, the shift the row accepts for
/// this base -- and, measured again, slower in the first pass
/// too; else not resolved where the wall time is undecided, which its runs
/// cannot tell from noise, or where only the second pass finds slower a
/// wall time the first left not resolved; else held. A wall time whose row
/// is a measurement is counted and said ([`counted`]), and every other
/// measure said beside them, with its interval, and never judged -- a
/// machine's moment and memory, an image's bytes. With it, what it found of
/// each measure.
fn judged(
    scenario: &Scenario,
    (runs, claimed): (&[Vec<Measurement>; 2], bool),
    (bound, pass): (&bounds::Judged, &Pass),
    (output, rows): (&Output, &mut Rows),
) -> (Came, Found) {
    let mut summary = Summary::new(match pass {
        Pass::First => format!("Bench {}", scenario.name),
        Pass::Again(..) => format!("Bench {}, measured again", scenario.name),
    });
    let mut found = Found::default();
    let mut wanted_most = None;
    let mut used = Vec::new();
    let rounds = runs[0].len();
    let mut table = summary.table(["Measure", "Before", "Candidate", "Change"]);
    for measure in measures(scenario, (runs, claimed), bound) {
        // Every run's value, or none: a measure some run did not say is
        // said as such, never compared on the runs that did.
        let shift = measure.shift();
        let wall = measure.criterion == Criterion::Estimate;
        // Where the row's own shift alone fails it -- slower, or a wall time
        // undecided -- the shift its cell accepts judges it, and says that it
        // was needed; a cell spent or lapsed accepts nothing.
        let own = shift.map(|shift| shift.judged(measure.least, measure.criterion));
        let fails = matches!(own, Some(Verdict::Slower))
            || (wall && matches!(own, Some(Verdict::Undecided)));
        let accepted = measure
            .row
            .as_ref()
            .and_then(|row| row.accepted.as_ref())
            .filter(|accepted| fails && accepted.idle.is_none());
        let least = accepted.map_or(measure.least, |accepted| accepted.least);
        let verdict = shift.map(|shift| shift.judged(least, measure.criterion));
        // Measured again, only a measure the first pass found slower fails.
        let first_slowed = match pass {
            Pass::First => true,
            Pass::Again(_, first) => first.slowed.contains(&measure.name),
        };
        let first_unresolved = matches!(pass, Pass::Again(_, first) if first.unresolved);
        let gate = match verdict {
            // Its row a measurement: counted, said, and failing nothing.
            _ if measure.row.as_ref().is_some_and(|row| !row.gates) => {
                let [before, candidate] = measure.said().map(Option::unwrap_or_default);
                let wanted = shift.and_then(|shift| shift.rounds_to_resolve(measure.least, rounds));
                output.note(&counted(scenario, shift, (&before, &candidate), wanted));
                "said"
            }
            _ if !measure.gates => "said",
            Some(Verdict::Slower) if first_slowed => {
                found.slowed.push(measure.name.clone());
                "slower"
            }
            Some(Verdict::Slower) if wall && first_unresolved => {
                found.unresolved = true;
                "unresolved"
            }
            Some(Verdict::Slower) => {
                output.note(&format!(
                    "{}: its {} slower only when measured again, not in its first runs: the \
                     second runs' chance, and held",
                    scenario.name, measure.name
                ));
                "held"
            }
            Some(Verdict::Undecided) if wall => {
                found.unresolved = true;
                wanted_most = shift.and_then(|shift| shift.rounds_to_resolve(least, rounds));
                "unresolved"
            }
            _ => match accepted {
                Some(accepted) => {
                    used.push((measure.name.clone(), measure.least, accepted.clone()));
                    "accepted"
                }
                None => "held",
            },
        };
        said((scenario, pass), &measure, gate, (rows, &mut table));
    }
    let came = came_of(
        scenario,
        (&found, &used),
        (rounds, wanted_most, bound.wall.resolving()),
        output,
    );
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
    (came, found)
}

/// How `scenario` came out of a pass that `found` what it did of its
/// measures, the shifts its rows' cells accepted that it `used` said where
/// nothing failed: slower, not resolved -- at `rounds` a version, its noise
/// asking for `wanted`, against the wall time's shift `least` -- or held.
fn came_of(
    scenario: &Scenario,
    (found, used): (&Found, &[(String, f64, bounds::Accepted)]),
    (rounds, wanted, least): (usize, Option<usize>, f64),
    output: &Output,
) -> Came {
    if !found.slowed.is_empty() {
        return Came::Slower;
    }
    for (measure, own, accepted) in used {
        output.note(&format!(
            "{}: its {measure} beyond its own shift of {:.0} %, and held within its row's \
             cell of ci/budgets.tsv, {}: {}",
            scenario.name,
            own * 100.0,
            accepted.cell,
            accepted.reason
        ));
    }
    if found.unresolved {
        output.note(&unresolved_said(scenario, (rounds, wanted), least));
        return Came::LeftOut(UNRESOLVED.to_owned());
    }
    Came::Held
}

/// What the bench says of `scenario` whose wall time is not resolved at
/// `rounds` a version against its shift `least`: with the rounds a version
/// its noise asks for, `wanted`, or, where its interval was within the
/// shift, as only the second pass's slowdown of a wall time the first left
/// not resolved.
fn unresolved_said(
    scenario: &Scenario,
    (rounds, wanted): (usize, Option<usize>),
    least: f64,
) -> String {
    wanted.map_or_else(
        || {
            format!(
                "{}: measured, not resolved -- its wall time not resolved in its first runs, and \
                 slower only when measured again",
                scenario.name
            )
        },
        |wanted| {
            format!(
                "{}: measured, not resolved -- its wall time's interval at {rounds} rounds a \
                 version is wider than its shift of {:.0} %; about {wanted} rounds a version \
                 would resolve it on this machine's noise",
                scenario.name,
                least * 100.0
            )
        },
    )
}

/// One measure of a scenario's runs said: its row of `verdicts.tsv` and
/// of the scenario's summary, its gate's word `gate`.
fn said(
    (scenario, pass): (&Scenario, &Pass),
    measure: &Measure,
    gate: &str,
    (rows, table): (&mut Rows, &mut Table<'_, 4>),
) {
    let [before, candidate] = measure.said();
    let shift = measure.shift();
    let word = measure.verdict();
    let [before_median, candidate_median] =
        [&before, &candidate].map(|values| values.as_deref().map(median));
    let medians = [before_median, candidate_median]
        .map(|value| value.map_or_else(|| "-".to_owned(), |value| format!("{value:.3}")));
    let interval = shift.map_or(String::from("-\t-\t-\t-"), |shift| {
        format!(
            "{:.4}\t{:.4}\t{:.4}\t{:.4}",
            shift.factor, shift.low, shift.high, shift.confidence
        )
    });
    let _ = writeln!(
        rows.verdicts,
        "{}\t{}\t{}\t{}\t{}\t{}\t{interval}\t{:.2}\t{word}\t{gate}",
        scenario.name,
        pass.word(),
        measure.name,
        measure.unit.word(),
        medians[0],
        medians[1],
        measure.least,
    );
    let shown = |value: Option<f64>| {
        value.map_or_else(
            || "not said by every run".to_owned(),
            |value| measure.unit.said(value),
        )
    };
    table.row([
        measure.name.clone(),
        shown(before_median),
        shown(candidate_median),
        shift.map_or(
            String::from("not compared: a value of nought or missing"),
            |shift| {
                format!(
                    "\u{d7}{:.3} [{:.3}, {:.3}]",
                    shift.factor, shift.low, shift.high
                )
            },
        ) + " "
            + word
            + if measure.gates {
                ""
            } else {
                " (said, not judged)"
            },
    ]);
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
    let mut table = summary.table(["Phase", "Before", "Candidate", "Factor"]);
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
        table.row([
            name,
            format!("{:.2} s", median(&before)),
            format!("{:.2} s", median(&candidate)),
            factor,
        ]);
    }
}

#[cfg(test)]
mod tests;
