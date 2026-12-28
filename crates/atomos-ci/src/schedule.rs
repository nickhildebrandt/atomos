// SPDX-License-Identifier: Apache-2.0

//! The CI's scheduled jobs, each defined once, here (decision 0200: "every
//! scheduled job of the CI is defined once, as a portable job"): what it
//! runs, when, what it needs and where it runs. Everything else is written
//! from this definition -- the systemd user units a machine installs
//! (`cargo xtask schedule install`), and the table of `docs/ci.md`, which a
//! test holds to [`table`] -- so that a schedule said in two places can
//! never say two things.
//!
//! A schedule is written as systemd's `OnCalendar=` and as cron writes it,
//! the same times, so that a GitLab or GitHub schedule takes the same line
//! tomorrow that a timer takes today.
//!
//! The command line, `cargo xtask schedule list | show | run | verify |
//! install` ([`SCHEDULE`]), exits 0 where what was asked was done and
//! holds, 1 where it failed or does not hold, and 3 on a command line it
//! does not take.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Invocation, Operand};
use atomos_directories::{Base, Directories, Variable};
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use jiff::Timestamp;

use crate::process::Program;
use crate::snapshot::adopted::Given;
use crate::snapshot::{self, Kind, Places};
use crate::task::grammar::TASK_EXITS;
use crate::task::{Misread, operand, operands, optional, path_of};

/// `--checkout`: a checkout of the repository, whose adopted code the
/// advisory snapshot keeps the index entries of, or whose schedule code
/// this program is held to.
pub static CHECKOUT: Flag = Flag::long(
    "checkout",
    "the checkout whose adopted code the advisory snapshot keeps, or whose schedule code this program is held to",
)
.takes(Argument::new("DIRECTORY", atomos_arguments::Kind::Path));

/// A scheduled job, by its name, one of [`JOBS`].
const JOB: Argument = Argument::choice::<&'static Job>("JOB");

/// `schedule list`: the table of `docs/ci.md`'s "Scheduled jobs".
pub static LIST: Command = Command {
    description: "The table docs/ci.md says under \"Scheduled jobs\": each job, the command it \
                  runs, when, what it needs and where.",
    examples: &[Example {
        line: "cargo xtask schedule list",
        says: "every scheduled job of the CI, and when it runs",
    }],
    exits: TASK_EXITS,
    ..Command::named("list", "List the CI's scheduled jobs and when each runs")
};

/// `schedule show`: the files of the schedule's own code.
pub static SHOW: Command = Command {
    description: "Each file a change to which makes another schedule: what decides what the \
                  jobs do, what they read of a checkout, and the units they are installed as.",
    exits: TASK_EXITS,
    ..Command::named(
        "show",
        "Say the files of the schedule's own code, a path a line",
    )
};

/// `schedule run`: a job run here and now.
pub static RUN: Command = Command {
    description: "Runs the job in the working directory, as its timer would: a snapshot \
                  refreshed, a stage no tier runs started as cargo xtask test STAGE, the register of \
                  technology choices counted. The release's steps run by their own units and \
                  are refused here. With --checkout, the advisory snapshot's refresh also \
                  records and keeps the index entries of the crates that checkout's adopted \
                  code follows, fetched with the Rust release it pins; a checkout whose \
                  manifests or pin cannot be read fails it.",
    flags: &[&CHECKOUT],
    operands: &[Operand::new(JOB, Arity::One, "the job, by its name")],
    examples: &[
        Example {
            line: "cargo xtask schedule run toolchain-snapshot",
            says: "the toolchain snapshot refreshed now",
        },
        Example {
            line: "cargo xtask schedule run --checkout . advisory-snapshot",
            says: "the advisory snapshot refreshed, keeping what this checkout's adopted code needs",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named("run", "Run a scheduled job here and now")
};

/// `schedule verify`: a job's snapshot and timer, or this program, held to
/// what they must be.
pub static VERIFY: Command = Command {
    description: "With a JOB: whether the snapshot it keeps is current and its timer runs this \
                  program, and with --checkout too, whether the advisory snapshot keeps the \
                  index entry of every release that checkout's adopted code follows, each \
                  named. With --checkout alone: whether this program is built from the \
                  schedule's code the checkout holds, each file that differs named. Exit 1 \
                  where any of it does not hold.",
    flags: &[&CHECKOUT],
    operands: &[Operand::new(
        JOB,
        Arity::Optional,
        "the job whose snapshot and timer are held",
    )],
    examples: &[
        Example {
            line: "cargo xtask schedule verify advisory-snapshot",
            says: "whether the advisory snapshot is current and its timer runs this program",
        },
        Example {
            line: "cargo xtask schedule verify --checkout ~/atomos",
            says: "whether this program is the schedule of that checkout",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Hold a job's snapshot and timer, or this program, to what they must be",
    )
};

/// `schedule install`: this machine's jobs, installed.
pub static INSTALL: Command = Command {
    description: "Copies this task program to ~/.local/libexec/atomos, so that no checkout need \
                  stay in place, writes each gate machine's job of times as a systemd user \
                  service and timer, and enables the timers.",
    exits: TASK_EXITS,
    ..Command::named(
        "install",
        "Install this machine's jobs as systemd user timers",
    )
};

/// The noun `schedule`.
pub static SCHEDULE: Command = Command {
    description: "Every scheduled job of the CI is defined once (decision 0200): the systemd \
                  user units a machine installs and the table of docs/ci.md are written from \
                  the one definition.",
    commands: &[&LIST, &SHOW, &RUN, &VERIFY, &INSTALL],
    ..Command::named("schedule", "The CI's scheduled jobs, each defined once")
};

/// When a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schedule {
    /// One run after another, around the clock.
    Continuous,
    /// Every `hours` hours from midnight, and at once after a start that
    /// missed one.
    Every {
        /// The hours between two runs.
        hours: u8,
    },
    /// Once what it names has happened: a job of no times, which its
    /// event starts.
    Upon(&'static str),
}

impl Schedule {
    /// The schedule as a person reads it.
    #[must_use]
    pub fn said(self) -> String {
        match self {
            Self::Continuous => "always, one run after another".to_owned(),
            Self::Every { hours } => format!(
                "every {hours} hours, and at once after a start that missed one (`OnCalendar={}`, cron `{}`)",
                self.calendar().unwrap_or_default(),
                self.cron().unwrap_or_default()
            ),
            Self::Upon(event) => event.to_owned(),
        }
    }

    /// systemd's `OnCalendar=`, where the schedule is one of times.
    #[must_use]
    pub fn calendar(self) -> Option<String> {
        match self {
            Self::Continuous | Self::Upon(_) => None,
            Self::Every { hours } => Some(format!("00/{hours}:00")),
        }
    }

    /// cron's five fields, where the schedule is one of times.
    #[must_use]
    pub fn cron(self) -> Option<String> {
        match self {
            Self::Continuous | Self::Upon(_) => None,
            Self::Every { hours } => Some(format!("0 */{hours} * * *")),
        }
    }
}

/// Where a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Every machine that runs stages 1 and 2: each installs it.
    GateMachines,
    /// The router's VM, which runs it as a service of its own.
    RouterVm,
    /// The release VM, which runs the release lane's steps as units of
    /// their own (decision 0115).
    ReleaseVm,
    /// The test laptop, which keeps the release key: a file whose security
    /// the owner looks after (D-20261223-0652-2), opened as an encrypted
    /// credential.
    TestLaptop,
}

impl Place {
    /// The place as a person reads it.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::GateMachines => "every machine that runs stages 1 and 2",
            Self::RouterVm => "the router's VM",
            Self::ReleaseVm => "the release VM, `atomos-build4`",
            Self::TestLaptop => {
                "the test laptop, which keeps the release key, a file the owner looks after"
            }
        }
    }
}

/// What a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// A snapshot refreshed ([`crate::snapshot::refresh`]).
    Refresh(Kind),
    /// A stage of the pipeline that no tier runs, by its name, named after
    /// `test` (`cargo xtask test <stage>`) as the router's VM runs it; its
    /// times are kept under no tier ([`crate::model::kept_under`]).
    Stage(&'static str),
    /// A step of the release lane, its command as its unit runs it: run by
    /// its own units where it runs (`ci/jobs/atomos-release-*`, decision
    /// 0115), never by `schedule run`.
    Lane(&'static str),
    /// The looks of the register of technology choices counted, in the
    /// commit of the checkout the job runs in: each row looked at too long
    /// ago said ([`atomos_conformance::technology_register::lapsed`]) --
    /// the lapse a date makes, which no gate refuses (C-TECHNOLOGY-2).
    Looks,
    /// The upstreams the checkout the job runs in follows, and the crates
    /// its locks pin, read for newer releases, each a dated work item
    /// ([`crate::watch`]): the items said, and every source not read.
    Watch,
}

/// A scheduled job of the CI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Job {
    /// Its name: `cargo xtask schedule run <name>`, and its units'.
    pub name: &'static str,
    /// What it is, as the table names it.
    pub title: &'static str,
    /// What it does, as a sentence.
    pub does: &'static str,
    /// What it runs.
    pub work: Work,
    /// When.
    pub schedule: Schedule,
    /// What it needs beyond the machine.
    pub needs: &'static str,
    /// Where.
    pub place: Place,
}

impl Job {
    /// The command it runs, as a person types it.
    #[must_use]
    pub fn command(&self) -> String {
        match self.work {
            Work::Refresh(_) | Work::Looks | Work::Watch => {
                format!("cargo xtask schedule run {}", self.name)
            }
            Work::Stage(stage) => format!("cargo xtask test {stage}"),
            Work::Lane(command) => command.to_owned(),
        }
    }

    /// Its systemd units' name, without the suffix.
    #[must_use]
    pub fn unit(&self) -> String {
        format!("atomos-{}", self.name)
    }
}

/// The fuzz targets, around the clock.
pub const FUZZING: Job = Job {
    name: "fuzzing",
    title: "Fuzzing",
    does: "every fuzz target, `ATOMOS_FUZZ_SECONDS` long, rebuilt at each new `develop`",
    work: Work::Stage("fuzz"),
    schedule: Schedule::Continuous,
    needs: "AFL++ (`cargo-afl`)",
    place: Place::RouterVm,
};

/// The mutants, around the clock.
pub const MUTATION: Job = Job {
    name: "mutation",
    title: "Mutation",
    does: "the mutants, `ATOMOS_MUTATION_SCOPE=all`",
    work: Work::Stage("mutation"),
    schedule: Schedule::Continuous,
    needs: "`cargo-mutants`",
    place: Place::RouterVm,
};

/// The advisory snapshot (Q-625).
pub const ADVISORY_SNAPSHOT: Job = Job {
    name: "advisory-snapshot",
    title: "Advisory snapshot",
    does: "refreshes the local snapshot of the RustSec database that stages 1 and 2 judge against, and crates.io's index entries of the crates adopted code follows, for its yanked check; a snapshot older than 24 hours fails them",
    work: Work::Refresh(Kind::Advisories),
    schedule: Schedule::Every { hours: 6 },
    needs: "the network to RustSec's repository and crates.io's index, `cargo-deny`, `cargo-audit`",
    place: Place::GateMachines,
};

/// The toolchain snapshot: the current stable release of Rust.
pub const TOOLCHAIN_SNAPSHOT: Job = Job {
    name: "toolchain-snapshot",
    title: "Toolchain snapshot",
    does: "refreshes the local snapshot of Rust's current stable release, which `rust-toolchain.toml` is held to (§2); a snapshot older than 24 hours fails the stage that holds it",
    work: Work::Refresh(Kind::Toolchain),
    schedule: Schedule::Every { hours: 6 },
    needs: "the network to static.rust-lang.org, `curl`",
    place: Place::GateMachines,
};

/// The register of technology choices looked at again (the owner,
/// D-20261224-0545-5: "everywhere and always, look for old technology in
/// use and for speed to gain").
pub const TECHNOLOGY_CHOICES: Job = Job {
    name: "technology-choices",
    title: "Technology choices",
    does: "reads the register of `docs/planning/performance.md` from the commit of the checkout it runs in and names each row last looked at more than 60 days ago, failing where one is (`ci/jobs/atomos-technology-choices.{service,timer}`); no gate refuses a row for its age, only for what a change writes (C-TECHNOLOGY-2), and the `lint` stage notes how many rows want a look",
    work: Work::Looks,
    schedule: Schedule::Every { hours: 24 },
    needs: "a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run, as the fuzzing loop follows it",
    place: Place::RouterVm,
};

/// The upstream watch (decision 0125 §6, changed 2026-12-22; roadmap
/// M24.9): the one watcher of what atomos follows.
pub const UPSTREAM_WATCH: Job = Job {
    name: "upstream-watch",
    title: "Upstream watch",
    does: "reads every upstream the code of the checkout it runs in follows or is generated from -- a crates.io release, a Git tag or a Git commit, as the manifests declare it -- and every crate `Cargo.lock` and `fuzz/Cargo.lock` pin, and keeps each newer release as a dated work item, due by the intake's rule and said once as it opens, is raised, falls overdue, closes or is withdrawn (`ci/jobs/atomos-upstream-watch.{service,timer}`, its state in `~/.local/state/atomos-watch`); a source it could not read is said with the day it was last read, stale past two days, and fails the run",
    work: Work::Watch,
    schedule: Schedule::Every { hours: 24 },
    needs: "the network to crates.io and the upstreams' Git hosts; `curl`, Git, GNU tar and `sha256sum`; a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run, as the technology choices' job does",
    place: Place::RouterVm,
};

/// A release built where stage 3 tested it (decision 0115).
pub const RELEASE_BUILD: Job = Job {
    name: "release-build",
    title: "Release build",
    does: "in stage 3's own checkout: its tested programs packaged, nothing compiled, the run named; a commit built already is not built again (roadmap M2.14)",
    work: Work::Lane(
        "cargo xtask release build --environment reference --tested-by <run> --into ~/.local/state/atomos-release/builds <commit>",
    ),
    schedule: Schedule::Upon("after each green stage-3 run, as its last step"),
    needs: "stage 3's checkout and the programs it tested",
    place: Place::ReleaseVm,
};

/// The release signed as its one build (decision 0115 as amended on
/// 2026-12-24).
pub const RELEASE_SIGNATURE: Job = Job {
    name: "release-signature",
    title: "Release signature",
    does: "the release build's `SHA256SUMS` and `provenance.json` fetched; answered by `cargo xtask __release sign` through its path unit (`ci/jobs/atomos-release-sign.{path,service}`, `ci/jobs/tmpfiles.d/`, `ci/jobs/sysusers.d/`); held until the release set is a root of the epoch generator",
    work: Work::Lane("cargo xtask __release request <commit> <build> /var/lib/atomos-release-sign"),
    schedule: Schedule::Upon("once the release build of a candidate is there"),
    needs: "the release key, a file the owner keeps, opened as an encrypted credential",
    place: Place::TestLaptop,
};

/// Every scheduled job, in the order the table says them: the one list the
/// table, the units and the command line's choice of a job are written
/// from.
pub const JOBS: [&Job; 8] = [
    &FUZZING,
    &MUTATION,
    &ADVISORY_SNAPSHOT,
    &TOOLCHAIN_SNAPSHOT,
    &TECHNOLOGY_CHOICES,
    &UPSTREAM_WATCH,
    &RELEASE_BUILD,
    &RELEASE_SIGNATURE,
];

/// Each job's name, a value's one word, in [`JOBS`]'s order.
const JOB_NAMES: [&[&str]; JOBS.len()] = {
    let mut names: [&[&str]; JOBS.len()] = [&[]; JOBS.len()];
    let mut index = 0;
    while index < JOBS.len() {
        names[index] = std::slice::from_ref(&JOBS[index].name);
        index += 1;
    }
    names
};

/// A job named on the command line, by its name: `schedule run fuzzing`.
impl atomos_arguments::Choice for &'static Job {
    const NAMES: &'static [&'static [&'static str]] = &JOB_NAMES;
    const VALUES: &'static [Self] = &JOBS;
}

/// The job that refreshes `kind`'s snapshot.
#[must_use]
pub fn of(kind: Kind) -> &'static Job {
    match kind {
        Kind::Advisories => &ADVISORY_SNAPSHOT,
        Kind::Toolchain => &TOOLCHAIN_SNAPSHOT,
    }
}

/// The job named `name`.
#[must_use]
pub fn named(name: &str) -> Option<&'static Job> {
    JOBS.iter().copied().find(|job| job.name == name)
}

/// The table of `docs/ci.md`'s "Scheduled jobs", every job a row.
#[must_use]
pub fn table() -> String {
    let mut said = String::from(
        "| Job | Command | Schedule | Needs | Where |\n| --- | --- | --- | --- | --- |\n",
    );
    for job in JOBS {
        let _ = writeln!(
            said,
            "| {} | `{}`: {} | {} | {} | {} |",
            job.title,
            job.command(),
            job.does,
            job.schedule.said(),
            job.needs,
            job.place.said()
        );
    }
    said
}

/// The systemd user service of a scheduled job, its words to fill in:
/// unit text, kept as a file as every unit of the CI's own machines is --
/// the units of an image are another's, written with §12's baseline by
/// `atomos-modules`.
const SERVICE: &str = include_str!("../../../ci/jobs/atomos-job.service.in");

/// The systemd user timer of a scheduled job of times, its words to fill
/// in.
const TIMER: &str = include_str!("../../../ci/jobs/atomos-job.timer.in");

/// The systemd user service that runs `job` with `program`, the copy of
/// the workspace's task program the job is installed with.
#[must_use]
pub fn service(job: &Job, program: &Path) -> String {
    SERVICE
        .replace("@TITLE@", job.title)
        .replace("@PROGRAM@", &program.display().to_string())
        .replace("@JOB@", job.name)
}

/// The systemd user timer that starts `job`, where its schedule is one of
/// times.
#[must_use]
pub fn timer(job: &Job) -> Option<String> {
    let calendar = job.schedule.calendar()?;
    Some(
        TIMER
            .replace("@TITLE@", job.title)
            .replace("@CALENDAR@", &calendar),
    )
}

/// What installing the jobs of this machine writes, by its path: the task
/// program copied to `libexec`, and each gate machine's job of times, its
/// service and its timer, in `units`.
#[must_use]
pub fn installed(libexec: &Path, units: &Path) -> Vec<(PathBuf, String)> {
    let program = libexec.join("atomos-xtask");
    let mut files = Vec::new();
    for (job, timer) in JOBS
        .iter()
        .filter(|job| job.place == Place::GateMachines)
        .filter_map(|job| Some((job, timer(job)?)))
    {
        files.push((
            units.join(format!("{}.service", job.unit())),
            service(job, &program),
        ));
        files.push((units.join(format!("{}.timer", job.unit())), timer));
    }
    files
}

/// The files of the schedule's own code, each by its path in the workspace
/// and as this program was built from it: what decides what the jobs do,
/// what they read of a checkout -- its declarations of adopted code above all --
/// and the units they are installed as. A program built from other such
/// files is another schedule: `cargo xtask schedule verify --checkout
/// <DIRECTORY>` says whether this one is the checkout's, so that a machine
/// renews the program
/// its timers run when the line it judges changed the schedule, and never
/// keeps one that reads that line's lists as an older line wrote them.
///
/// The readers of other crates it reads a checkout with are of it too, each
/// held as that crate hands its source over: the register's
/// (`atomos_conformance::origin`, the declaration in each member's manifest),
/// the pin's (`atomos-toolchain-file`, and the TOML strings of `atomos-cargo`'s
/// `configuration` it reads the pin's with) and the register of technology
/// choices' (`atomos_conformance::technology_register`, with the page's reader
/// and the day's, which the job `technology-choices` counts its looks by), and
/// the reader of upstream versions the snapshot orders the index's releases by
/// (`atomos_intake::version`) -- a program that cannot read a line's
/// declarations, pin or register fails every refresh or look of that line
/// until it is renewed, and one that orders versions otherwise than the line
/// does keeps another snapshot than it. The driver's shared
/// modules the schedule's code calls (starting a program, the task's exit
/// codes, the model of the stages, the toolchain's stage, JSON, Git, today's
/// date) and the crates beneath every program of the driver
/// (`atomos-arguments`, `atomos-error`, `atomos-output`,
/// `atomos-syscall-process`, and `atomos-directories`, where a person's
/// directories are) are not the schedule's own: a change to them
/// renews no machine's program.
pub const CODE: [(&str, &[u8]); 17] = [
    (
        "crates/atomos-ci/src/schedule.rs",
        include_bytes!("schedule.rs"),
    ),
    (
        "crates/atomos-ci/src/snapshot/mod.rs",
        include_bytes!("snapshot/mod.rs"),
    ),
    (
        "crates/atomos-ci/src/snapshot/adopted.rs",
        include_bytes!("snapshot/adopted.rs"),
    ),
    (
        "crates/atomos-ci/src/snapshot/index.rs",
        include_bytes!("snapshot/index.rs"),
    ),
    (
        "crates/atomos-ci/src/adopted.rs",
        include_bytes!("adopted.rs"),
    ),
    atomos_conformance::origin::SOURCES[0],
    atomos_conformance::origin::SOURCES[1],
    atomos_conformance::origin::SOURCES[2],
    atomos_conformance::origin::SOURCES[3],
    atomos_conformance::technology_register::SOURCES[0],
    atomos_conformance::technology_register::SOURCES[1],
    atomos_conformance::technology_register::SOURCES[2],
    (
        "crates/atomos-toolchain-file/src/lib.rs",
        atomos_toolchain_file::SOURCE,
    ),
    (
        "crates/atomos-cargo/src/configuration.rs",
        atomos_cargo::configuration::SOURCE,
    ),
    (
        "crates/atomos-intake/src/version.rs",
        atomos_intake::version::SOURCE,
    ),
    ("ci/jobs/atomos-job.service.in", SERVICE.as_bytes()),
    ("ci/jobs/atomos-job.timer.in", TIMER.as_bytes()),
];

/// The files of [`CODE`] that the checkout at `checkout` holds otherwise
/// than this program was built from, each by its path -- and why, where
/// the checkout holds none or it cannot be read. None where this program
/// is the checkout's schedule.
#[must_use]
pub fn diverging(checkout: &Path) -> Vec<String> {
    CODE.iter()
        .filter_map(|(path, ours)| match std::fs::read(checkout.join(path)) {
            Ok(theirs) if theirs == *ours => None,
            Ok(_) => Some((*path).to_owned()),
            Err(error) => Some(format!("{path} ({})", atomos_error::said(&error))),
        })
        .collect()
}

/// What `cargo xtask schedule` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The jobs, as the table says them.
    List,
    /// A job run now, here; the advisories' refresh given a checkout.
    Run(&'static Job, Given),
    /// A snapshot judged: whether it is current.
    Check(Kind),
    /// The advisory snapshot judged for a checkout: whether it is current
    /// and keeps the index entries of every version the checkout adopts.
    CheckAdopted(PathBuf),
    /// The files of the schedule's own code, by their paths.
    Code,
    /// Whether this program was built from the schedule's code a checkout
    /// holds.
    CodeOf(PathBuf),
    /// This machine's jobs installed for the person, under systemd.
    Install,
}

/// A command line of `cargo xtask schedule` its tree takes and the command
/// does not: what its job and `--checkout` say of each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A check of a job that keeps no snapshot.
    #[error("{0} keeps no snapshot to check")]
    NoSnapshot(&'static str),
    /// `--checkout` given with a job that reads no checkout.
    #[error(
        "--checkout is taken by advisory-snapshot alone, whose index entries are of a checkout's adopted code, not by {0}"
    )]
    Checkout(&'static str),
    /// `verify` with neither a job nor `--checkout`.
    #[error(
        "verify holds a job's snapshot and timer (a JOB), or this program to a checkout's schedule code (--checkout DIRECTORY): name one"
    )]
    Unnamed,
}

/// Why a command of `cargo xtask schedule` failed.
#[derive(Debug, thiserror::Error)]
pub enum Failed {
    /// A snapshot could not be refreshed.
    #[error(transparent)]
    Refreshed(#[from] snapshot::Error),
    /// A snapshot checked is not current.
    #[error(transparent)]
    NotCurrent(#[from] snapshot::NotCurrent),
    /// The running task program could not be found.
    #[error("the task program that runs could not be found")]
    Program(#[source] std::io::Error),
    /// A stage's run could not be started.
    #[error("the stage's run could not be started")]
    Unrun(#[from] crate::process::Error),
    /// A stage's run failed.
    #[error("cargo xtask test {stage} ended with status {status}")]
    Ended {
        /// The stage.
        stage: &'static str,
        /// How it ended.
        status: String,
    },
    /// The commit of the checkout the job runs in could not be read.
    #[error("the commit of the checkout the job runs in could not be read")]
    Uncommitted(#[source] crate::repository::Error),
    /// The commit's register of technology choices could not be counted.
    #[error("the looks of the register of technology choices could not be counted")]
    Uncounted(#[source] atomos_conformance::technology_register::Unread),
    /// Looks of the register are due.
    #[error(
        "{count} row(s) of the register of technology choices want a look: look at each again and write the day (D-20261224-0545-5)"
    )]
    Lapsed {
        /// How many.
        count: usize,
    },
    /// The upstream watch could not run.
    #[error("the upstream watch could not run")]
    Unwatched(#[source] crate::watch::Error),
    /// Sources of the upstream watch could not be read.
    #[error(
        "{count} source(s) of the upstream watch could not be read, each said above with the day it was last read (decision 0147)"
    )]
    SourcesUnread {
        /// How many.
        count: usize,
    },
    /// A step of the release lane, which runs by its own units.
    #[error("{job} runs by its own units on {place}, not by cargo xtask schedule run")]
    Elsewhere {
        /// The job.
        job: &'static str,
        /// Where it runs.
        place: &'static str,
    },
    /// No person's place to install the jobs in.
    #[error("HOME is not set: there is no person's place to install the jobs in")]
    Homeless,
    /// No configuration directory of the person's to write the jobs'
    /// units in.
    #[error("there is no person's configuration directory to write the jobs' units in")]
    Unconfigured(#[source] atomos_directories::Error),
    /// The program the timers run is not this one: where this one keeps
    /// its snapshots elsewhere, the timers refresh a place no run reads.
    #[error(
        "the timers run {}, which is not this program: reinstall them with cargo xtask schedule install",
        .0.display()
    )]
    Outdated(PathBuf),
    /// This program is not built from the schedule's code a checkout
    /// holds: installed, its timers would read that checkout's declarations as
    /// another line wrote them.
    #[error(
        "this program is not built from the schedule's code {} holds: {diverging} differ; install it from there with cargo xtask schedule install",
        checkout.display()
    )]
    Diverged {
        /// The checkout.
        checkout: PathBuf,
        /// The files of the schedule's code that differ, said.
        diverging: String,
    },
    /// The program the timers run could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The program.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file of the install could not be written.
    #[error("{} could not be written", path.display())]
    Written {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// What an install before left could not be removed.
    #[error("{} could not be removed", path.display())]
    Removed {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// systemctl could not be run.
    #[error("systemctl {arguments} could not be run")]
    Unstarted {
        /// Its arguments.
        arguments: String,
        /// Why.
        #[source]
        source: crate::process::Error,
    },
    /// systemctl refused.
    #[error("systemctl {arguments} failed: {said}")]
    Refused {
        /// Its arguments.
        arguments: String,
        /// What it said.
        said: String,
    },
}

/// What the command line `invocation` reads asks of `cargo xtask
/// schedule`.
///
/// # Errors
///
/// [`Misused`], what its job and `--checkout` say of each other, which the
/// tree cannot say; [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const LIST) {
        return Ok(Ok(Asked::List));
    }
    if std::ptr::eq(command, &raw const SHOW) {
        return Ok(Ok(Asked::Code));
    }
    if std::ptr::eq(command, &raw const INSTALL) {
        return Ok(Ok(Asked::Install));
    }
    let checkout: Option<PathBuf> = optional(invocation, &CHECKOUT)?;
    if std::ptr::eq(command, &raw const RUN) {
        let job: &'static Job = operand(invocation, 0)?;
        return Ok(match (job.work, checkout) {
            (_, None) => Ok(Asked::Run(job, Given::Recorded)),
            (Work::Refresh(Kind::Advisories), Some(checkout)) => {
                Ok(Asked::Run(job, Given::Checkout(checkout)))
            }
            (_, Some(_)) => Err(Misused::Checkout(job.name)),
        });
    }
    let job: Option<&'static Job> = operands(invocation, 0)?.into_iter().next();
    Ok(match (job, checkout) {
        (None, None) => Err(Misused::Unnamed),
        (None, Some(checkout)) => Ok(Asked::CodeOf(checkout)),
        (Some(job), checkout) => match (job.work, checkout) {
            (Work::Stage(_) | Work::Lane(_) | Work::Looks | Work::Watch, _) => {
                Err(Misused::NoSnapshot(job.name))
            }
            (Work::Refresh(kind), None) => Ok(Asked::Check(kind)),
            (Work::Refresh(Kind::Advisories), Some(checkout)) => Ok(Asked::CheckAdopted(checkout)),
            (Work::Refresh(Kind::Toolchain), Some(_)) => Err(Misused::Checkout(job.name)),
        },
    })
}

/// `cargo xtask schedule`'s command `invocation` names, run: what the
/// process exits with.
pub(crate) fn run(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = crate::task::output(invocation);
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
    let places = Places::from_environment();
    let done = match asked {
        Asked::List => {
            atomos_output::answer(&table());
            Ok(())
        }
        Asked::Run(job, given) => run_job(job, &given, &places, &output),
        Asked::Check(kind) => checked(
            snapshot::check(kind, places.of(kind).as_deref(), Timestamp::now()),
            &places,
            &output,
        ),
        Asked::CheckAdopted(checkout) => checked(
            snapshot::check_adopted(
                places.of(Kind::Advisories).as_deref(),
                &checkout,
                Timestamp::now(),
            ),
            &places,
            &output,
        ),
        Asked::Code => {
            let paths: Vec<&str> = CODE.iter().map(|(path, _)| *path).collect();
            atomos_output::answer(&format!("{}\n", paths.join("\n")));
            Ok(())
        }
        Asked::CodeOf(checkout) => built_from(&checkout, &output),
        Asked::Install => install(&places, &output),
    };
    Ok(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            output.error(&atomos_error::said(&failed));
            ExitCode::FAILURE
        }
    })
}

/// `job` run now, the advisories' refresh `given` what it is given.
fn run_job(job: &Job, given: &Given, places: &Places, output: &Output) -> Result<(), Failed> {
    match job.work {
        Work::Refresh(kind) => {
            for said in snapshot::refresh(kind, places.of(kind).as_deref(), given)? {
                output.note(&said);
            }
            Ok(())
        }
        Work::Stage(stage) => {
            let ran = Program::new(std::env::current_exe().map_err(Failed::Program)?)
                .args(["test", stage])
                .run_in_place()?;
            if ran.success() {
                Ok(())
            } else {
                Err(Failed::Ended {
                    stage,
                    status: ran.status().to_string(),
                })
            }
        }
        Work::Lane(_) => Err(Failed::Elsewhere {
            job: job.name,
            place: job.place.said(),
        }),
        Work::Looks => looks(Path::new("."), crate::rules::today(), output),
        Work::Watch => watched(Path::new("."), places.home.as_deref(), output),
    }
}

/// The upstream watch over the checkout at `root`, its state beneath
/// `home`: each change of an item said, and each source not read; failed
/// where one was not.
fn watched(root: &Path, home: Option<&Path>, output: &Output) -> Result<(), Failed> {
    let home = home.ok_or(Failed::Homeless)?;
    let report =
        crate::watch::run(root, home, crate::toolchain::today()).map_err(Failed::Unwatched)?;
    told(&report, output)
}

/// What a run of the upstream watch said, said: each change of an item and
/// each source not read, a line each, and how many are open; failed where
/// a source was not read.
fn told(report: &crate::watch::Report, output: &Output) -> Result<(), Failed> {
    for line in report.lines() {
        output.note(&line);
    }
    output.note(&format!(
        "{} change(s) of the upstream watch's items said, {} open",
        report.said.len(),
        report.open
    ));
    if report.whole() {
        Ok(())
    } else {
        Err(Failed::SourcesUnread {
            count: report.readings.len(),
        })
    }
}

/// The looks of the register of technology choices in the commit the
/// checkout at `root` holds: each row looked at more than
/// [`atomos_conformance::technology_register::LOOK_DAYS`] days before
/// `today` said, and failed where one is.
fn looks(root: &Path, today: atomos_conformance::Day, output: &Output) -> Result<(), Failed> {
    use atomos_conformance::technology_register::{LOOK_DAYS, REGISTER, lapsed};
    let tree =
        crate::repository::committed(root, "HEAD", &[REGISTER]).map_err(Failed::Uncommitted)?;
    let lapses = lapsed(tree.file(REGISTER), today).map_err(Failed::Uncounted)?;
    for lapse in &lapses {
        output.note(lapse);
    }
    if lapses.is_empty() {
        output.note(&format!(
            "every row of {REGISTER} was looked at within {LOOK_DAYS} days of {today}"
        ));
        Ok(())
    } else {
        Err(Failed::Lapsed {
            count: lapses.len(),
        })
    }
}

/// Where the program the timers run is copied to, under the person's
/// home.
const LIBEXEC: &str = ".local/libexec/atomos";

/// The program the timers run, in [`LIBEXEC`].
const INSTALLED: &str = "atomos-xtask";

/// What an install before this one left there and nothing runs any more:
/// the advisory snapshot's Python job, whose units the install replaces.
const SUPERSEDED: &[&str] = &["advisory-snapshot.py"];

/// Whether this program is built from the schedule's code `checkout`
/// holds ([`diverging`]): said either way.
fn built_from(checkout: &Path, output: &Output) -> Result<(), Failed> {
    let diverging = diverging(checkout);
    if diverging.is_empty() {
        output.note(&format!(
            "this program is built from the schedule's code {} holds, its {} files the same",
            checkout.display(),
            CODE.len()
        ));
        Ok(())
    } else {
        Err(Failed::Diverged {
            checkout: checkout.to_owned(),
            diverging: diverging.join(", "),
        })
    }
}

/// A snapshot judged, `current` its verdict, and the program its timer
/// runs held to be this one: a timer that runs another refreshes what that
/// one reads, and a run of this one goes red a day later with nothing to
/// say why.
fn checked(
    current: Result<snapshot::Current, snapshot::NotCurrent>,
    places: &Places,
    output: &Output,
) -> Result<(), Failed> {
    let current = current?;
    output.note(&current.said);
    let Some(home) = places.home.as_ref() else {
        return Ok(());
    };
    let installed = home.join(LIBEXEC).join(INSTALLED);
    let theirs = match std::fs::read(&installed) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            output.note("no timer refreshes it here: cargo xtask schedule install installs them");
            return Ok(());
        }
        Err(source) => {
            return Err(Failed::Unread {
                path: installed,
                source,
            });
        }
    };
    let ours = std::env::current_exe()
        .and_then(std::fs::read)
        .map_err(Failed::Program)?;
    if theirs == ours {
        output.note(&format!(
            "its timer runs this program, {}",
            installed.display()
        ));
        Ok(())
    } else {
        Err(Failed::Outdated(installed))
    }
}

/// This machine's jobs installed for the person: the running task program
/// copied to `~/.local/libexec/atomos`, each job's units written to
/// `$XDG_CONFIG_HOME/systemd/user`, and their timers started; what an
/// install before it left that nothing runs any more, removed.
fn install(places: &Places, output: &Output) -> Result<(), Failed> {
    let home = places.home.as_ref().ok_or(Failed::Homeless)?;
    let libexec = home.join(LIBEXEC);
    // The configuration home by the one reading of a person's directories,
    // beneath the home the places name.
    let directories = Directories::of(|variable| match variable {
        Variable::Home => Some(home.as_os_str().to_owned()),
        other => std::env::var_os(other.word()),
    });
    let units = directories
        .base(Base::Config)
        .map_err(Failed::Unconfigured)?
        .join("systemd/user");
    let written = |path: &Path| {
        let path = path.to_owned();
        move |source| Failed::Written { path, source }
    };
    std::fs::create_dir_all(&libexec).map_err(written(&libexec))?;
    std::fs::create_dir_all(&units).map_err(written(&units))?;
    let program = std::env::current_exe().map_err(Failed::Program)?;
    let copy = libexec.join(INSTALLED);
    // Replaced whole, so that a running timer starts the old or the new.
    replace(
        &copy,
        Attributes::mode(0o755),
        Existing::Replaced,
        |mut file| std::io::copy(&mut std::fs::File::open(&program)?, &mut file).map(drop),
    )
    .map_err(written(&copy))?;
    for (path, text) in installed(&libexec, &units) {
        std::fs::write(&path, text).map_err(written(&path))?;
    }
    for name in SUPERSEDED {
        let path = libexec.join(name);
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(Failed::Removed {
                    path,
                    source: error,
                });
            }
            _ => {}
        }
    }
    let timers: Vec<String> = JOBS
        .iter()
        .filter(|job| job.place == Place::GateMachines && job.schedule.calendar().is_some())
        .map(|job| format!("{}.timer", job.unit()))
        .collect();
    for arguments in [
        vec!["--user".to_owned(), "daemon-reload".to_owned()],
        [
            vec!["--user".to_owned(), "enable".to_owned(), "--now".to_owned()],
            timers.clone(),
        ]
        .concat(),
    ] {
        let ran = Program::new("systemctl")
            .args(&arguments)
            .output(Duration::from_secs(60))
            .map_err(|source| Failed::Unstarted {
                arguments: arguments.join(" "),
                source,
            })?;
        if !ran.exit.success() {
            return Err(Failed::Refused {
                arguments: arguments.join(" "),
                said: String::from_utf8_lossy(&ran.errors).trim().to_owned(),
            });
        }
    }
    output.note(&format!(
        "the scheduled jobs {} installed in {}, run by {}",
        timers.join(", "),
        units.display(),
        copy.display()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use atomos_arguments::{Choice, Environment, Refusal, Why};
    use atomos_output::Output;

    use super::{
        Asked, JOBS, Job, Misused, Place, Schedule, Work, asked, installed, named, of, service,
        table, timer,
    };
    use crate::snapshot::adopted::Given;
    use crate::snapshot::{Kind, Places};

    /// `line`'s words, the program's name left out, read by the driver's
    /// tree: what the reader refuses, or what `schedule` is asked.
    fn read(line: &str) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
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

    /// Git asked in the repository at `root`, its own variables left out,
    /// which must succeed.
    fn git(root: &Path, arguments: &[&str]) {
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

    /// Verifies: REQ-CI-15, REQ-CI-16. Technique: boundary values -- a
    /// schedule that divides the day and keeps three missed runs within
    /// the snapshot's 24 hours. Oracle: specification -- Q-625's refresh at
    /// least daily.
    #[test]
    fn a_snapshot_is_refreshed_every_six_hours_within_its_day() {
        for kind in Kind::ALL {
            let job = of(kind);
            assert_eq!(job.work, Work::Refresh(kind));
            let Schedule::Every { hours } = job.schedule else {
                panic!("{} runs on a schedule of times", job.name);
            };
            assert!(
                u64::from(hours) * 4 <= 24 && 24 % u64::from(hours) == 0,
                "{hours}"
            );
            assert_eq!(job.place, Place::GateMachines);
        }
        assert_eq!(
            Schedule::Every { hours: 6 }.calendar().as_deref(),
            Some("00/6:00")
        );
        assert_eq!(
            Schedule::Every { hours: 6 }.cron().as_deref(),
            Some("0 */6 * * *")
        );
        assert_eq!(Schedule::Continuous.calendar(), None);
        assert_eq!(Schedule::Continuous.cron(), None);
    }

    /// Verifies: REQ-CI-16. Technique: exhaustive over the jobs. Oracle:
    /// specification -- each job defined once, found by its name, and the
    /// command line's choice of a job is the table's one list, its words
    /// each job's name in the table's order.
    #[test]
    fn every_job_is_named_once_and_found_by_its_name() {
        for (index, job) in JOBS.iter().enumerate() {
            assert_eq!(named(job.name), Some(*job));
            assert!(JOBS[..index].iter().all(|other| other.name != job.name));
        }
        assert_eq!(named("nothing"), None);
        assert_eq!(
            named("fuzzing").map(super::Job::command).as_deref(),
            Some("cargo xtask test fuzz")
        );
        let words: Vec<&[&str]> = <&Job as Choice>::NAMES.to_vec();
        let names: Vec<[&str; 1]> = JOBS.iter().map(|job| [job.name]).collect();
        assert_eq!(words, names);
        assert_eq!(<&Job as Choice>::VALUES, JOBS);
    }

    #[test]
    fn the_units_and_the_table_say_the_definition() {
        let job = of(Kind::Advisories);
        let unit = service(job, Path::new("/h/.local/libexec/atomos/atomos-xtask"));
        assert!(
            unit.contains(
                "\nExecStart=/h/.local/libexec/atomos/atomos-xtask schedule run advisory-snapshot\n"
            ),
            "{unit}"
        );
        assert!(
            unit.contains("\nDescription=atomos CI: Advisory snapshot\n") && !unit.contains('@'),
            "{unit}"
        );
        let timer = timer(job).expect("a timer");
        assert!(
            timer.contains("\nOnCalendar=00/6:00\n")
                && timer.contains("\nPersistent=true\n")
                && !timer.contains('@'),
            "{timer}"
        );
        assert_eq!(super::timer(JOBS[0]), None);
        let files = installed(Path::new("/l"), Path::new("/u"));
        let names: Vec<String> = files
            .iter()
            .map(|(path, _)| path.display().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "/u/atomos-advisory-snapshot.service",
                "/u/atomos-advisory-snapshot.timer",
                "/u/atomos-toolchain-snapshot.service",
                "/u/atomos-toolchain-snapshot.timer"
            ]
        );
        let table = table();
        assert_eq!(table.lines().count(), 2 + JOBS.len());
        assert!(table.contains(
            "| Advisory snapshot | `cargo xtask schedule run advisory-snapshot`: refreshes"
        ));
        assert!(table.contains("every 6 hours, and at once after a start that missed one (`OnCalendar=00/6:00`, cron `0 */6 * * *`)"));
    }

    /// Verifies: REQ-CI-16. Technique: equivalence partitioning over the
    /// jobs of no times -- the release lane's steps. Oracle: specification
    /// -- defined once with the rest and written in the table, installed by
    /// none of the CI's timers, run only by their own units.
    #[test]
    fn the_release_lane_s_steps_are_defined_once_and_run_by_their_own_units() {
        let lane: Vec<&Job> = JOBS
            .into_iter()
            .filter(|job| matches!(job.work, Work::Lane(_)))
            .collect();
        assert_eq!(
            lane.iter().map(|job| job.name).collect::<Vec<_>>(),
            ["release-build", "release-signature"]
        );
        let table = table();
        for job in &lane {
            assert!(
                table.contains(&format!("| {} | `{}`: ", job.title, job.command())),
                "{table}"
            );
            assert_eq!(
                read(&format!("schedule verify {}", job.name)).expect("read"),
                Err(Misused::NoSnapshot(job.name))
            );
            let failed = super::run_job(
                job,
                &Given::Recorded,
                &Places::default(),
                &Output::new(false),
            )
            .expect_err("run elsewhere");
            assert_eq!(
                failed.to_string(),
                format!(
                    "{} runs by its own units on {}, not by cargo xtask schedule run",
                    job.name,
                    job.place.said()
                )
            );
        }
        assert!(
            installed(Path::new("/l"), Path::new("/u"))
                .iter()
                .all(|(path, _)| !path.to_string_lossy().contains("release"))
        );
        assert_eq!(Schedule::Upon("once").calendar(), None);
        assert_eq!(Schedule::Upon("once").cron(), None);
        assert!(table.contains("| the release VM, `atomos-build4` |"));
        assert!(table.contains(
            "| the test laptop, which keeps the release key, a file the owner looks after |"
        ));
        assert!(table.contains("| once the release build of a candidate is there |"));
    }

    /// Verifies: REQ-CI-6, REQ-CI-16, REQ-CI-649, REQ-CI-650, CLI-035.
    /// Technique: equivalence partitioning over each command of the noun
    /// and over `--checkout` beside each kind of job -- a job that keeps
    /// the advisory snapshot, one that keeps the toolchain's, one that keeps
    /// none -- and neither; a job by a prefix that names one alone, and by
    /// one that names two. Oracle: specification -- the grammar of
    /// `docs/cli/standard.md` (decision 0285) as the commands' statics
    /// declare it, and a refusal at the usage status, 3.
    #[test]
    fn the_command_line_is_read_as_the_tree_declares_it() {
        let asked = |line: &str| read(line).expect(line);
        assert_eq!(asked("schedule list"), Ok(Asked::List));
        assert_eq!(asked("schedule show"), Ok(Asked::Code));
        assert_eq!(asked("schedule install"), Ok(Asked::Install));
        assert_eq!(
            asked("schedule run fuzzing"),
            Ok(Asked::Run(&super::FUZZING, Given::Recorded))
        );
        // A prefix that names one job alone names it (gnulib's argmatch).
        assert_eq!(
            asked("schedule run techno"),
            Ok(Asked::Run(&super::TECHNOLOGY_CHOICES, Given::Recorded))
        );
        for line in [
            "schedule run --checkout . advisory-snapshot",
            "schedule run advisory-snapshot --checkout .",
            "schedule run --checkout=. advisory-snapshot",
        ] {
            assert_eq!(
                asked(line),
                Ok(Asked::Run(
                    &super::ADVISORY_SNAPSHOT,
                    Given::Checkout(".".into())
                )),
                "{line}"
            );
        }
        assert_eq!(
            asked("schedule verify toolchain-snapshot"),
            Ok(Asked::Check(Kind::Toolchain))
        );
        assert_eq!(
            asked("schedule verify advisory-snapshot"),
            Ok(Asked::Check(Kind::Advisories))
        );
        assert_eq!(
            asked("schedule verify --checkout ../tree advisory-snapshot"),
            Ok(Asked::CheckAdopted("../tree".into()))
        );
        assert_eq!(
            asked("schedule verify --checkout /srv/checkout"),
            Ok(Asked::CodeOf("/srv/checkout".into()))
        );
        // What the tree takes and the command does not: said at the usage
        // status by the command.
        for (line, misused) in [
            (
                "schedule run --checkout . toolchain-snapshot",
                Misused::Checkout("toolchain-snapshot"),
            ),
            (
                "schedule run --checkout . fuzzing",
                Misused::Checkout("fuzzing"),
            ),
            (
                "schedule verify --checkout . toolchain-snapshot",
                Misused::Checkout("toolchain-snapshot"),
            ),
            ("schedule verify mutation", Misused::NoSnapshot("mutation")),
            (
                "schedule verify --checkout . release-build",
                Misused::NoSnapshot("release-build"),
            ),
            ("schedule verify", Misused::Unnamed),
        ] {
            assert_eq!(asked(line), Err(misused), "{line}");
        }
    }

    /// Verifies: REQ-CI-6, REQ-CI-16, CLI-035. Technique: equivalence
    /// partitioning over the reader's refusals -- a word no job is, a
    /// prefix of two jobs, an operand missing and one too many, a flag
    /// without its argument and one the command does not take, no command
    /// and a former one. Oracle: specification -- the grammar of
    /// `docs/cli/standard.md` (decision 0285) as the commands' statics
    /// declare it, and a refusal at the usage status, 3.
    #[test]
    fn a_command_line_the_tree_does_not_take_is_refused() {
        assert!(matches!(
            refused("schedule run nothing"),
            Refusal::InvalidArgument { of, why: Why::Choices { ambiguous: false, .. }, .. }
                if of == "JOB"
        ));
        assert!(matches!(
            refused("schedule run release-"),
            Refusal::InvalidArgument {
                why: Why::Choices {
                    ambiguous: true,
                    ..
                },
                ..
            }
        ));
        assert_eq!(refused("schedule run"), Refusal::MissingOperand("JOB"));
        assert_eq!(
            refused("schedule run fuzzing mutation"),
            Refusal::ExtraOperand("mutation".into())
        );
        assert_eq!(
            refused("schedule verify fuzzing mutation"),
            Refusal::ExtraOperand("mutation".into())
        );
        assert_eq!(
            refused("schedule show crates"),
            Refusal::ExtraOperand("crates".into())
        );
        assert!(matches!(
            refused("schedule verify --checkout"),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused("schedule list --checkout ."),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused("schedule install --all"),
            Refusal::Scan(_)
        ));
        assert_eq!(refused("schedule"), Refusal::MissingCommand);
        for former in ["check", "code", "again"] {
            assert!(
                matches!(
                    refused(&format!("schedule {former} fuzzing")),
                    Refusal::UnknownCommand { word, .. } if word == former
                ),
                "{former}"
            );
        }
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: state transition with a set
    /// clock -- no repository, a commit without the register, the register
    /// committed and read on its 60th day and its 61st, then a row changed
    /// in the working tree that the commit does not hold. Oracle:
    /// specification -- a lapse fails the scheduled job, never a gate; the
    /// job reads the commit, not the working tree, and says why it could
    /// not count.
    #[test]
    fn the_scheduled_job_fails_on_a_look_older_than_sixty_days() {
        use atomos_conformance::technology_register::REGISTER;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let output = Output::new(false);
        let day = |text: &str| atomos_conformance::Day::written(text).expect("a day");
        let said = |looked: &str| {
            super::looks(root, day(looked), &output).map_err(|failed| atomos_error::said(&failed))
        };
        let commit = |text: &str| {
            std::fs::create_dir_all(root.join("docs/planning")).expect("made");
            std::fs::write(root.join(REGISTER), text).expect("written");
            git(root, &["add", "."]);
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    "a register",
                ],
            );
        };
        let why = said("2026-12-24").expect_err("no repository");
        assert!(
            why.starts_with("the commit of the checkout the job runs in could not be read: "),
            "{why}"
        );
        git(root, &["init", "-q"]);
        commit("# Performance\n");
        assert_eq!(
            said("2026-12-24"),
            Err(
                "the looks of the register of technology choices could not be counted: \
                 docs/planning/performance.md:0: has no \"## Technology choices\" section, the \
                 register of D-20261224-0545-5 (C-TECHNOLOGY-1)"
                    .to_owned()
            )
        );
        let register = "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives \
                        compared | Open gap, carried by | Looked at |\n| --- | --- | --- | --- | \
                        --- | --- |\n| Build | rust-lld | Q-1 | GNU ld | none | 2026-12-24 |\n";
        commit(register);
        assert_eq!(said("2027-02-22"), Ok(()));
        let due = "1 row(s) of the register of technology choices want a look: look at each again \
                   and write the day (D-20261224-0545-5)";
        assert_eq!(said("2027-02-23"), Err(due.to_owned()));
        // A look written in the working tree and not committed is no look
        // of the commit the job reads.
        std::fs::write(
            root.join(REGISTER),
            register.replace("2026-12-24", "2027-02-23"),
        )
        .expect("written");
        assert_eq!(said("2027-02-23"), Err(due.to_owned()));
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: specification walk of the job's
    /// definition -- its command, its words, its row of the table, its
    /// router's units. Oracle: specification -- the definition and the
    /// units say one job, run on the router's VM in a checkout brought to
    /// develop first, and installed by no gate machine.
    #[test]
    fn the_technology_choices_job_is_the_router_s_and_its_units_say_it() {
        use atomos_conformance::technology_register::LOOK_DAYS;
        let job = &super::TECHNOLOGY_CHOICES;
        assert_eq!(job.command(), "cargo xtask schedule run technology-choices");
        assert!(
            job.does
                .contains(&format!("more than {LOOK_DAYS} days ago"))
        );
        assert_eq!(
            read("schedule run technology-choices").expect("read"),
            Ok(Asked::Run(job, Given::Recorded))
        );
        assert_eq!(
            read("schedule verify technology-choices").expect("read"),
            Err(Misused::NoSnapshot(job.name))
        );
        assert!(table().contains(&format!(
            "| {} | `{}`: reads the register",
            job.title,
            job.command()
        )));
        // The router's own units, as the definition says them; installed by
        // no gate machine.
        let service = include_str!("../../../ci/jobs/atomos-technology-choices.service");
        let timer = include_str!("../../../ci/jobs/atomos-technology-choices.timer");
        assert!(
            service.contains(&format!("\nExecStart=%h/.cargo/bin/{}\n", job.command())),
            "{service}"
        );
        // Its checkout brought to develop first, where its needs say.
        assert!(
            service.contains(
                "\nWorkingDirectory=%h/atomos-develop/atomos\n\
                 Environment=PATH=%h/.cargo/bin:/usr/local/bin:/usr/bin:/bin\n\
                 ExecStartPre=/usr/bin/git -C %h/atomos-develop/atomos pull --ff-only --quiet \
                 %h/atomos.bundle develop\n"
            ),
            "{service}"
        );
        // A run that hangs ends and fails, so the timer starts the next.
        assert!(service.contains("\nTimeoutStartSec=2h\n"), "{service}");
        assert!(job.needs.contains("`~/atomos-develop/atomos`"));
        assert!(job.needs.contains("`~/atomos.bundle`"));
        let calendar = job.schedule.calendar().expect("a job of times");
        assert!(
            timer.contains(&format!("\nOnCalendar={calendar}\n")),
            "{timer}"
        );
        assert_eq!(job.place, Place::RouterVm);
        assert!(
            installed(Path::new("/l"), Path::new("/u"))
                .iter()
                .all(|(path, _)| !path.to_string_lossy().contains("technology"))
        );
    }

    /// Verifies: REQ-CI-650. Technique: equivalence partitioning over a
    /// checkout -- this workspace, one whose file differs, one that lacks
    /// a file. Oracle: specification -- the schedule's code compared file by
    /// file with what this program was built from, each that differs named.
    #[test]
    fn the_program_is_the_schedule_of_the_checkout_whose_code_it_was_built_from() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // This workspace's files, copied by their paths.
        let workspace = directory.path().join("this-workspace");
        let checkout = &directory.path().join("checkout");
        for (path, bytes) in super::CODE {
            for (into, bytes) in [
                (
                    workspace.join(path),
                    std::fs::read(in_this_workspace(path)).expect("read"),
                ),
                (checkout.join(path), bytes.to_vec()),
            ] {
                std::fs::create_dir_all(into.parent().expect("a file's directory")).expect("made");
                std::fs::write(into, bytes).expect("written");
            }
        }
        assert_eq!(super::diverging(&workspace), Vec::<String>::new());
        assert_eq!(super::diverging(checkout), Vec::<String>::new());
        // An older line's reader of the list: its file differs.
        std::fs::write(
            checkout.join("crates/atomos-ci/src/adopted.rs"),
            "//! an older reader\n",
        )
        .expect("written");
        std::fs::remove_file(checkout.join("ci/jobs/atomos-job.timer.in")).expect("removed");
        assert_eq!(
            super::diverging(checkout),
            [
                "crates/atomos-ci/src/adopted.rs".to_owned(),
                "ci/jobs/atomos-job.timer.in (No such file or directory (os error 2))".to_owned()
            ]
        );
        let output = Output::new(false);
        let said = atomos_error::said(&super::built_from(checkout, &output).expect_err("another"));
        assert_eq!(
            said,
            format!(
                "this program is not built from the schedule's code {} holds: \
                 crates/atomos-ci/src/adopted.rs, ci/jobs/atomos-job.timer.in (No such file or \
                 directory (os error 2)) differ; install it from there with cargo xtask schedule \
                 install",
                checkout.display()
            )
        );
        super::built_from(&workspace, &output).expect("this workspace's");
    }

    /// The code of a Rust file of [`super::CODE`]: its lines up to its first
    /// test module, comments left out -- what the program is built from.
    fn code_of(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes)
            .lines()
            .take_while(|line| line.trim() != "#[cfg(test)]")
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether `letter` continues a Rust path's word.
    fn word(letter: char) -> bool {
        letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '_'
    }

    /// The module names a path's text `after` its head begins with: each
    /// lower-case word ended by `::`, and the word that ends it.
    fn segments(after: &str) -> Vec<&str> {
        let mut modules = Vec::new();
        for segment in after.split("::") {
            let end = segment
                .find(|letter| !word(letter))
                .unwrap_or(segment.len());
            if end == 0 {
                break;
            }
            modules.push(&segment[..end]);
            if end < segment.len() {
                break;
            }
        }
        modules
    }

    /// Where this workspace holds `path`, a file of the schedule's code or a
    /// module beside one: beneath `crates/` or `ci/jobs/`, each named, so
    /// that a change to one tests what reads it.
    fn in_this_workspace(path: &str) -> std::path::PathBuf {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        match path.strip_prefix("crates/") {
            Some(rest) => here.join("../../crates").join(rest),
            None => here.join("../../ci/jobs").join(
                path.strip_prefix("ci/jobs/")
                    .expect("in crates/ or ci/jobs/"),
            ),
        }
    }

    /// The file of this workspace the module path `modules` of the crate
    /// whose `src/` is `source` ends in: the deepest module file there is,
    /// else the crate's root.
    fn module_file(source: &str, modules: &[&str]) -> String {
        for depth in (1..=modules.len()).rev() {
            let at = modules[..depth].join("/");
            for candidate in [format!("{source}/{at}.rs"), format!("{source}/{at}/mod.rs")] {
                if in_this_workspace(&candidate).is_file() {
                    return candidate;
                }
            }
        }
        format!("{source}/lib.rs")
    }

    /// The `src/` of the workspace's crate whose library is `library`, from
    /// the repository's root, wherever the crate lies
    /// ([`atomos_testkit::workspace::crate_directories`]); `crates/<folder>`
    /// for a name no crate has.
    fn crate_source(library: &str) -> String {
        static DIRECTORIES: std::sync::OnceLock<Vec<std::path::PathBuf>> =
            std::sync::OnceLock::new();
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
        let directories = DIRECTORIES.get_or_init(|| {
            atomos_testkit::workspace::crate_directories(&crates).expect("the crates listed")
        });
        let folder = library.replace('_', "-");
        let within = directories
            .iter()
            .find(|directory| directory.file_name() == Some(std::ffi::OsStr::new(&folder)))
            .and_then(|directory| directory.strip_prefix(&crates).ok())
            .map_or_else(|| folder.clone(), |within| within.display().to_string());
        format!("crates/{within}/src")
    }

    /// The module files the code of the Rust file `path` of the schedule's
    /// code reaches, each with the head of the path that reaches it.
    fn reached_from(path: &str, bytes: &[u8]) -> Vec<(&'static str, String)> {
        let (source, file) = path.split_once("/src/").expect("a file of a crate's src/");
        let source = format!("{source}/src");
        let at: Vec<&str> = match file.trim_end_matches(".rs").trim_end_matches("/mod") {
            "lib" => Vec::new(),
            module => module.split('/').collect(),
        };
        let code = code_of(bytes);
        let mut ends = Vec::new();
        // A path from the crate's root, from this module, or from a module
        // it lies in, one `super::` for each step up.
        for head in ["crate::", "self::", "super::"] {
            for (index, _) in code.match_indices(head) {
                if code[..index].ends_with(word) || code[..index].ends_with("super::") {
                    continue;
                }
                let mut rest = &code[index..];
                let mut modules = if head == "crate::" {
                    rest = &rest[head.len()..];
                    Vec::new()
                } else {
                    let mut modules = at.clone();
                    rest = rest.strip_prefix("self::").unwrap_or(rest);
                    while let Some(after) = rest.strip_prefix("super::") {
                        modules.pop();
                        rest = after;
                    }
                    modules
                };
                modules.extend(segments(rest));
                ends.push((head, module_file(&source, &modules)));
            }
        }
        // A module the file declares lies beneath it.
        for line in code.lines() {
            let line = line.trim();
            let line = line
                .strip_prefix("pub(crate) ")
                .or_else(|| line.strip_prefix("pub "))
                .unwrap_or(line);
            let declared = line.strip_prefix("mod ");
            if let Some(name) = declared.and_then(|rest| rest.strip_suffix(';')) {
                let mut modules = at.clone();
                modules.push(name.trim());
                ends.push(("mod ", module_file(&source, &modules)));
            }
        }
        // A path into another crate of the workspace.
        for (index, _) in code.match_indices("atomos_") {
            if code[..index].ends_with(word) {
                continue;
            }
            let modules = segments(&code[index..]);
            let Some((name, modules)) = modules.split_first() else {
                continue;
            };
            if code[index + name.len()..].get(..2) != Some("::") {
                continue;
            }
            ends.push(("atomos_", module_file(&crate_source(name), modules)));
        }
        ends
    }

    /// Verifies: REQ-CI-650. Technique: exhaustive -- every path the code
    /// of the schedule's Rust files takes: `crate::`, `self::`, `super::`
    /// and `mod` within its crate, and `atomos_<crate>::` into another of
    /// the workspace, its comments and tests left aside. Oracle:
    /// specification -- the module each ends in is a file of the schedule's
    /// code, and so compared, or one the schedule names as not its own: the
    /// driver's shared modules, the parts of `atomos-conformance` that are
    /// its rule's and not the register's reader, and the crates beneath
    /// every program of the driver (review of block snapshotowner, findings
    /// 2 and 4: a path into another crate, or by `super::`, went unseen).
    #[test]
    fn every_module_the_schedule_s_code_reaches_is_of_it_or_named_shared() {
        let own: Vec<&str> = super::CODE.iter().map(|(path, _)| *path).collect();
        // What is not the schedule's own, by the file a path ends in or the
        // directory it lies in.
        let shared = [
            "crates/atomos-ci/src/process",
            "crates/atomos-ci/src/task",
            "crates/atomos-ci/src/model",
            "crates/atomos-ci/src/toolchain",
            "crates/atomos-ci/src/json",
            "crates/atomos-ci/src/repository",
            "crates/atomos-ci/src/rules",
            // The upstream watch runs where its checkout is, from a program
            // built from that checkout (`cargo xtask schedule run
            // upstream-watch` on the router's VM): no installed program
            // reads a checkout with another line's watch.
            "crates/atomos-ci/src/watch",
            "crates/atomos-conformance/src/lib.rs",
            "crates/atomos-conformance/src/manifests",
            "crates/atomos-conformance/src/origin/attribution",
            "crates/atomos-conformance/src/origin/cases",
            "crates/atomos-arguments/",
            "crates/atomos-directories/",
            "crates/atomos-error/",
            "crates/atomos-output/",
            "crates/atomos-syscall-process/",
            "crates/atomos-tsv/",
        ];
        let named = |file: &str| {
            own.contains(&file)
                || shared.iter().any(|place| {
                    file.strip_prefix(place).is_some_and(|rest| {
                        rest.is_empty() || place.ends_with('/') || rest.starts_with(['/', '.'])
                    })
                })
        };
        let mut reached = std::collections::BTreeSet::new();
        for (path, bytes) in super::CODE.iter().filter(|(path, _)| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "rs")
        }) {
            for (head, file) in reached_from(path, bytes) {
                assert!(
                    named(&file),
                    "{path} reaches {file} by {head}, which is neither the schedule's code nor named as not its own"
                );
                reached.insert(file);
            }
        }
        // The register's reader and the pin's are reached, and compared.
        for file in [
            "crates/atomos-conformance/src/origin/mod.rs",
            "crates/atomos-conformance/src/origin/declaration.rs",
            "crates/atomos-conformance/src/origin/sums.rs",
            "crates/atomos-toolchain-file/src/lib.rs",
            "crates/atomos-cargo/src/configuration.rs",
            "crates/atomos-ci/src/snapshot/index.rs",
        ] {
            assert!(
                reached.contains(file) && own.contains(&file),
                "{file}: {reached:?}"
            );
        }
        // The technology register's reader reaches nothing of its crate but
        // its own files -- itself, the page's reader and the day's -- so
        // that the job counts as its own code three files, not the rules of
        // the documents: a reader that came to use a larger module would
        // count it, and every change to that module would renew every
        // machine's program.
        let register: Vec<&str> = atomos_conformance::technology_register::SOURCES
            .iter()
            .map(|(path, _)| *path)
            .collect();
        assert_eq!(
            register,
            [
                "crates/atomos-conformance/src/technology_register.rs",
                "crates/atomos-conformance/src/markdown.rs",
                "crates/atomos-conformance/src/day.rs",
            ]
        );
        for (path, bytes) in atomos_conformance::technology_register::SOURCES {
            for (head, file) in reached_from(path, bytes) {
                assert!(
                    register.contains(&file.as_str()),
                    "{path} reaches {file} by {head}: the technology register's reader reaches \
                     no module of its crate but the page's reader and the day's"
                );
            }
            assert!(own.contains(&path), "{path} is not of the schedule's code");
        }
        // Every file it names exists in this workspace, the units among them.
        for (path, _) in super::CODE {
            assert!(in_this_workspace(path).is_file(), "{path}");
        }
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-274. Technique: scenario -- the
    /// upstream watch's job as its definition, its units and the table say
    /// it; run over a checkout that follows nothing, it reads nothing and
    /// passes; a run without a home has no state; a report with a source
    /// not read fails, one without passes. Oracle: specification (decision
    /// 0125 section 6, decision 0147: never a silent pass on a source not
    /// read).
    #[test]
    fn the_upstream_watch_is_the_router_s_daily_job_and_fails_on_a_source_not_read() {
        let job = &super::UPSTREAM_WATCH;
        assert_eq!(job.command(), "cargo xtask schedule run upstream-watch");
        // Run as the job runs, with no home to keep its state beneath.
        assert!(matches!(
            super::run_job(
                job,
                &Given::Recorded,
                &Places::default(),
                &Output::new(false)
            ),
            Err(super::Failed::Homeless)
        ));
        assert!(matches!(
            read(&format!("schedule run {}", job.name)),
            Ok(Ok(Asked::Run(run, Given::Recorded))) if run == job
        ));
        assert!(matches!(
            read(&format!("schedule verify {}", job.name)),
            Ok(Err(Misused::NoSnapshot(name))) if name == job.name
        ));
        assert_eq!(job.place, Place::RouterVm);
        assert!(table().contains(
            "| Upstream watch | `cargo xtask schedule run upstream-watch`: reads every upstream"
        ));
        let service = include_str!("../../../ci/jobs/atomos-upstream-watch.service");
        let timer = include_str!("../../../ci/jobs/atomos-upstream-watch.timer");
        assert!(
            service.contains(&format!("\nExecStart=%h/.cargo/bin/{}\n", job.command())),
            "{service}"
        );
        assert!(
            service.contains("\nWorkingDirectory=%h/atomos-develop/atomos\n"),
            "{service}"
        );
        let calendar = job.schedule.calendar().expect("a job of times");
        assert!(
            timer.contains(&format!("\nOnCalendar={calendar}\n")),
            "{timer}"
        );
        let output = Output::new(false);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("checkout");
        std::fs::create_dir_all(root.join("crates")).expect("made");
        std::fs::create_dir_all(root.join("fuzz")).expect("made");
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join("ci/generated.tsv"), "").expect("written");
        for lock in ["Cargo.lock", "fuzz/Cargo.lock"] {
            std::fs::write(root.join(lock), "version = 4\n").expect("written");
        }
        assert!(matches!(
            super::watched(&root, None, &output),
            Err(super::Failed::Homeless)
        ));
        let home = directory.path().join("home");
        super::watched(&root, Some(&home), &output).expect("nothing to read, nothing unread");
        assert!(
            home.join(crate::watch::STATE)
                .join(crate::watch::ITEMS)
                .exists()
        );
        assert!(matches!(
            super::watched(&directory.path().join("none"), Some(&home), &output),
            Err(super::Failed::Unwatched(_))
        ));
        let unread = crate::watch::Report {
            said: Vec::new(),
            readings: vec![crate::watch::items::Reading::Unread {
                source: "crates.io lib".to_owned(),
                why: "lib could not be read: timed out".to_owned(),
                last: None,
            }],
            open: 0,
        };
        assert!(matches!(
            super::told(&unread, &output),
            Err(super::Failed::SourcesUnread { count: 1 })
        ));
    }

    #[test]
    fn docs_ci_md_says_the_table_of_the_definition() {
        // Oracle: the definition. docs/ci.md holds the table whole between
        // its markers; ATOMOS_BLESS=1 writes it there.
        let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ci.md");
        let text = std::fs::read_to_string(&page).expect("docs/ci.md");
        let (begin, end) = ("<!-- schedule: begin -->\n", "<!-- schedule: end -->");
        let start = text.find(begin).expect("the table's first marker") + begin.len();
        let stop = start + text[start..].find(end).expect("the table's last marker");
        let made = format!("{}{}{}", &text[..start], table(), &text[stop..]);
        atomos_testkit::golden::held(&page, made);
    }
}
