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
//! The command line, `cargo xtask schedule list | show | run | install`
//! ([`atomos_task_grammar::schedule::SCHEDULE`]), the hidden `cargo xtask
//! __schedule began | ended` that systemd runs beside a job, and `cargo
//! xtask validate schedule`
//! ([`atomos_task_grammar::schedule::VALIDATE_SCHEDULE`]), exits 0 where
//! what was asked was done and holds, 1 where it failed or does not hold,
//! and 3 on a command line it does not take. `cargo xtask component confirm`
//! ([`atomos_task_grammar::schedule::CONFIRM`]) says an item of the upstream
//! watch, whose job this is, read.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_directories::{Base, Directories, Variable};
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, Name, exchanged, moved, replace};
use atomos_syscall_process::temporary::TemporaryDirectory;
use atomos_task_grammar::schedule::{
    BEGAN, CHECKOUT, DIRECTORY, DROP_INS, ENDED, HOME, INSTALL, JOB_NAMES, LIST, RUN, SHOW,
    UNITS_BUILT,
};
use atomos_unit_file::written::Unsayable;
use jiff::Timestamp;

use crate::job_units::{self, Runner, Units};
use crate::model::Stage;
use crate::process::Program;
use crate::snapshot::adopted::Given;
use crate::snapshot::{self, Kind, Places, toolchain};
use crate::task::grammar::{DRY_RUN, INTO, RELEASE};
use crate::task::{Misread, operand, operands, optional, path_of};
use crate::tools::{self, Host};

/// The hours of a day: a schedule of every so many runs once a day.
const DAY_HOURS: u8 = 24;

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
    /// Once a day at `hour`:`minute`, and at once after a start that
    /// missed one: a job whose hour is given, as the guard's of a night
    /// whose machine starts it then.
    Daily {
        /// The hour of the day, 0 to 23.
        hour: u8,
        /// The minute of the hour, 0 to 59.
        minute: u8,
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
            Self::Daily { hour, minute } => format!(
                "daily at {hour:02}:{minute:02}, and at once after a start that missed one (`OnCalendar={}`, cron `{}`)",
                self.calendar().unwrap_or_default(),
                self.cron().unwrap_or_default()
            ),
            Self::Upon(event) => event.to_owned(),
        }
    }

    /// systemd's `OnCalendar=`, where the schedule is one of times, in the
    /// form systemd itself normalises it to (`systemd.time(7)`): every day
    /// at midnight for a day's hours -- an hour repeated every 24 hours,
    /// `00/24`, is refused by systemd 257, so that a timer written so never
    /// starts --, from midnight every `hours` hours within the day for
    /// fewer.
    #[must_use]
    pub fn calendar(self) -> Option<String> {
        match self {
            Self::Continuous | Self::Upon(_) => None,
            Self::Every { hours: DAY_HOURS } => Some("*-*-* 00:00:00".to_owned()),
            Self::Every { hours } => Some(format!("*-*-* 00/{hours}:00:00")),
            Self::Daily { hour, minute } => Some(format!("*-*-* {hour:02}:{minute:02}:00")),
        }
    }

    /// cron's five fields, where the schedule is one of times.
    #[must_use]
    pub fn cron(self) -> Option<String> {
        match self {
            Self::Continuous | Self::Upon(_) => None,
            Self::Every { hours } => Some(format!("0 */{hours} * * *")),
            Self::Daily { hour, minute } => Some(format!("{minute} {hour} * * *")),
        }
    }

    /// The time between two good runs, which the watch judges a job's
    /// liveness by (decision 0412 point 3): half a day for a continuous
    /// job, an item after a day without a good run (01-cirust7 item 6);
    /// none for a job of an event, whose event's run is judged.
    #[must_use]
    pub fn period(self) -> Option<jiff::SignedDuration> {
        match self {
            Self::Continuous => Some(jiff::SignedDuration::from_hours(12)),
            Self::Every { hours } => Some(jiff::SignedDuration::from_hours(i64::from(hours))),
            Self::Daily { .. } => Some(jiff::SignedDuration::from_hours(i64::from(DAY_HOURS))),
            Self::Upon(_) => None,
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
    /// The build machines' idle class: work that yields to every gate, on
    /// the machines that run them, each at the least priority the machine
    /// has and each a share of the work of its own (decision 0059, amended
    /// 2026-12-28: the router's disk holds fuzzing alone).
    IdleBuildMachines,
    /// One machine of the build machines' idle class: the same least
    /// priority, on a single gate machine, so that a job whose record is
    /// one list keeps it on one host (the exploration's, roadmap M0.25).
    OneIdleBuildMachine,
    /// The release VM, which runs the release lane's steps as units of
    /// their own (decision 0115).
    ReleaseVm,
    /// The test laptop, which keeps the release key: a file whose security
    /// the owner looks after (D-20261223-0652-2), opened as an encrypted
    /// credential.
    TestLaptop,
    /// QA's guard VM, `atomos-build22`: paid as it goes and never evicted,
    /// where a night's guard waits for a queued landing row
    /// (D-20261229-1656's release).
    GuardVm,
    /// A VM of the landing pool, at the lowest priority: the queue's runs
    /// go first (landingdesign §3.2).
    LandingPool,
}

impl Place {
    /// The one machine the place names, where it names one by its name:
    /// the name [`Place::said`] writes between its backticks, written
    /// there alone, so that what the place says is what the watch holds
    /// its jobs to.
    #[must_use]
    pub fn machine(self) -> Option<&'static str> {
        match self {
            Self::ReleaseVm | Self::GuardVm => self.said().split('`').nth(1),
            Self::GateMachines
            | Self::RouterVm
            | Self::IdleBuildMachines
            | Self::OneIdleBuildMachine
            | Self::TestLaptop
            | Self::LandingPool => None,
        }
    }

    /// The place as a person reads it.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::GateMachines => "every machine that runs stages 1 and 2",
            Self::RouterVm => "the router's VM",
            Self::IdleBuildMachines => {
                "the build machines' idle class: every gate machine at the least priority it \
                 has (`CPUWeight=idle`, `Nice=19`, `IOSchedulingClass=idle`), a gate always \
                 first; each machine its own share `<i>/<n>`"
            }
            Self::OneIdleBuildMachine => {
                "one machine of the build machines' idle class: a single gate machine, its \
                 record there alone, at the least priority it has (`CPUWeight=idle`, `Nice=19`, \
                 `IOSchedulingClass=idle`), a gate always first"
            }
            Self::ReleaseVm => "the release VM, `atomos-build4`",
            Self::TestLaptop => {
                "the test laptop, which keeps the release key, a file the owner looks after"
            }
            Self::GuardVm => "QA's guard VM, `atomos-build22`",
            Self::LandingPool => {
                "a VM of the landing pool, at the lowest priority (the queue's runs first)"
            }
        }
    }
}

/// What a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// A snapshot refreshed ([`crate::snapshot::refresh`]).
    Refresh(Kind),
    /// A stage of the pipeline, outside every tier: run in the checkout the
    /// job runs in, once the person's part of what the stage needs is
    /// installed there and under the release that checkout pins alone
    /// ([`crate::tools::provide`]).
    Stage(Stage),
    /// A step of the release lane, its command as its unit runs it: run by
    /// its own units where it runs (`ci/jobs/atomos-release-*`, decision
    /// 0115), never by `schedule run`.
    Lane(&'static str),
    /// The upstreams the checkout the job runs in follows, the crates its
    /// locks pin and the dated facts it holds, read for newer releases and
    /// their days, each a dated work item (`atomos-watch`, a program of its
    /// own the job builds and starts with `cargo run`): the items said and
    /// published, and every source not read.
    Watch,
    /// Every absolute budget of the checkout the job runs in found judged
    /// in the last run of stage 3's `budgets` step, by the record the step
    /// keeps in the machine's history ([`crate::budgets::record`]): what
    /// it finds said.
    Judged,
    /// A step of a continuous job, its command as a person types it: run
    /// one after another by the unit of the place it runs on, never by
    /// `schedule run`.
    Step(&'static str),
    /// The effect stage run once sharing no image step, and every result of
    /// a step more than one test ran held to the first kept under its key
    /// ([`crate::steps`]): what differs said, and failed where anything does
    /// or nothing was compared.
    Compared,
    /// The machine's scheduled jobs read as systemd keeps them, with each
    /// one's ends and the schedule's code the reading program was built
    /// from, and kept as the machine's reading
    /// ([`crate::liveness::reading`]), which the upstream watch judges.
    Read,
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
    /// Its systemd user units, where the schedule writes them
    /// ([`job_units::units`]):
    /// none where its place installs units of its own, or where they are
    /// still files of `ci/jobs/`, written by hand.
    pub units: Option<Units>,
}

impl Job {
    /// The command it runs, as a person types it.
    #[must_use]
    pub fn command(&self) -> String {
        match self.work {
            // A stage's too: the run that installs what the stage builds
            // with and runs it under the pinned release, never the stage
            // alone, which would build with whatever rustup chooses.
            Work::Refresh(_)
            | Work::Watch
            | Work::Judged
            | Work::Stage(_)
            | Work::Compared
            | Work::Read => format!("cargo xtask schedule run {}", self.name),
            Work::Lane(command) | Work::Step(command) => command.to_owned(),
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
    does: "every fuzz target, each its share of an `ATOMOS_FUZZ_SECONDS` campaign on a processor of its own, rebuilt at each new `develop`",
    work: Work::Stage(Stage::Fuzz),
    schedule: Schedule::Continuous,
    needs: "AFL++ (`cargo-afl`)",
    place: Place::RouterVm,
    units: None,
};

/// Every crate's mutants, around the clock (decision 0059 as amended
/// 2026-12-23): [`crate::continuous::mutate`].
pub const MUTATION: Job = Job {
    name: "mutation",
    title: "Mutation",
    does: "the next part of every crate's mutants, the crates by risk -- the core, \
           cryptography, the readers of what comes from outside, the rest -- each run again \
           only where what decides its mutants moved, recorded in the results' `mutation.tsv`",
    work: Work::Step("cargo xtask __mutation run <results>"),
    schedule: Schedule::Continuous,
    needs: "`cargo-mutants` and the tests' tools (`cargo xtask setup --for mutation`)",
    place: Place::IdleBuildMachines,
    units: None,
};

/// Exploration of unknown ground, a generator a day in turn (roadmap
/// M0.25; the owner, 2026-12-29: always reach out into unknown ground):
/// [`crate::explore`].
pub const EXPLORATION: Job = Job {
    name: "exploration",
    title: "Exploration",
    does: "the generator of the exploration's registry whose turn it is -- never run, or run the longest ago -- run for its budget from a seed drawn and said first, every draw judged and the rare states it reached counted, recorded in the results' `exploration.tsv`, of which `cargo xtask exploration show <results>/exploration.tsv` is the exploration map; a find, or a run that reached no rare state, exits 4 with its seed and the command that replays it",
    work: Work::Step("cargo xtask __exploration run <results>"),
    schedule: Schedule::Every { hours: 24 },
    needs: "the tests' tools (`cargo xtask setup`); a checkout of `develop` of its own, its unit's working directory, brought to the newest `develop` before each run; its unit's `OnFailure=`, which reports a red run with its seed to the coordinator -- each the coordinator's to install",
    place: Place::OneIdleBuildMachine,
    units: None,
};

/// The tier after landing on each move of `develop` (the study
/// landingdesign's tier P, [`crate::after_landing`]): the whole tree's
/// coverage of decision 0358 point 2 among it, which a landing's own lines
/// alone are judged by before it.
pub const AFTER_LANDING: Job = Job {
    name: "after-landing",
    title: "After-landing tier",
    does: "the `after-landing` tier on the newest `develop`, in a fresh tree of it, the crates fetched once and every stage offline: the docs whole, every corpus replayed, the tests and the flakes' rounds of the crates the landed range changed -- where it puts every crate in scope, the tests judged once, by coverage's instrumented run -- the whole tree's coverage, its gaps lowered from its measure into the run's directory, a loss failed with its file named and given its owner and a day (decision 0358 point 2), within 90 minutes, a run past them `cut`, said, and never the start of the next range; develop's record kept of every test's and job's outcome, signature, time and level, each level that moved an event; each red new since the run before -- a test, a build that broke, the docs, a corpus's replay -- queued for the bisect's unit, three a run, or said for the duty with its log; a move no judging run started after within three hours said (`cargo xtask __after-landing overdue --develop <record> --spool <spool>`)",
    work: Work::Lane(
        "cargo xtask __after-landing run --repository <clone> --develop <record> --spool <spool> --into <target> --attention <file>",
    ),
    schedule: Schedule::Upon(
        "on each move of `develop`: the landing writes the move into the spool, whose `DirectoryNotEmpty=` path unit starts the run, one at a time, again after a run while a move waits; and every hour by a timer of its own, so that an unjudged run is run again",
    ),
    needs: "`cargo-llvm-cov`; a clone of the repository whose `develop` the landing moves, a spool directory the landing writes each move into (its top, and each block's lane and commits), develop's record, a target directory of the runner's own -- each the coordinator's to install, with the unit's `Nice=19` and `CPUWeight=1`, the lowest weight a unit takes, so that the queue's runs go first",
    place: Place::LandingPool,
    units: None,
};

/// The bisect of each red the tier after landing queued (the study
/// landingdesign §3.7; the coordinator's ruling of 2026-12-29, point 3):
/// a unit of its own, below the judging run, never while a move waits.
pub const AFTER_LANDING_BISECT: Job = Job {
    name: "after-landing-bisect",
    title: "After-landing bisect",
    does: "each red the `after-landing` tier queued in develop's record, one at a time, the oldest first, by the one bisect engine over the landed batches -- a test's culprit proven by five runs red with it and five green without, a build's, the docs' or a replay's by one each way -- each bisect within four hours; the culprit's revert prepared as a commit under `refs/after-landing/reverts/`, written into the record's reverts for the queue's head (four a day) or proposed to the duty, and said; no branch moved, QA lands it; while a move waits in the spool, nothing is bisected and it exits 75, so that the move is judged first",
    work: Work::Lane(
        "cargo xtask __after-landing bisect --repository <clone> --develop <record> --spool <spool> --into <target> --attention <file>",
    ),
    schedule: Schedule::Upon(
        "by a timer of its own, ten minutes after its last start ended (`OnUnitInactiveSec=10min`), one start at a time",
    ),
    needs: "the clone, the spool, the record and a target directory of the bisect's own -- each the coordinator's to install, with the unit's `Nice=19`, `CPUWeight=idle` and `IOSchedulingClass=idle`: below the judging run, which keeps a weight",
    place: Place::LandingPool,
    units: None,
};

/// The tests and the fuzz targets under the sanitizers, once a day
/// (decision 0259 §10 and §13): its share of the router's VM measured
/// first, the round's builds and runs about 6.2 hours of a processor there
/// for AddressSanitizer and 0.2 for ThreadSanitizer of the VM's 144 a day
/// (measurement 0390; roadmap M0.135).
pub const SANITIZERS: Job = Job {
    name: "sanitizers",
    title: "Sanitizers",
    does: "the tests of every crate with `unsafe` or a binding of a C library and every fuzz target over its corpus under AddressSanitizer, the tests of the crates with `unsafe` under ThreadSanitizer, through the pinned toolchain's targets; their reports in `~/continuous/results`",
    work: Work::Stage(Stage::Sanitizers),
    schedule: Schedule::Every { hours: 24 },
    needs: "the toolchain's targets `x86_64-unknown-linux-gnuasan` and `x86_64-unknown-linux-gnutsan` (`rustup target add`)",
    place: Place::RouterVm,
    units: None,
};

/// Every absolute budget found judged where it fails (roadmap M0.503): a
/// shared machine never fails one over its limit, so a day without a run
/// of stage 3's `budgets` step, or a budget no run has judged, would leave
/// the budgets unjudged unseen.
pub const BUDGETS_JUDGED: Job = Job {
    name: "budgets-judged",
    title: "Budgets judged",
    does: "finds every absolute budget of `ci/budgets.tsv` in the checkout it runs in judged within its bound in the last run of stage 3's `budgets` step, by the record that step keeps in the machine's history (`budgets-judged.tsv`, a row a budget and the step's own) and reads back as it ends; red, naming each, for a budget that run did not judge within its bound -- one added to the table alone among them --, a last run more than a day old, no record, or a record that cannot be read; a budget the run's own tree did not list yet waits for its first run, said with its due time, a day after the commit that added it, and is red after it",
    work: Work::Judged,
    schedule: Schedule::Every { hours: 24 },
    needs: "the history the release VM's stage-3 runs keep, `$XDG_STATE_HOME/atomos-ci/<machine>/` or where their `ATOMOS_CI_HISTORY` names it; a checkout of `develop` of its own, its unit's working directory, brought to the newest `develop` before each run (`git fetch origin develop`, `git checkout --detach FETCH_HEAD`, its unit's `ExecStartPre=`); its unit's `OnFailure=`, which reports a red run with the budgets it names to the coordinator -- each the coordinator's to install",
    place: Place::ReleaseVm,
    units: None,
};

/// The nightly guard of repeatable image steps (D-20261229-1656): within a
/// run the effect stage's tests share the results of steps with the same
/// key, and the index tables and compressed blocks with them
/// (D-20261230-1927-17), so that a shared run never makes one twice to see
/// whether it is repeatable; once a night a run shares nothing and
/// compares.
pub const STEPS_COMPARED: Job = Job {
    name: "steps-compared",
    title: "Steps compared",
    does: "the effect stage run once on the newest `develop` sharing no image step, index table or compressed block: every test keeps each step's result, each table it derives and each block it compresses as its own, and every one more than one test made is held, byte for byte, to the first the run kept under the same key; red, naming the step's summary and module, both tests, both digests and the paths whose entries differ, for every step whose result is not repeatable, naming the table's index or the block, both tests, both digests and the first byte that differs, for every table or block made otherwise for one test -- of a pack's blocks its first forty, the others counted --, and where nothing was compared or a comparison went unwritten; each run kept in the machine's history (`steps-compared.tsv`), which `cargo xtask validate schedule steps-compared` reads, red where the last run ended more than 48 hours ago, did not find every repeated step, index table and compressed block alike, or is not there (D-20261229-1656, D-20261230-1927-17)",
    work: Work::Compared,
    // The hour the release names: build22 starts it at 23:30.
    schedule: Schedule::Daily {
        hour: 23,
        minute: 30,
    },
    needs: "a build VM's room for one effect stage, about 25-40 processor-hours, and its disk for the first result of every step and the first of every index table and compressed block, and a file for each of those; a checkout of its own, brought to the newest `develop` before each run (`git fetch origin develop`, `git checkout --detach FETCH_HEAD`, its unit's `ExecStartPre=`); QA owns it and judges its result; it waits where a landing row is queued on its VM, and a night without it is said, never counted as green -- its units the coordinator's to install",
    place: Place::GuardVm,
    units: None,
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
    units: Some(job_units::ADVISORIES),
};

/// The toolchain snapshot: the current stable release of Rust, and the
/// candidate of the next.
pub const TOOLCHAIN_SNAPSHOT: Job = Job {
    name: "toolchain-snapshot",
    title: "Toolchain snapshot",
    does: "refreshes the local snapshot of Rust's current stable release, which `rust-toolchain.toml` is held to (§2), and records the next release's candidate, signed on dev-static.rust-lang.org before its day, as `next`, comparing the release with it on its day; each release's manifest believed by its signature (Q-283); a snapshot older than 24 hours fails the stage that holds it, and a candidate fails nothing",
    work: Work::Refresh(Kind::Toolchain),
    schedule: Schedule::Every { hours: 6 },
    needs: "the network to static.rust-lang.org and dev-static.rust-lang.org, `curl`, and the verifier the install lays beside the task program",
    place: Place::GateMachines,
    units: Some(job_units::TOOLCHAIN),
};

/// The hours between two runs of the upstream watch, by which the watch
/// stamps its published tables stale (`atomos-watch`).
pub const WATCH_HOURS: u8 = 24;

/// The upstream watch (decision 0125 §6, changed 2026-12-22; decision 0412
/// point 3; roadmap M24.9): the one watcher of what atomos follows and of
/// every date it keeps.
pub const UPSTREAM_WATCH: Job = Job {
    name: "upstream-watch",
    title: "Upstream watch",
    does: "reads every upstream the code of the checkout it runs in follows or is generated from -- a crates.io release, a Git tag or a Git commit, as the manifests declare it, and of a ported crate what its upstream changed after the point it follows in the files its `ATTRIBUTION.md` names -- and every crate `Cargo.lock` and `fuzz/Cargo.lock` pin, and keeps each newer release as a dated work item, due by the intake's rule, a port's security fix by upstream's own markers its own item two days out and the port's other changes upkeep with no date (roadmap M22.34); each dated fact of the checkout -- a row of the register of technology choices looked at more than 60 days ago, a module's page cut to atomos checked more than half a year ago -- an item opened at its lead, 14 days before it lapses; each part's lag, and an upstream quiet for a year with an open advisory an item; each said once as it opens, is raised, falls unread past its read-by day (urgent, 2 days, `cargo xtask component confirm --directory <directory> --upstream <name> --release <version>` marking it read), falls overdue, closes or is withdrawn (its units written by `cargo xtask build units --into <directory> upstream-watch`, its state in `~/.local/state/atomos-watch`), the open items, the lag per part and per kind published beside it in `published/`, stamped with when they go stale, two periods later; every scheduled job's liveness judged on the machine its place names, by its own machine's reading and every other's pulled to `readings/<machine>.tsv` there -- a job not installed there, run where its place is not, whose timer is not enabled, whose service failed or restarts, whose last run did not end well, or whose last good run is older than twice its period, and a machine whose program is built from other schedule code than the checkout's, each a liveness item said as every item is (decisions 0147 and 0412 point 3); a source or a machine's reading it could not read is said with the day it was last read, stale past two days, and fails the run",
    work: Work::Watch,
    schedule: Schedule::Every { hours: WATCH_HOURS },
    needs: "the network to crates.io and the upstreams' Git hosts; `curl` and Git; a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run; every other machine's reading of its jobs pulled beside its state -- the coordinator's to install, for the watch's machine holds no credential of another (decision 0412 point 3)",
    place: Place::RouterVm,
    units: Some(job_units::WATCH),
};

/// Each machine's scheduled jobs read where they run, for the upstream
/// watch to judge their liveness (decision 0147 as decision 0412 point 3
/// amends it; the brief jobsalive, item 1): the reading is the machine's
/// own, for the watch's machine holds no credential of another.
pub const JOBS_READ: Job = Job {
    name: "jobs-read",
    title: "Jobs read",
    does: "reads every scheduled job's service and timer on the machine as systemd's user manager keeps them -- installed, enabled, active, its last result and how often it restarted it --, the end each job's last run and its last good run recorded (`cargo xtask __schedule ended <job>`, each job's `ExecStopPost=`, `~/.local/state/atomos-jobs/ended/<job>.tsv`) and the schedule's code the program the timers run was built from, and keeps them as the machine's reading, `~/.local/state/atomos-jobs/reading.tsv`, which the upstream watch judges; fails where systemd or a record cannot be read",
    work: Work::Read,
    schedule: Schedule::Every { hours: 6 },
    needs: "the person's systemd user manager and journal; the reading pulled to the watch's machine, `~/.local/state/atomos-watch/readings/<machine>.tsv`, the coordinator's to install",
    place: Place::GateMachines,
    units: Some(job_units::READING),
};

/// A release built where stage 3 tested it (decision 0115).
pub const RELEASE_BUILD: Job = Job {
    name: "release-build",
    title: "Release build",
    does: "in stage 3's own checkout: its tested programs packaged, nothing compiled, the run named; a commit built already is not built again (roadmap M2.14)",
    work: Work::Lane(
        "cargo xtask build release --environment reference --tested-by <run> --into ~/.local/state/atomos-release/builds <commit>",
    ),
    schedule: Schedule::Upon("after each green stage-3 run, as its last step"),
    needs: "stage 3's checkout and the programs it tested",
    place: Place::ReleaseVm,
    units: None,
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
    units: None,
};

/// Every scheduled job, in the order the table says them: the one list the
/// table, the units and the command line's choice of a job are written
/// from.
pub const JOBS: [&Job; 14] = [
    &FUZZING,
    &MUTATION,
    &EXPLORATION,
    &AFTER_LANDING,
    &AFTER_LANDING_BISECT,
    &SANITIZERS,
    &BUDGETS_JUDGED,
    &STEPS_COMPARED,
    &ADVISORY_SNAPSHOT,
    &TOOLCHAIN_SNAPSHOT,
    &UPSTREAM_WATCH,
    &JOBS_READ,
    &RELEASE_BUILD,
    &RELEASE_SIGNATURE,
];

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

/// The files of the schedule's own code, each by its path in the workspace
/// and as this program was built from it: what decides what the jobs do,
/// what they read of a checkout -- its declarations of adopted code above all --
/// and the units they are installed as. A program built from other such
/// files is another schedule: `cargo xtask validate schedule --checkout
/// <DIRECTORY>` says whether this one is the checkout's, so that a machine
/// renews the program
/// its timers run when the line it judges changed the schedule, and never
/// keeps one that reads that line's lists as an older line wrote them.
///
/// The readers of other crates it reads a checkout with are of it too, each
/// held as that crate hands its source over: the register's
/// (`atomos_conformance::origin`, with the declaration in each member's
/// manifest read by `atomos-cargo-workspace`'s `origin` on its reading of
/// TOML), the pin's (`atomos-toolchain-file`, and the TOML strings of `atomos-cargo`'s
/// `configuration` it reads the pin's with), the one reader of a lock (`atomos-cargo`'s `lock`), which the snapshot reads an
/// adopted crate's `Cargo.lock` with, and the reader of upstream versions
/// the snapshot orders the index's releases by (`atomos_intake::version`)
/// -- a program that cannot read a line's
/// declarations, pin or register fails every refresh or look of that line
/// until it is renewed, and one that orders versions otherwise than the line
/// does keeps another snapshot than it. The reader of the list of the
/// host's tools (`atomos_conformance::tools`, whose form a rule of the
/// stages reads the list by too) and the setup (`tools`) are of it as well:
/// what a job of a stage installs before it builds, and the release it
/// builds under, are read from the checkout's list and pin by them. The driver's shared
/// modules the schedule's code calls (starting a program, the task's exit
/// codes, the model of the stages, the toolchain's stage, JSON, Git, today's
/// date) and the crates beneath every program of the driver
/// (`atomos-arguments`, `atomos-error`, `atomos-json`, `atomos-output`,
/// `atomos-syscall-process`, `atomos-directories`, where a person's
/// directories are, and the readers of the machine's own files the setup
/// looks with, dpkg's status by `atomos-debian` and a program's ELF header
/// by `atomos-elf`) are not the schedule's own: a change to them renews no
/// machine's program. Nor is the one writer of systemd's unit files
/// (`atomos-unit-file`), which renders the units this code declares,
/// directive by directive, in their one form. The jobs' liveness is of it
/// too: which jobs the watch judges, and so which drop-ins the install
/// writes, and the reading and records of ends a machine's program keeps,
/// which the watch reads in another line's form
/// ([`crate::liveness`]).
pub const CODE: [(&str, &[u8]); 21] = [
    (
        "crates/atomos-ci/src/schedule/mod.rs",
        include_bytes!("mod.rs"),
    ),
    (
        "crates/atomos-ci/src/job_units.rs",
        include_bytes!("../job_units.rs"),
    ),
    (
        "crates/atomos-ci/src/tools/mod.rs",
        include_bytes!("../tools/mod.rs"),
    ),
    (
        "crates/atomos-conformance/src/tools.rs",
        atomos_conformance::tools::SOURCE,
    ),
    (
        "crates/atomos-ci/src/snapshot/mod.rs",
        include_bytes!("../snapshot/mod.rs"),
    ),
    (
        "crates/atomos-ci/src/snapshot/adopted.rs",
        include_bytes!("../snapshot/adopted.rs"),
    ),
    (
        "crates/atomos-ci/src/snapshot/index.rs",
        include_bytes!("../snapshot/index.rs"),
    ),
    (
        "crates/atomos-ci/src/snapshot/toolchain.rs",
        include_bytes!("../snapshot/toolchain.rs"),
    ),
    (
        "crates/atomos-ci/src/adopted.rs",
        include_bytes!("../adopted.rs"),
    ),
    atomos_conformance::origin::SOURCES[0],
    atomos_conformance::origin::SOURCES[1],
    atomos_conformance::origin::SOURCES[2],
    atomos_cargo_workspace::origin::SOURCES[0],
    atomos_cargo_workspace::origin::SOURCES[1],
    (
        "crates/atomos-toolchain-file/src/lib.rs",
        atomos_toolchain_file::SOURCE,
    ),
    (
        "crates/atomos-cargo/src/configuration.rs",
        atomos_cargo::configuration::SOURCE,
    ),
    (
        "crates/atomos-cargo/src/lock.rs",
        atomos_cargo::lock::SOURCE,
    ),
    (
        "crates/atomos-intake/src/version.rs",
        atomos_intake::version::SOURCE,
    ),
    (
        "crates/atomos-ci/src/liveness/mod.rs",
        include_bytes!("../liveness/mod.rs"),
    ),
    (
        "crates/atomos-ci/src/liveness/reading.rs",
        include_bytes!("../liveness/reading.rs"),
    ),
    (
        "crates/atomos-ci/src/liveness/ends.rs",
        include_bytes!("../liveness/ends.rs"),
    ),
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
    /// The guard of repeatable image steps judged by the record it keeps:
    /// whether its last run compared every repeated step alike within 48
    /// hours.
    CheckGuard,
    /// The advisory snapshot judged for a checkout: whether it is current
    /// and keeps the index entries of every version the checkout adopts.
    CheckAdopted(PathBuf),
    /// The files of the schedule's own code, by their paths.
    Code,
    /// Whether this program was built from the schedule's code a checkout
    /// holds.
    CodeOf(PathBuf),
    /// The toolchain rustup installed here for a release of Rust held to
    /// the signed record of the release: the release.
    Compared(String),
    /// This machine's jobs installed for the person, under systemd.
    Install,
    /// The drop-ins alone installed that record each run of the jobs of
    /// no gate machine, beside services another wrote, the program copied:
    /// the router's VM, which holds no gate machine's job.
    DropIns,
    /// A run of a job's service begins: its start recorded, as systemd
    /// starts the service's `ExecCondition=`.
    Began(&'static Job),
    /// A run of a job's service ended: its end recorded, as systemd says
    /// it to the service's `ExecStopPost=`.
    Ended(&'static Job),
    /// What the install writes, laid beneath a directory as beneath a
    /// home -- the program, its verifier and their record in
    /// `.local/libexec/atomos`, the units in `.config/systemd/user` -- for
    /// another account's home, which the units name; no timer started.
    Lay {
        /// The directory laid into.
        into: PathBuf,
        /// The home the copy is moved into and run from.
        home: PathBuf,
    },
    /// A job's units written into a directory, for its place to install:
    /// a job whose units start the checkout of `develop`, never a copy of
    /// the program `install` lays.
    Units(&'static Job, PathBuf),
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
    /// `--release` given otherwise than with toolchain-snapshot alone.
    #[error(
        "--release is taken with toolchain-snapshot alone, whose record the release's installed toolchain is held to, and without --checkout"
    )]
    Release,
    /// A release handed over that is none.
    #[error("{0} is no Rust release")]
    NoRelease(String),
    /// `validate schedule` with neither a job nor `--checkout`.
    #[error(
        "validate schedule holds a job's snapshot and timer (a JOB), or this program to a checkout's schedule code (--checkout DIRECTORY): name one"
    )]
    Unnamed,
    /// `schedule install --into` or `--home` given a relative path.
    #[error(
        "schedule install lays for another account by absolute paths alone: --into and --home name each a directory from /"
    )]
    Relative,
    /// The units of a job the schedule writes none of.
    #[error(
        "the schedule writes no units of {0}: its place installs units of its own, or they are \
         files of ci/jobs/"
    )]
    NoUnits(&'static str),
    /// The units of a job `install` lays with the copy of the program
    /// they start.
    #[error(
        "the units of {0} are laid by `cargo xtask schedule install`, with the copy of the \
         program they start"
    )]
    Installed(&'static str),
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
    Unrun(#[from] atomos_syscall_process::supervision::Error),
    /// What a stage builds with could not be had.
    #[error("the job's stage {stage} could not have what it builds with, so it ran nothing")]
    Unprovided {
        /// The stage.
        stage: &'static str,
        /// Why.
        #[source]
        why: tools::Unprovided,
    },
    /// A stage's run failed.
    #[error("cargo xtask test {stage} ended with status {status}")]
    Ended {
        /// The stage.
        stage: &'static str,
        /// How it ended.
        status: String,
    },
    /// The checkout the job runs in could not be found.
    #[error("the checkout the job runs in could not be found")]
    Unrooted(#[source] crate::repository::Error),
    /// The guard's directory of compared steps could not be made.
    #[error("the directory the run's image steps are compared in could not be made")]
    Uncompared(#[source] std::io::Error),
    /// Image steps whose results are not repeatable, or none compared.
    #[error(transparent)]
    Unrepeatable(#[from] crate::steps::Unrepeatable),
    /// The guard's run could not be kept in the machine's history.
    #[error("the guard's run could not be kept in the machine's history")]
    Unkept(#[source] crate::history::Error),
    /// The guard is not found to have compared every repeated step alike
    /// within 48 hours.
    #[error(transparent)]
    Unguarded(#[from] crate::steps::Unguarded),
    /// The upstream watch, a program of its own, ended in failure: it
    /// could not run, or sources of it could not be read.
    #[error(
        "the upstream watch (`atomos-watch`) ended with status {status}: why it said above, each source not read with the day it was last read (decision 0147)"
    )]
    Unwatched {
        /// Its exit status, which the job's is.
        status: i32,
    },
    /// The upstream watch's program did not say the item read: the watch
    /// keeps no such item, or its state could not be read or written.
    #[error(
        "the upstream watch (`atomos-watch`) did not say the item read: it ended with status {status}, why it said above"
    )]
    NotSaidRead {
        /// Its exit status, which the command's is.
        status: i32,
    },
    /// Absolute budgets are not found judged in the last run of stage 3's
    /// `budgets` step.
    #[error(
        "{count} finding(s) of the absolute budgets' record, each said above: every absolute budget is judged on the release machine by stage 3's budgets step, at least once a day (roadmap M0.503)"
    )]
    Unjudged {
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
    /// No person's place the install laid the verifier in.
    #[error(
        "HOME is not set: the verifier the toolchain snapshot believes Rust's releases by is installed under it"
    )]
    Unverifiable,
    /// The verifier could not be built where the install runs.
    #[error("the verifier, atomos-manual-build, could not be built here")]
    Unbuilt(#[source] toolchain::Unbuilt),
    /// No toolchain of the release is installed where rustup installs
    /// one.
    #[error("Rust {release} is not installed in {}", .toolchain.display())]
    Uninstalled {
        /// The release.
        release: String,
        /// Where rustup installs it.
        toolchain: PathBuf,
    },
    /// A toolchain rustup installed is not the one its release's signed
    /// manifest names.
    #[error("the toolchain in {} is not the one Rust's signed manifest names", .toolchain.display())]
    Unmatched {
        /// The toolchain.
        toolchain: PathBuf,
        /// Why.
        #[source]
        unmatched: toolchain::Unmatched,
    },
    /// The program the timers run is built from other schedule code than
    /// this one ([`CODE`], as the install recorded it beside that program):
    /// its refreshes write what this program may not read, and read a
    /// checkout as another line does.
    #[error(
        "the timers run {}, built from other schedule code than this program: {diverging} differ; install them anew from a checkout of the live head -- develop, or the newest line QA has pinned -- never a lane's: cargo xtask schedule install",
        installed.display()
    )]
    Outdated {
        /// The program the timers run.
        installed: PathBuf,
        /// The files of the schedule's code that differ, said.
        diverging: String,
    },
    /// The program the timers run keeps no record of the schedule's code
    /// it was built from beside it: an older program installed it, or an
    /// install stopped before it laid the record.
    #[error(
        "the timers run {}, which keeps no record of the schedule's code it was built from beside it -- an older program installed it, or an install stopped before the record: reinstall them from a checkout of the live head -- develop, or the newest line QA has pinned -- never a lane's: cargo xtask schedule install",
        .0.display()
    )]
    Unrecorded(PathBuf),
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
    /// The verifier the timers run is not the one this checkout builds:
    /// where the engine's key or the verifier's word changed, the timers'
    /// refreshes fail, and the snapshot goes stale a day later.
    #[error(
        "the timers' verifier {} is not the one this checkout builds: reinstall them from a checkout of the live head -- develop, or the newest line QA has pinned -- never a lane's: cargo xtask schedule install",
        .0.display()
    )]
    VerifierOutdated(PathBuf),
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
    /// The machine's jobs could not be read.
    #[error("the jobs of this machine could not be read")]
    Untaken(#[source] crate::liveness::reading::Untaken),
    /// A run's start or end could not be recorded.
    #[error("the run's start or end could not be recorded")]
    Unended(#[source] crate::liveness::ends::Unrecorded),
    /// systemctl could not be run.
    #[error("systemctl {arguments} could not be run")]
    Unstarted {
        /// Its arguments.
        arguments: String,
        /// Why.
        #[source]
        source: atomos_syscall_process::supervision::Error,
    },
    /// A unit could not be written as systemd reads it back.
    #[error("a unit could not be written as systemd reads it back")]
    Unsayable(#[from] Unsayable),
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
/// schedule` or `cargo xtask validate schedule`.
///
/// # Errors
///
/// [`Misused`], what its job, `--checkout` and `--release` say of each
/// other, which the tree cannot say; [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const LIST) {
        return Ok(Ok(Asked::List));
    }
    if std::ptr::eq(command, &raw const SHOW) {
        return Ok(Ok(Asked::Code));
    }
    if std::ptr::eq(command, &raw const INSTALL) {
        let into: Option<PathBuf> = optional(invocation, &INTO)?;
        let home: Option<PathBuf> = optional(invocation, &HOME)?;
        return Ok(match (into, home) {
            (Some(into), Some(home)) if into.is_absolute() && home.is_absolute() => {
                Ok(Asked::Lay { into, home })
            }
            (Some(_), _) | (_, Some(_)) => Err(Misused::Relative),
            (None, None) if invocation.flag(&DROP_INS) => Ok(Asked::DropIns),
            (None, None) => Ok(Asked::Install),
        });
    }
    if std::ptr::eq(command, &raw const BEGAN) {
        return Ok(Ok(Asked::Began(operand(invocation, 0)?)));
    }
    if std::ptr::eq(command, &raw const ENDED) {
        return Ok(Ok(Asked::Ended(operand(invocation, 0)?)));
    }
    if std::ptr::eq(command, &raw const UNITS_BUILT) {
        let job: &'static Job = operand(invocation, 0)?;
        let directory: PathBuf = crate::task::required(invocation, &INTO)?;
        return Ok(match job.units.map(|units| units.runner) {
            None => Err(Misused::NoUnits(job.name)),
            Some(Runner::Installed) => Err(Misused::Installed(job.name)),
            Some(Runner::Develop) => Ok(Asked::Units(job, directory)),
        });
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
    let release: Option<String> = optional(invocation, &RELEASE)?;
    Ok(match (job, checkout, release) {
        (None, None, None) => Err(Misused::Unnamed),
        (None, Some(checkout), None) => Ok(Asked::CodeOf(checkout)),
        (_, Some(_), Some(_)) | (None, None, Some(_)) => Err(Misused::Release),
        (Some(job), checkout, release) => match (job.work, checkout, release) {
            (
                Work::Stage(_)
                | Work::Lane(_)
                | Work::Watch
                | Work::Judged
                | Work::Step(_)
                | Work::Read,
                _,
                _,
            ) => Err(Misused::NoSnapshot(job.name)),
            (Work::Compared, None, None) => Ok(Asked::CheckGuard),
            (Work::Refresh(kind), None, None) => Ok(Asked::Check(kind)),
            (Work::Refresh(Kind::Advisories), Some(checkout), None) => {
                Ok(Asked::CheckAdopted(checkout))
            }
            (Work::Refresh(Kind::Toolchain) | Work::Compared, Some(_), _) => {
                Err(Misused::Checkout(job.name))
            }
            (Work::Refresh(Kind::Advisories), _, Some(_)) | (Work::Compared, None, Some(_)) => {
                Err(Misused::Release)
            }
            // A release by its whole version, as the pin names one.
            (Work::Refresh(Kind::Toolchain), None, Some(release)) => {
                if atomos_toolchain_file::is_release(&release) {
                    Ok(Asked::Compared(release))
                } else {
                    Err(Misused::NoRelease(release))
                }
            }
        },
    })
}

/// The command of `cargo xtask schedule`, or `cargo xtask validate
/// schedule`, that `invocation` names, run, saying what it does on
/// `output`: what the process exits with.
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
    let places = Places::from_environment();
    let rehearsal = match (&asked, invocation.flag(&DRY_RUN)) {
        (Asked::Install, true) => Some(rehearsed_install(&places)),
        (Asked::DropIns, true) => Some(rehearsed_drop_ins(&places)),
        (Asked::Lay { into, home }, true) => Some(rehearsed_laid(
            &into.join(LIBEXEC),
            &into.join(UNITS),
            &home.join(LIBEXEC),
        )),
        (Asked::Run(job, given), true) => Some(rehearsed_run(job, given, &places)),
        _ => None,
    };
    if let Some(rehearsal) = rehearsal {
        return Ok(match rehearsal {
            Ok(said) => {
                for line in said {
                    output.answer(&format!("{line}\n"));
                }
                ExitCode::SUCCESS
            }
            Err(failed) => {
                output.error(&atomos_error::said(&failed));
                ExitCode::FAILURE
            }
        });
    }
    let done = match asked {
        Asked::List => {
            output.answer(&table());
            Ok(())
        }
        Asked::Run(job, given) => run_job(job, &given, &places, output),
        Asked::Check(kind) => checked(
            kind,
            snapshot::check(kind, places.of(kind).as_deref(), Timestamp::now()),
            &places,
            output,
        ),
        Asked::CheckGuard => guarded(
            crate::steps::record_here()
                .and_then(|record| crate::steps::checked(&record, std::time::SystemTime::now())),
            output,
        ),
        Asked::CheckAdopted(checkout) => checked(
            Kind::Advisories,
            snapshot::check_adopted(
                places.of(Kind::Advisories).as_deref(),
                &checkout,
                Timestamp::now(),
            ),
            &places,
            output,
        ),
        Asked::Code => {
            let paths: Vec<&str> = CODE.iter().map(|(path, _)| *path).collect();
            output.answer(&format!("{}\n", paths.join("\n")));
            Ok(())
        }
        Asked::CodeOf(checkout) => built_from(&checkout, output),
        Asked::Compared(release) => compared(&release, &places, output),
        Asked::Install => install(&places, output),
        Asked::DropIns => install_drop_ins(&places, output),
        Asked::Began(job) => began(job, &places),
        Asked::Ended(job) => ended(job, &places, output),
        Asked::Lay { into, home } => lay(&into, &home, output),
        Asked::Units(job, directory) => job_units::laid(job, &directory, output),
    };
    Ok(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            output.error(&atomos_error::said(&failed));
            handed_on(&failed)
        }
    })
}

/// The status a job's run ends with where `failed`: the upstream watch's
/// own, handed on, so that whatever starts the job sees the program's;
/// otherwise a failure.
fn handed_on(failed: &Failed) -> ExitCode {
    match failed {
        Failed::Unwatched { status } | Failed::NotSaidRead { status } => {
            ExitCode::from(u8::try_from(*status).unwrap_or(u8::MAX))
        }
        _ => ExitCode::FAILURE,
    }
}

/// `job` run now, the advisories' refresh `given` what it is given.
fn run_job(job: &Job, given: &Given, places: &Places, output: &Output) -> Result<(), Failed> {
    match job.work {
        Work::Refresh(kind) => {
            // The verifier is the toolchain's alone, the copy beside the
            // task program the timers run.
            let libexec = match (kind, &places.home) {
                (Kind::Toolchain, None) => return Err(Failed::Unverifiable),
                (_, home) => home.as_deref().map(|home| home.join(LIBEXEC)),
            };
            let sources =
                toolchain::Sources::rust(toolchain::installed(&libexec.unwrap_or_default()));
            for said in snapshot::refresh(kind, places.of(kind).as_deref(), given, &sources)? {
                output.note(&said);
            }
            Ok(())
        }
        Work::Stage(stage) => {
            let program = std::env::current_exe().map_err(Failed::Program)?;
            let root = crate::repository::root(Path::new(".")).map_err(Failed::Unrooted)?;
            staged(&program, &root, stage, output, &|| Host::of(&root))
        }
        Work::Lane(_) | Work::Step(_) => Err(Failed::Elsewhere {
            job: job.name,
            place: job.place.said(),
        }),
        Work::Watch => watched(Program::cargo(), Path::new("."), places.home.as_deref()),
        Work::Read => read_jobs(places, output),
        Work::Judged => budgets_judged(
            crate::budgets::record::daily(Path::new("."), std::time::SystemTime::now()),
            output,
        ),
        Work::Compared => {
            let directory =
                crate::steps::Shared::compared(Path::new(".")).map_err(Failed::Uncompared)?;
            for left in directory.left() {
                output.note(left);
            }
            let stage = Program::new(std::env::current_exe().map_err(Failed::Program)?)
                .args(["test", "effect"]);
            let record = crate::steps::record_here().map_err(Failed::Unguarded)?;
            let tree = tree_named(
                crate::repository::working_tree(
                    Path::new("."),
                    &atomos_directories::Directories::of_this_process(),
                ),
                output,
            );
            steps_compared(directory.path(), &stage, (&record, &tree), output)
        }
    }
}

/// The guard of repeatable image steps: the effect stage, `stage`, run with
/// its tests told to compare their steps in `directory`, the run's own;
/// what differs said, a text each, and failed where anything does, nothing
/// was compared, or the stage itself failed. Each run is kept in the record
/// at `record`, a row on the tree named `tree`, whether its comparison
/// found every later run of a step alike -- that of a stage that failed
/// too, as far as it reached --, which `cargo xtask validate schedule
/// steps-compared` reads ([`crate::steps::checked`]).
fn steps_compared(
    directory: &Path,
    stage: &Program,
    (record, tree): (&Path, &str),
    output: &Output,
) -> Result<(), Failed> {
    let started = std::time::Instant::now();
    let ran = stage
        .clone()
        .env(crate::steps::COMPARED, directory)
        .run_in_place()?;
    let counted = crate::steps::Counted::of(directory);
    for (_, text) in &counted.differences {
        output.note(text.trim_end());
    }
    let judged = counted.judged();
    let guard = crate::steps::Guard {
        ended: std::time::SystemTime::now(),
        took: started.elapsed(),
        tree,
        compared: judged.is_ok(),
    };
    let unkept = crate::steps::kept(record, &guard).err();
    if let Some(error) = &unkept {
        output.note(&format!(
            "the run could not be kept in {}, so the check of the guard does not find it: {}",
            record.display(),
            atomos_error::said(error)
        ));
    }
    // A stage that failed is said first: what it compared is a part of
    // the run, and judges no step it did not reach.
    if !ran.success() {
        output.note(&counted.said());
        return Err(Failed::Ended {
            stage: "effect",
            status: ran.status().to_string(),
        });
    }
    output.note(&judged?);
    unkept.map_or(Ok(()), |error| Err(Failed::Unkept(error)))
}

/// The name of the tree the guard runs on, as Git `named` it; where it
/// could not, said, and kept [`crate::history::UNSAID`].
fn tree_named(named: Result<String, crate::repository::Error>, output: &Output) -> String {
    named.unwrap_or_else(|error| {
        output.note(&format!(
            "the tree the guard runs on could not be named, and is kept unsaid: {}",
            atomos_error::said(&error)
        ));
        crate::history::UNSAID.to_owned()
    })
}

/// What the check of the guard's record found
/// ([`crate::steps::checked`]), said: its last run, or why the share is
/// unguarded.
fn guarded(
    found: Result<crate::steps::Last, crate::steps::Unguarded>,
    output: &Output,
) -> Result<(), Failed> {
    let last = found.map_err(Failed::Unguarded)?;
    output.note(&last.said());
    Ok(())
}

/// What the daily check of the absolute budgets' record `found`
/// ([`crate::budgets::record::daily`]), said: the last run, or each red;
/// failed where there is one.
fn budgets_judged(
    found: Result<crate::budgets::record::Last, Vec<crate::budgets::record::Unfound>>,
    output: &Output,
) -> Result<(), Failed> {
    match found {
        Ok(last) => {
            output.note(&last.said());
            Ok(())
        }
        Err(reds) => {
            for red in &reds {
                output.note(&atomos_error::said(red));
            }
            Err(Failed::Unjudged { count: reds.len() })
        }
    }
}

/// The stage `stage` run by `program`, the task program, in the checkout
/// at `root`, the machine looked at through `look`: first the person's
/// part of what the stage needs installed there, the release the checkout
/// pins among it ([`tools::provide`]); then the stage, under that release
/// alone -- so that a job never builds with another toolchain than its
/// checkout pins, and fails, said, where it cannot have that one.
fn staged(
    program: &Path,
    root: &Path,
    stage: Stage,
    output: &Output,
    look: &dyn Fn() -> Host,
) -> Result<(), Failed> {
    let release = tools::provide(root, stage, output, look).map_err(|why| Failed::Unprovided {
        stage: stage.word(),
        why,
    })?;
    output.note(&format!(
        "cargo xtask test {} runs under Rust {release}, the release {} pins",
        stage.word(),
        crate::toolchain::PIN
    ));
    let ran = Program::new(program)
        .args(["test", stage.word()])
        .current_dir(root)
        .under_release(&release)
        .run_in_place()?;
    if ran.success() {
        Ok(())
    } else {
        Err(Failed::Ended {
            stage: stage.word(),
            status: ran.status().to_string(),
        })
    }
}

/// The upstream watch over the checkout at `root`, its state beneath
/// `home`: the program of its own that reads upstreams' archives,
/// `atomos-watch`, built from the checkout by `cargo` and started there
/// with `home`, its status the job's. Apart, since it reads a `.crate`'s
/// gzip through Debian's zlib: the build program links no C library but
/// OpenSSL (decision 0200), and builds the watch only where it runs.
fn watched(cargo: Program, root: &Path, home: Option<&Path>) -> Result<(), Failed> {
    let home = home.ok_or(Failed::Homeless)?;
    let ran = cargo
        .args(["run", "--quiet", "--locked", "--package", WATCH, "--"])
        .arg(home)
        .current_dir(root)
        .run_in_place()?;
    if ran.success() {
        Ok(())
    } else {
        Err(Failed::Unwatched {
            status: ran.status(),
        })
    }
}

/// `cargo xtask component confirm`: the item `invocation` names said read,
/// through `output`; the watch's status where it did not say it.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn confirmed(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let item = [
        crate::task::required::<String>(invocation, &DIRECTORY)?,
        crate::task::required::<String>(invocation, &atomos_task_grammar::adopted::UPSTREAM)?,
        crate::task::required::<String>(invocation, &RELEASE)?,
    ];
    let places = Places::from_environment();
    if invocation.flag(&DRY_RUN) {
        let Some(home) = places.home.as_deref() else {
            output.error(&atomos_error::said(&Failed::Homeless));
            return Ok(ExitCode::FAILURE);
        };
        output.answer(&format!(
            "would say {} {} {} read today in the upstream watch's state beneath {}\n",
            item[0],
            item[1],
            item[2],
            home.display()
        ));
        return Ok(ExitCode::SUCCESS);
    }
    Ok(
        match read_item(
            Program::cargo(),
            Path::new("."),
            places.home.as_deref(),
            &item,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(failed) => {
                output.error(&atomos_error::said(&failed));
                handed_on(&failed)
            }
        },
    )
}

/// The upstream watch's item of a crate's directory or lock, an upstream
/// and a release -- `item`, in that order -- said read by the person today,
/// in the watch's state beneath `home`: the watch's program, built from the
/// checkout at `root` by `cargo` and started there to say it read, its
/// status the command's.
fn read_item(
    cargo: Program,
    root: &Path,
    home: Option<&Path>,
    item: &[String; 3],
) -> Result<(), Failed> {
    let home = home.ok_or(Failed::Homeless)?;
    let ran = cargo
        .args(["run", "--quiet", "--locked", "--package", WATCH, "--"])
        .arg(READ_ITEM)
        .arg(home)
        .args(item)
        .current_dir(root)
        .run_in_place()?;
    if ran.success() {
        Ok(())
    } else {
        Err(Failed::NotSaidRead {
            status: ran.status(),
        })
    }
}

/// The upstream watch's program, its package's name.
const WATCH: &str = "atomos-watch";

/// The command of the upstream watch's program that says an item read.
const READ_ITEM: &str = "read-item";

/// Where the program the timers run is copied to, under the person's
/// home.
const LIBEXEC: &str = ".local/libexec/atomos";

/// Where a laid copy's units are, beneath the directory laid into.
const UNITS: &str = ".config/systemd/user";

/// The program the timers run, in [`LIBEXEC`].
pub(crate) const INSTALLED: &str = "atomos-xtask";

/// The record of the schedule's code the program the timers run was built
/// from, beside it in `~/.local/libexec/atomos`: a directory holding each
/// file of [`CODE`] by its path, laid by `cargo xtask schedule install` and
/// read by a tree's `validate schedule`. The files themselves rather than
/// a digest of them: a copy is compared by [`diverging`], the one
/// comparison `validate schedule --checkout <DIRECTORY>` makes, and names
/// each file that differs, where a digest says only that one does -- and
/// would be a program's to make, coreutils' `sha256sum`, the driver
/// linking no maker of one (decision 0200).
pub const RECORD: &str = "atomos-xtask.code";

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

/// `kind`'s snapshot judged, `current` its verdict, and the program its
/// timer runs held to be built from this one's schedule code ([`CODE`]),
/// by the record the install laid beside it ([`RECORD`]): a timer that
/// runs another refreshes what that one reads, in its form, and a run of
/// this one goes red with nothing to say why. Its code, not its bytes: a
/// program built from the same files in another checkout is another file
/// (the checkout's path is in it), and the same schedule. Run by a tree's
/// program, it says whether the installed one is that tree's schedule; by
/// the installed copy, it holds the copy to its own record. The
/// toolchain's says the candidate it records, and holds the timers'
/// verifier to this checkout's.
fn checked(
    kind: Kind,
    current: Result<snapshot::Current, snapshot::NotCurrent>,
    places: &Places,
    output: &Output,
) -> Result<(), Failed> {
    let current = current?;
    output.note(&current.said);
    if let Some(candidate) = places
        .of(Kind::Toolchain)
        .filter(|_| kind == Kind::Toolchain)
        .and_then(|place| toolchain::candidate(&place))
    {
        output.note(&format!(
            "{} a candidate is recorded, Rust {} (its manifest {}): cargo xtask test candidate runs the tree under it",
            toolchain::ATTENTION,
            candidate.said,
            candidate.digest
        ));
    }
    let Some(home) = places.home.as_ref() else {
        return Ok(());
    };
    let installed = home.join(LIBEXEC).join(INSTALLED);
    match std::fs::metadata(&installed) {
        Ok(_) => {}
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
    }
    let record = installed.with_file_name(RECORD);
    match std::fs::metadata(&record) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failed::Unrecorded(installed));
        }
        Err(source) => {
            return Err(Failed::Unread {
                path: record,
                source,
            });
        }
    }
    let diverging = diverging(&record);
    if !diverging.is_empty() {
        return Err(Failed::Outdated {
            installed,
            diverging: diverging.join(", "),
        });
    }
    output.note(&format!(
        "its timer runs {}, built from this program's schedule code, its {} files the same",
        installed.display(),
        CODE.len()
    ));
    if kind == Kind::Toolchain {
        let program = std::env::current_exe().map_err(Failed::Program)?;
        verified(&program, &installed, output)?;
    }
    Ok(())
}

/// The schedule's code this program was built from ([`CODE`]) laid in
/// `libexec`, beside the copy the timers run, as [`RECORD`]: each file by
/// its path, as [`diverging`] reads a checkout. Laid whole under a name of
/// its own and put in the record's place in one step -- exchanged with the
/// record before, which then goes with that name, or moved into a name
/// none holds (§5d rule 52) -- so that a check meets the old record or the
/// new, never half of one. What an install stopped before its exchange left
/// under such a name goes first, and one that cannot be removed fails the
/// install with its name. The names are not synced: a record lost
/// to a crash is said by the check, and the install laid again.
fn record(libexec: &Path) -> Result<(), Failed> {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    let written = |path: &Path| {
        let path = path.to_owned();
        move |source| Failed::Written { path, source }
    };
    let target = libexec.join(RECORD);
    let prefix = format!(".{RECORD}-");
    let unread = |source| Failed::Unread {
        path: libexec.to_owned(),
        source,
    };
    for left in std::fs::read_dir(libexec).map_err(unread)? {
        let left = left.map_err(unread)?;
        if left.file_name().to_string_lossy().starts_with(&prefix) {
            std::fs::remove_dir_all(left.path()).map_err(|source| Failed::Removed {
                path: left.path(),
                source,
            })?;
        }
    }
    let laying = TemporaryDirectory::new_in(libexec, &prefix).map_err(written(&target))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the temporary directory just made, given the mode the installed code is read with"
    )]
    std::fs::set_permissions(laying.path(), std::fs::Permissions::from_mode(0o755))
        .map_err(written(&target))?;
    for (path, bytes) in CODE {
        let file = laying.path().join(path);
        std::fs::create_dir_all(atomos_syscall_process::replacement::directory_of(&file))
            .map_err(written(&target))?;
        replace(
            &file,
            Attributes::mode(0o644),
            Existing::Refused,
            |mut file| file.write_all(bytes),
        )
        .map_err(written(&target))?;
    }
    // The temporary name holds the record before, which goes with it;
    // where there was none, the new one takes the name.
    match exchanged(Name::path(laying.path()), Name::path(&target)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => moved(
            Name::path(laying.path()),
            Name::path(&target),
            Existing::Refused,
        ),
        exchanged => exchanged,
    }
    .map_err(written(&target))
}

/// The verifier the timers run, beside `installed`, held to the one this
/// checkout builds -- where `program`, which runs the check, is a
/// checkout's and not the installed copy, which has no checkout to build
/// one from and was laid beside its verifier by the same install.
fn verified(program: &Path, installed: &Path, output: &Output) -> Result<(), Failed> {
    let theirs = installed.with_file_name(toolchain::VERIFIER);
    let same = |one: &Path, other: &Path| matches!((one.canonicalize(), other.canonicalize()), (Ok(one), Ok(other)) if one == other);
    if same(program, installed) {
        output.note(&format!(
            "its verifier is the one installed beside it, {}",
            theirs.display()
        ));
        return Ok(());
    }
    let ours = toolchain::built(Program::cargo()).map_err(Failed::Unbuilt)?;
    let read = |path: &Path| {
        std::fs::read(path).map_err(|source| Failed::Unread {
            path: path.to_owned(),
            source,
        })
    };
    if read(&theirs)? == read(&ours)? {
        output.note(&format!(
            "its verifier is the one this checkout builds, {}",
            theirs.display()
        ));
        Ok(())
    } else {
        Err(Failed::VerifierOutdated(theirs))
    }
}

/// The toolchain rustup installed here for Rust's `release` held to the
/// record of the release the toolchain snapshot keeps -- or, where it
/// keeps none, believed now from the release's own manifest and signature
/// by the verifier the timers run, and kept: what an install step asks
/// before anything runs under the toolchain (docs/ci.md, "A release of
/// Rust, gated before its day").
fn compared(release: &str, places: &Places, output: &Output) -> Result<(), Failed> {
    // Each is none only where HOME is none too.
    let (Some(home), Some(rustup), Some(place)) = (
        places.home.as_ref(),
        places.rustup(),
        places.of(Kind::Toolchain),
    ) else {
        return Err(Failed::Unverifiable);
    };
    // Its records kept, read and written in the form this program reads.
    snapshot::formed(Kind::Toolchain, &place)?;
    let installed = rustup
        .join("toolchains")
        .join(format!("{release}-{}", atomos_toolchain_file::TARGET));
    if !installed.is_dir() {
        return Err(Failed::Uninstalled {
            release: release.to_owned(),
            toolchain: installed,
        });
    }
    let sources = toolchain::Sources::rust(toolchain::installed(&home.join(LIBEXEC)));
    let (record, said) = toolchain::believed(&place, &sources, release)?;
    output.note(&said);
    let count =
        toolchain::as_recorded(&installed, &record).map_err(|unmatched| Failed::Unmatched {
            toolchain: installed.clone(),
            unmatched,
        })?;
    output.note(&format!(
        "Rust {}, installed in {}: every artefact rustup installed of it ({count}) is the one \
         its signed manifest names ({})",
        record.said,
        installed.display(),
        record.digest
    ));
    Ok(())
}

/// Where [`install`] writes, of `places`: the directory the programs are
/// copied to, `~/.local/libexec/atomos`, and the person's systemd user
/// units' -- the configuration home by the one reading of a person's
/// directories, beneath the home the places name.
///
/// # Errors
///
/// No home, or no configuration home.
fn install_places(places: &Places) -> Result<(PathBuf, PathBuf), Failed> {
    let home = places.home.as_ref().ok_or(Failed::Homeless)?;
    let directories = Directories::of(|variable| match variable {
        Variable::Home => Some(home.as_os_str().to_owned()),
        other => std::env::var_os(other.word()),
    });
    let units = directories
        .base(Base::Config)
        .map_err(Failed::Unconfigured)?
        .join("systemd/user");
    Ok((home.join(LIBEXEC), units))
}

/// What [`install`] would do of `places`, said a line each and not done
/// (`schedule install --dry-run`, CLI-060): each file it would write or
/// remove, and each command it would run.
///
/// # Errors
///
/// What the install would fail of before it began: no home or
/// configuration home, this program not found.
fn rehearsed_install(places: &Places) -> Result<Vec<String>, Failed> {
    let (libexec, units) = install_places(places)?;
    let mut said = rehearsed_laid(&libexec, &units, &libexec)?;
    said.push("would run systemctl --user daemon-reload".to_owned());
    said.push(format!(
        "would run systemctl --user enable --now {}",
        timers_of(&job_units::installed(&libexec, &units)?).join(" ")
    ));
    Ok(said)
}

/// What [`laid`] would do of `libexec`, `units` and `named`, said a line
/// each and not done (`schedule install --into --dry-run`, CLI-060).
///
/// # Errors
///
/// This program not found, or a unit systemd could not read as written.
fn rehearsed_laid(libexec: &Path, units: &Path, named: &Path) -> Result<Vec<String>, Failed> {
    let program = std::env::current_exe().map_err(Failed::Program)?;
    let mut said = vec![
        format!(
            "would copy {} to {}",
            program.display(),
            libexec.join(INSTALLED).display()
        ),
        format!(
            "would build the toolchain snapshot's verifier and copy it to {}",
            libexec.join(toolchain::VERIFIER).display()
        ),
        format!(
            "would record the schedule's code the program was built from in {}",
            libexec.display()
        ),
    ];
    said.extend(
        job_units::installed(named, units)?
            .into_iter()
            .map(|(path, _)| format!("would write {}", path.display())),
    );
    said.extend(
        SUPERSEDED
            .iter()
            .map(|name| libexec.join(name))
            .filter(|path| path.exists())
            .map(|path| format!("would remove {}", path.display())),
    );
    Ok(said)
}

/// What [`run_job`] would do of `job`, given `given`, in `places`, said and
/// not done (`schedule run --dry-run`, CLI-060).
///
/// # Errors
///
/// What the run would fail of before it began: a toolchain snapshot with
/// no home for its verifier, a snapshot with no place, a job of the
/// release's lane.
fn rehearsed_run(job: &Job, given: &Given, places: &Places) -> Result<Vec<String>, Failed> {
    let place = |kind: Kind| {
        places
            .of(kind)
            .ok_or(snapshot::Error::Placeless(kind.named()))
    };
    Ok(vec![match (job.work, given) {
        (Work::Refresh(Kind::Toolchain), _) if places.home.is_none() => {
            return Err(Failed::Unverifiable);
        }
        (Work::Refresh(kind), Given::Recorded) => format!(
            "would refresh {} in {}",
            kind.named(),
            place(kind)?.display()
        ),
        (Work::Refresh(kind), Given::Checkout(checkout)) => format!(
            "would refresh {} in {}, keeping what the adopted code of {} needs",
            kind.named(),
            place(kind)?.display(),
            checkout.display()
        ),
        (Work::Stage(stage), _) => format!("would run cargo xtask test {stage}"),
        (Work::Lane(_) | Work::Step(_), _) => {
            return Err(Failed::Elsewhere {
                job: job.name,
                place: job.place.said(),
            });
        }
        (Work::Watch | Work::Judged | Work::Compared | Work::Read, _) => {
            format!("would run {}: {}", job.name, job.title)
        }
    }])
}

/// This machine's jobs installed for the person: laid ([`laid`]) in
/// `~/.local/libexec/atomos` and `$XDG_CONFIG_HOME/systemd/user`, and their
/// timers started.
fn install(places: &Places, output: &Output) -> Result<(), Failed> {
    let (libexec, units) = install_places(places)?;
    let timers = laid(&libexec, &units, &libexec)?;
    for arguments in [
        vec!["--user".to_owned(), "daemon-reload".to_owned()],
        [
            vec!["--user".to_owned(), "enable".to_owned(), "--now".to_owned()],
            timers.clone(),
        ]
        .concat(),
    ] {
        systemctl(&arguments)?;
    }
    output.note(&format!(
        "the scheduled jobs {} installed in {}, run by {}",
        timers.join(", "),
        units.display(),
        libexec.join(INSTALLED).display()
    ));
    Ok(())
}

/// The drop-ins alone installed that record each run of the jobs of no
/// gate machine ([`job_units::drop_ins`]), beside services another wrote,
/// in the person's units of `places`, run by the task program copied to
/// `~/.local/libexec/atomos` with the record of its code; systemd told to
/// read them, and no timer started: what the router's VM installs, which
/// holds no gate machine's job.
fn install_drop_ins(places: &Places, output: &Output) -> Result<(), Failed> {
    let (libexec, units) = install_places(places)?;
    let written = |path: &Path| {
        let path = path.to_owned();
        move |source| Failed::Written { path, source }
    };
    let files = job_units::drop_ins(&libexec, &units, false)?;
    std::fs::create_dir_all(&libexec).map_err(written(&libexec))?;
    let program = std::env::current_exe().map_err(Failed::Program)?;
    let copy = libexec.join(INSTALLED);
    // Replaced whole, so that a running unit starts the old or the new.
    replace(
        &copy,
        Attributes::mode(0o755),
        Existing::Replaced,
        |mut file| std::io::copy(&mut std::fs::File::open(&program)?, &mut file).map(drop),
    )
    .map_err(written(&copy))?;
    record(&libexec)?;
    for (path, text) in &files {
        let directory = atomos_syscall_process::replacement::directory_of(path);
        std::fs::create_dir_all(directory).map_err(written(directory))?;
        job_units::written_whole(path, text)?;
    }
    systemctl(&["--user".to_owned(), "daemon-reload".to_owned()])?;
    output.note(&format!(
        "the drop-ins that record each judged job's runs installed in {}, run by {}; no timer",
        units.display(),
        copy.display()
    ));
    Ok(())
}

/// What [`install_drop_ins`] would do of `places`, said a line each and
/// not done (`schedule install --drop-ins --dry-run`, CLI-060).
///
/// # Errors
///
/// What it would fail of before it began: no home or configuration home,
/// this program not found, a drop-in systemd could not read as written.
fn rehearsed_drop_ins(places: &Places) -> Result<Vec<String>, Failed> {
    let (libexec, units) = install_places(places)?;
    let program = std::env::current_exe().map_err(Failed::Program)?;
    let mut said = vec![
        format!(
            "would copy {} to {}",
            program.display(),
            libexec.join(INSTALLED).display()
        ),
        format!(
            "would record the schedule's code the program was built from in {}",
            libexec.display()
        ),
    ];
    said.extend(
        job_units::drop_ins(&libexec, &units, false)?
            .into_iter()
            .map(|(path, _)| format!("would write {}", path.display())),
    );
    said.push("would run systemctl --user daemon-reload".to_owned());
    Ok(said)
}

/// `systemctl` asked with `arguments`, within a minute.
///
/// # Errors
///
/// [`Failed::Unstarted`] or [`Failed::Refused`]: it could not be started,
/// or refused, said.
fn systemctl(arguments: &[String]) -> Result<(), Failed> {
    let ran = Program::new("systemctl")
        .args(arguments)
        .output(Duration::from_secs(60))
        .map_err(|source| Failed::Unstarted {
            arguments: arguments.join(" "),
            source,
        })?;
    if ran.exit.success() {
        Ok(())
    } else {
        Err(Failed::Refused {
            arguments: arguments.join(" "),
            said: String::from_utf8_lossy(&ran.errors).trim().to_owned(),
        })
    }
}

/// A run of `job`'s service begun: its start recorded beneath the home of
/// `places` ([`crate::liveness::ends::began`]), the run's invocation and
/// the journal's cursor before anything of it, as systemd starts the
/// service's `ExecCondition=`. Nothing said: what the start says, the
/// journal keeps as the run's own line, after the cursor it took.
fn began(job: &Job, places: &Places) -> Result<(), Failed> {
    use crate::liveness::{ends, reading::Systemd};
    let home = places.home.as_deref().ok_or(Failed::Homeless)?;
    let variable = |name| std::env::var(name).ok();
    ends::began(home, job.name, &variable, &Systemd::this())
        .map(|_| ())
        .map_err(Failed::Unended)
}

/// A run of `job`'s service ended: its end recorded beneath the home of
/// `places` ([`crate::liveness::ends::ended`]), as systemd says it to the
/// service's `ExecStopPost=`, and said.
fn ended(job: &Job, places: &Places, output: &Output) -> Result<(), Failed> {
    use crate::liveness::{ends, reading::Systemd};
    let home = places.home.as_deref().ok_or(Failed::Homeless)?;
    let variable = |name| std::env::var(name).ok();
    let end = ends::ended(
        home,
        job.name,
        &variable,
        &Systemd::this(),
        Timestamp::now(),
    )
    .map_err(Failed::Unended)?;
    output.note(&format!("{}: its run {}", job.name, end.how()));
    Ok(())
}

/// This machine's jobs read as systemd keeps them, with their ends, and
/// kept beneath the home of `places` as the machine's reading
/// ([`crate::liveness::reading::keep`]): what it read said, a line a job
/// installed, and where it is kept.
fn read_jobs(places: &Places, output: &Output) -> Result<(), Failed> {
    use crate::liveness::reading;
    let home = places.home.as_deref().ok_or(Failed::Homeless)?;
    let (taken, path) = reading::keep(home, &reading::Systemd::this(), Timestamp::now())
        .map_err(Failed::Untaken)?;
    for line in reading::lines(&taken) {
        output.note(&line);
    }
    output.note(&format!(
        "the jobs of {} read into {}",
        taken.machine,
        path.display()
    ));
    Ok(())
}

/// What `schedule install --into <into> --home <home>` lays
/// ([`Asked::Lay`]): the install's files beneath `into` as beneath a home,
/// the units naming the copy in `home`; no timer started.
fn lay(into: &Path, home: &Path, output: &Output) -> Result<(), Failed> {
    let units = into.join(UNITS);
    laid(&into.join(LIBEXEC), &units, &home.join(LIBEXEC)).map(|timers| {
        output.note(&format!(
            "the scheduled jobs {} laid in {}, to run from {}",
            timers.join(", "),
            units.display(),
            home.join(LIBEXEC).join(INSTALLED).display()
        ));
    })
}

/// What the install writes, and nothing started: the running task program
/// and the toolchain snapshot's verifier copied to `libexec`, the schedule's
/// code the program was built from recorded beside them ([`record`]), each
/// job's units written to `units` -- and beside every judged job's service
/// the drop-in that records its runs --, naming the program in `named` -- where
/// it is run from, `libexec` itself unless the copy is laid for another
/// home; what an install before it left that nothing runs any more,
/// removed. The timers of the units, by their names.
fn laid(libexec: &Path, units: &Path, named: &Path) -> Result<Vec<String>, Failed> {
    let written = |path: &Path| {
        let path = path.to_owned();
        move |source| Failed::Written { path, source }
    };
    // The units rendered before anything is laid: one systemd could not
    // read as written leaves the program, its record and the units as an
    // install before laid them.
    let files = job_units::installed(named, units)?;
    std::fs::create_dir_all(libexec).map_err(written(libexec))?;
    std::fs::create_dir_all(units).map_err(written(units))?;
    let program = std::env::current_exe().map_err(Failed::Program)?;
    for (from, to) in [
        (program, libexec.join(INSTALLED)),
        (
            toolchain::built(Program::cargo()).map_err(Failed::Unbuilt)?,
            libexec.join(toolchain::VERIFIER),
        ),
    ] {
        // Replaced whole, so that a running timer starts the old or the new.
        replace(
            &to,
            Attributes::mode(0o755),
            Existing::Replaced,
            |mut file| std::io::copy(&mut std::fs::File::open(&from)?, &mut file).map(drop),
        )
        .map_err(written(&to))?;
    }
    record(libexec)?;
    for (path, text) in &files {
        // A drop-in's directory beside its service.
        let directory = atomos_syscall_process::replacement::directory_of(path);
        std::fs::create_dir_all(directory).map_err(written(directory))?;
        job_units::written_whole(path, text)?;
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
    Ok(timers_of(&files))
}

/// The timers of `files`, as [`laid`] writes them: the ones enabled, by
/// their files' names.
fn timers_of(files: &[(PathBuf, String)]) -> Vec<String> {
    files
        .iter()
        .filter(|(path, _)| {
            path.extension()
                .is_some_and(|extension| extension == "timer")
        })
        .filter_map(|(path, _)| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect()
}

#[cfg(test)]
mod tests;
