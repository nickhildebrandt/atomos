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

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_directories::{Base, Directories, Variable};
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, Name, exchanged, moved, replace};
use atomos_syscall_process::temporary::TemporaryDirectory;
use atomos_unit_file::written::Unsayable;
use jiff::Timestamp;

use crate::clock_hints::{self, Resolver};
use crate::job_units::{self, Runner, Units};
use crate::model::Stage;
use crate::process::Program;
use crate::snapshot::adopted::Given;
use crate::snapshot::{self, Kind, Places, toolchain};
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
    /// A step of the release lane, its command as a person types it: run
    /// by its own units where it runs (`ci/jobs/atomos-release-*`, decision
    /// 0115), never by `schedule run`.
    Lane(&'static str),
    /// The upstreams the checkout the job runs in follows, the crates its
    /// locks pin and the dated facts it holds, read for newer releases and
    /// their days, each a dated work item (`atomos-watch`, a program of its
    /// own the job builds and starts with `cargo run`): the items said and
    /// published, and every source not read.
    Watch,
    /// The addresses shipped beside the names of the time servers atomos
    /// recommends held to what the machine's resolver answers for them now
    /// ([`crate::clock_hints`]): each change said; the names resolved by
    /// its [`Resolver`].
    Hints(Resolver),
    /// The same, and the table the findings make written in the checkout
    /// the job runs in: [`CLOCK_HINTS_WRITTEN`], `run clock-hints --write`,
    /// a person's run, which no timer runs.
    HintsWritten(Resolver),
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
            | Work::Hints(_)
            | Work::Judged
            | Work::Stage(_)
            | Work::Compared => {
                format!("cargo xtask schedule run {}", self.name)
            }
            Work::HintsWritten(_) => format!("cargo xtask schedule run {} --write", self.name),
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
    does: "every fuzz target, `ATOMOS_FUZZ_SECONDS` long, rebuilt at each new `develop`",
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
    work: Work::Step("cargo xtask continuous mutate <results> [<i>/<n>]"),
    schedule: Schedule::Continuous,
    needs: "`cargo-mutants` and the tests' tools (`cargo xtask setup --for mutation`)",
    place: Place::IdleBuildMachines,
    units: None,
};

/// The tier after landing on each move of `develop` (the study
/// landingdesign's tier P, [`crate::after_landing`]): the whole tree's
/// coverage of decision 0358 point 2 among it, which a landing's own lines
/// alone are judged by before it.
pub const AFTER_LANDING: Job = Job {
    name: "after-landing",
    title: "After-landing tier",
    does: "the `after-landing` tier on the newest `develop`, in a fresh tree of it, the crates fetched once and every stage offline: the docs whole, every corpus replayed, the tests and the flakes' rounds of the crates the landed range changed -- where it puts every crate in scope, the tests judged once, by coverage's instrumented run -- the whole tree's coverage, its gaps lowered from its measure into the run's directory, a loss failed with its file named and given its owner and a day (decision 0358 point 2), within 90 minutes, a run past them `cut`, said, and never the start of the next range; develop's record kept of every test's and job's outcome, signature, time and level, each level that moved an event; each red new since the run before -- a test, a build that broke, the docs, a corpus's replay -- queued for the bisect's unit, three a run, or said for the duty with its log; a move no judging run started after within three hours said (`cargo xtask after-landing overdue`)",
    work: Work::Lane(
        "cargo xtask after-landing run <repository> <record> <spool> <target> <attention>",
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
        "cargo xtask after-landing bisect <repository> <record> <spool> <target> <attention>",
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
    does: "the tests of every crate with `unsafe` or a binding of a C library and every fuzz target over its corpus under AddressSanitizer, the tests of the crates with `unsafe` under ThreadSanitizer, through the pinned toolchain's targets; their reports in `ATOMOS_SANITIZER_RESULTS`",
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
/// key, so that a shared run never runs a step twice to see whether its
/// result is repeatable; once a night a run shares nothing and compares.
pub const STEPS_COMPARED: Job = Job {
    name: "steps-compared",
    title: "Steps compared",
    does: "the effect stage run once on the newest `develop` sharing no image step: every test keeps each step's result as its own, and every result of a step more than one test ran is held, byte for byte, to the first the run kept under the same key; red, naming the step's summary and module, both tests, both digests and the paths whose entries differ, for every step whose result is not repeatable, and where nothing was compared or a comparison went unwritten; each run kept in the machine's history (`steps-compared.tsv`), which `cargo xtask schedule check steps-compared` reads, red where the last run ended more than 48 hours ago, did not find every repeated step alike, or is not there (D-20261229-1656)",
    work: Work::Compared,
    // The hour the release names: build22 starts it at 23:30.
    schedule: Schedule::Daily {
        hour: 23,
        minute: 30,
    },
    needs: "a build VM's room for one effect stage, about 25-40 processor-hours, and its disk for the first result of every step; a checkout of its own, brought to the newest `develop` before each run (`git fetch origin develop`, `git checkout --detach FETCH_HEAD`, its unit's `ExecStartPre=`); QA owns it and judges its result; it waits where a landing row is queued on its VM, and a night without it is said, never counted as green -- its units the coordinator's to install",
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
    does: "reads every upstream the code of the checkout it runs in follows or is generated from -- a crates.io release, a Git tag or a Git commit, as the manifests declare it -- and every crate `Cargo.lock` and `fuzz/Cargo.lock` pin, and keeps each newer release as a dated work item, due by the intake's rule; each dated fact of the checkout -- a row of the register of technology choices looked at more than 60 days ago, a module's page cut to atomos checked more than half a year ago -- an item opened at its lead, 14 days before it lapses; each part's lag, and an upstream quiet for a year with an open advisory an item; each said once as it opens, is raised, falls unread past its read-by day (urgent, 2 days, `cargo xtask schedule read-item` marking it read), falls overdue, closes or is withdrawn (its units written by `cargo xtask schedule units upstream-watch <directory>`, its state in `~/.local/state/atomos-watch`), the open items, the lag per part and per kind published beside it in `published/`, stamped with when they go stale, two periods later; a source it could not read is said with the day it was last read, stale past two days, and fails the run",
    work: Work::Watch,
    schedule: Schedule::Every { hours: WATCH_HOURS },
    needs: "the network to crates.io and the upstreams' Git hosts; `curl` and Git; a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run",
    place: Place::RouterVm,
    units: Some(job_units::WATCH),
};

/// The addresses shipped beside the names of the time servers atomos
/// recommends, resolved again (decision 0207; the brief clockhints): a
/// locator where names cannot be asked, written into every image's time
/// service file, never resolved while an image is built.
pub const CLOCK_HINTS: Job = Job {
    name: "clock-hints",
    title: "Clock hints",
    does: "resolves the names of the time servers atomos recommends through the machine's resolver and holds their addresses, IPv4's before IPv6's, to the table shipped beside them (`crates/atomos-time-interface/data/hints.tsv`), naming each server whose addresses changed, the table lacks or holds beyond the list, and each name that gave no address, whose rows stay; failing where one is (`ci/jobs/atomos-clock-hints.{service,timer}`); `cargo xtask schedule run clock-hints --write` writes the table again in the checkout it runs in, a changed server's rows dated the day, for its diff to be read before it is committed",
    work: Work::Hints(Resolver(clock_hints::resolved)),
    schedule: Schedule::Every { hours: 24 },
    needs: "the network to the world's DNS through the machine's resolver; a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run, as the upstream watch's job does",
    place: Place::RouterVm,
    units: None,
};

/// [`CLOCK_HINTS`] as a person runs it to write the table again
/// (`cargo xtask schedule run clock-hints --write`): no job of the table,
/// which no timer runs.
pub const CLOCK_HINTS_WRITTEN: Job = Job {
    work: Work::HintsWritten(Resolver(clock_hints::resolved)),
    ..CLOCK_HINTS
};

/// A release built where stage 3 tested it (decision 0115).
pub const RELEASE_BUILD: Job = Job {
    name: "release-build",
    title: "Release build",
    does: "in stage 3's own checkout: its tested programs packaged, nothing compiled, the run named; a commit built already is not built again (roadmap M2.14)",
    work: Work::Lane(
        "cargo xtask release build --environment reference --tested-by <run> <commit> ~/.local/state/atomos-release/builds",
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
    does: "the release build's `SHA256SUMS` and `provenance.json` fetched; answered by `cargo xtask release sign` through its path unit (`ci/jobs/atomos-release-sign.{path,service}`, `ci/jobs/tmpfiles.d/`, `ci/jobs/sysusers.d/`); held until the release set is a root of the epoch generator",
    work: Work::Lane("cargo xtask release request <commit> <build> /var/lib/atomos-release-sign"),
    schedule: Schedule::Upon("once the release build of a candidate is there"),
    needs: "the release key, a file the owner keeps, opened as an encrypted credential",
    place: Place::TestLaptop,
    units: None,
};

/// Every scheduled job, in the order the table says them.
pub const JOBS: [Job; 13] = [
    FUZZING,
    MUTATION,
    AFTER_LANDING,
    AFTER_LANDING_BISECT,
    SANITIZERS,
    BUDGETS_JUDGED,
    STEPS_COMPARED,
    ADVISORY_SNAPSHOT,
    TOOLCHAIN_SNAPSHOT,
    UPSTREAM_WATCH,
    CLOCK_HINTS,
    RELEASE_BUILD,
    RELEASE_SIGNATURE,
];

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
    JOBS.iter().find(|job| job.name == name)
}

/// The table of `docs/ci.md`'s "Scheduled jobs", every job a row.
#[must_use]
pub fn table() -> String {
    let mut said = String::from(
        "| Job | Command | Schedule | Needs | Where |\n| --- | --- | --- | --- | --- |\n",
    );
    for job in &JOBS {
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
/// files is another schedule: `cargo xtask schedule code <checkout>` says
/// whether this one is the checkout's, so that a machine renews the program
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
/// host's tools and its setup (`tools`) are of it as well: what a job of a
/// stage installs before it builds, and the release it builds under, are
/// read from the checkout's list and pin by them. The driver's shared
/// modules the schedule's code calls (starting a program, the task's exit
/// codes, the model of the stages, the toolchain's stage, JSON, Git, today's
/// date) and the crates beneath every program of the driver (`atomos-error`,
/// `atomos-json`, `atomos-output`, `atomos-syscall-process`,
/// `atomos-directories`, where a person's directories are, and the readers
/// of the machine's own files the setup looks with, dpkg's status by
/// `atomos-debian` and a program's ELF header by `atomos-elf`) are not the
/// schedule's own: a change to them renews no machine's program. Nor is the
/// one writer of systemd's unit files (`atomos-unit-file`), which renders
/// the units this code declares, directive by directive, in their one form.
pub const CODE: [(&str, &[u8]); 17] = [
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
pub enum Command {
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
    /// An item of the upstream watch said read by a person, today: its
    /// crate's directory or lock, its upstream and its release.
    ReadItem([String; 3]),
    /// A job's units written into a directory, for its place to install:
    /// a job whose units start the checkout of `develop`, never a copy of
    /// the program `install` lays.
    Units(&'static Job, PathBuf),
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
}

/// A command line `cargo xtask schedule` does not take.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A job there is none of.
    #[error("no scheduled job is named {0}")]
    NoJob(String),
    /// A check of a job that keeps no snapshot.
    #[error("{0} keeps no snapshot to check")]
    NoSnapshot(String),
    /// Words of no command.
    #[error("not a command of schedule: {0}")]
    NoCommand(String),
    /// The units of a job the schedule writes none of.
    #[error(
        "the schedule writes no units of {0}: its place installs units of its own, or they are \
         files of ci/jobs/"
    )]
    NoUnits(String),
    /// The units of a job `install` lays with the copy of the program
    /// they start.
    #[error(
        "the units of {0} are laid by `cargo xtask schedule install`, with the copy of the \
         program they start"
    )]
    Installed(String),
    /// A release handed over that is none.
    #[error("{0} is no Rust release")]
    NoRelease(String),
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
    #[error("cargo xtask ci {stage} ended with status {status}")]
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
    /// The clock hints' job could not judge or write its table, or found
    /// it wanting ([`crate::clock_hints`]).
    #[error(transparent)]
    Hints(clock_hints::Failed),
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
    /// systemctl could not be run.
    #[error("systemctl {arguments} could not be run")]
    Unstarted {
        /// Its arguments.
        arguments: String,
        /// Why.
        #[source]
        source: crate::process::Error,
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

/// The command line of `cargo xtask schedule`, read.
///
/// # Errors
///
/// It names no command, or a job there is none of, or a check of a job
/// that keeps no snapshot: what is wrong.
pub fn read(arguments: &[String]) -> Result<Command, Misused> {
    let job = |name: &str| named(name).ok_or_else(|| Misused::NoJob(name.to_owned()));
    let advisories = |name: &str| name == ADVISORY_SNAPSHOT.name;
    let path = |word: &str| (!word.starts_with('-')).then(|| PathBuf::from(word));
    let absolute = |word: &str| word.starts_with('/').then(|| PathBuf::from(word));
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["list"] => Ok(Command::List),
        ["run", name] => job(name).map(|job| Command::Run(job, Given::Recorded)),
        ["run", name, "--write"] if *name == CLOCK_HINTS.name => {
            Ok(Command::Run(&CLOCK_HINTS_WRITTEN, Given::Recorded))
        }
        ["run", name, checkout] if advisories(name) => path(checkout)
            .map(|checkout| Command::Run(&ADVISORY_SNAPSHOT, Given::Checkout(checkout)))
            .ok_or_else(|| Misused::NoCommand(arguments.join(" "))),
        ["check", name, release] if *name == TOOLCHAIN_SNAPSHOT.name => {
            if atomos_toolchain_file::is_release(release) {
                Ok(Command::Compared((*release).to_owned()))
            } else {
                Err(Misused::NoRelease((*release).to_owned()))
            }
        }
        ["check", name] => match job(name)?.work {
            Work::Refresh(kind) => Ok(Command::Check(kind)),
            Work::Compared => Ok(Command::CheckGuard),
            Work::Stage(_)
            | Work::Lane(_)
            | Work::Watch
            | Work::Hints(_)
            | Work::HintsWritten(_)
            | Work::Judged
            | Work::Step(_) => Err(Misused::NoSnapshot((*name).to_owned())),
        },
        ["check", name, checkout] if advisories(name) => path(checkout)
            .map(Command::CheckAdopted)
            .ok_or_else(|| Misused::NoCommand(arguments.join(" "))),
        ["code"] => Ok(Command::Code),
        ["code", checkout] => path(checkout)
            .map(Command::CodeOf)
            .ok_or_else(|| Misused::NoCommand(arguments.join(" "))),
        ["install"] => Ok(Command::Install),
        ["lay", into, home] => match (absolute(into), absolute(home)) {
            (Some(into), Some(home)) => Ok(Command::Lay { into, home }),
            _ => Err(Misused::NoCommand(arguments.join(" "))),
        },
        ["read-item", directory, upstream, release] => Ok(Command::ReadItem(
            [directory, upstream, release].map(|word| (*word).to_owned()),
        )),
        ["units", name, directory] => {
            let job = job(name)?;
            match (job.units.map(|units| units.runner), path(directory)) {
                (None, _) => Err(Misused::NoUnits((*name).to_owned())),
                (Some(Runner::Installed), _) => Err(Misused::Installed((*name).to_owned())),
                (Some(Runner::Develop), Some(directory)) => Ok(Command::Units(job, directory)),
                (Some(Runner::Develop), None) => Err(Misused::NoCommand(arguments.join(" "))),
            }
        }
        _ => Err(Misused::NoCommand(arguments.join(" "))),
    }
}

/// What `cargo xtask schedule help` says.
pub const USAGE: &str = "usage: cargo xtask schedule [list | run <job> | check <job> [<release>] | code | install\n\
    \x20                           | lay <into> <home> | read-item <directory> <upstream> <release>\n\
    \x20                           | units <job> <directory>]\n\n\
    \x20 list           the CI's scheduled jobs, each defined once (docs/ci.md, \"Scheduled jobs\")\n\
    \x20 run <job>      the job, here and now\n\
    \x20 run clock-hints --write\n\
    \x20                the same, and the table of addresses its findings make written in the\n\
    \x20                checkout, a changed server's rows dated the day, for its diff to be read\n\
    \x20                before it is committed; exit 1 only where a name gave no address\n\
    \x20 run advisory-snapshot <checkout>\n\
    \x20                the same, the index entries of the crates the checkout's adopted code\n\
    \x20                follows recorded and kept, fetched with the Rust release it pins; a\n\
    \x20                checkout whose manifests or pin cannot be read fails it\n\
    \x20 check <job>    whether the snapshot the job keeps is current and in the form this\n\
    \x20                program reads, and its timer runs a program built from this one's\n\
    \x20                schedule code, by the record the install laid beside it; exit 1 where\n\
    \x20                one is not\n\
    \x20 check steps-compared\n\
    \x20                whether the guard of repeatable image steps kept its last run in this\n\
    \x20                machine's history less than 48 hours ago, and found every repeated\n\
    \x20                step alike in it; exit 1 where it did not, or kept none\n\
    \x20 check advisory-snapshot <checkout>\n\
    \x20                the same, and whether it keeps the index entry of every release the\n\
    \x20                checkout's adopted code follows, each named; exit 1 where one is not,\n\
    \x20                or the checkout's manifests cannot be read\n\
    \x20 check toolchain-snapshot <release>\n\
    \x20                as the installed copy, ~/.local/libexec/atomos/atomos-xtask, runs it,\n\
    \x20                never in a checkout that pins the release:\n\
    \x20                whether the toolchain rustup installed here for the release is, artefact\n\
    \x20                by artefact, the one its signed manifest names, by the record the\n\
    \x20                snapshot keeps or the manifest believed now; exit 1 where it is not,\n\
    \x20                or is not installed, or holds a target or component the record does\n\
    \x20                not speak for (reinstall it with the pin's alone)\n\
    \x20 code           the files of the schedule's own code, a path a line\n\
    \x20 code <checkout>\n\
    \x20                whether this program is built from the schedule's code the checkout\n\
    \x20                holds; exit 1, naming each file that differs, where it is not\n\
    \x20 install        this machine's jobs as systemd user timers, the task program copied\n\
    \x20                to ~/.local/libexec/atomos so that no checkout need stay in place,\n\
    \x20                the schedule's code it was built from recorded beside it\n\
    \x20 lay <into> <home>\n\
    \x20                what install writes, laid beneath <into> as beneath a home, its units\n\
    \x20                naming the copy in <home>, where it is to be moved; no timer started\n\
    \x20                (both paths absolute; docs/ci.md, \"A gate host's accounts\")\n\
    \x20 read-item <directory> <upstream> <release>\n\
    \x20                the upstream watch's item of that crate's directory or lock, upstream\n\
    \x20                and release said read by you today, in the watch's state: an urgent\n\
    \x20                item is to be read within two days of the day it was found urgent;\n\
    \x20                exit 1 where the watch keeps no such item\n\
    \x20 units <job> <directory>\n\
    \x20                the job's systemd user units written into the directory, for the\n\
    \x20                place it runs on to install, each bounded in time and memory by its\n\
    \x20                measured run; refused for a gate machine's job, whose units\n\
    \x20                `install` lays with the program, and one the schedule writes none of\n";

/// `cargo xtask schedule`: what the process exits with.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    let command = match read(arguments) {
        Ok(command) => command,
        Err(misused) => {
            output.error(&atomos_error::said(&misused));
            output.relayed(USAGE);
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let places = Places::from_environment();
    let done = match command {
        Command::List => {
            output.answer(&table());
            Ok(())
        }
        Command::Run(job, given) => run(job, &given, &places, output),
        Command::Check(kind) => checked(
            kind,
            snapshot::check(kind, places.of(kind).as_deref(), Timestamp::now()),
            &places,
            output,
        ),
        Command::CheckGuard => guarded(
            crate::steps::record_here()
                .and_then(|record| crate::steps::checked(&record, std::time::SystemTime::now())),
            output,
        ),
        Command::CheckAdopted(checkout) => checked(
            Kind::Advisories,
            snapshot::check_adopted(
                places.of(Kind::Advisories).as_deref(),
                &checkout,
                Timestamp::now(),
            ),
            &places,
            output,
        ),
        Command::ReadItem(item) => read_item(
            Program::cargo(),
            Path::new("."),
            places.home.as_deref(),
            &item,
        ),
        Command::Code => {
            let paths: Vec<&str> = CODE.iter().map(|(path, _)| *path).collect();
            output.answer(&format!("{}\n", paths.join("\n")));
            Ok(())
        }
        Command::CodeOf(checkout) => built_from(&checkout, output),
        Command::Compared(release) => compared(&release, &places, output),
        Command::Install => install(&places, output),
        Command::Units(job, directory) => job_units::laid(job, &directory, output),
        Command::Lay { into, home } => {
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
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            output.error(&atomos_error::said(&failed));
            handed_on(&failed)
        }
    }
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
pub(crate) fn run(
    job: &Job,
    given: &Given,
    places: &Places,
    output: &Output,
) -> Result<(), Failed> {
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
        Work::Hints(Resolver(mut resolve)) => {
            clock_hints::hinted(Path::new("."), false, &mut resolve, output).map_err(Failed::Hints)
        }
        Work::HintsWritten(Resolver(mut resolve)) => {
            clock_hints::hinted(Path::new("."), true, &mut resolve, output).map_err(Failed::Hints)
        }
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
                .args(["ci", "effect"]);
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
/// too, as far as it reached --, which `cargo xtask schedule check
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
        "cargo xtask ci {} runs under Rust {release}, the release {} pins",
        stage.word(),
        crate::toolchain::PIN
    ));
    let ran = Program::new(program)
        .args(["ci", stage.word()])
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
/// read by a tree's `schedule check`. The files themselves rather than a
/// digest of them: a copy is compared by [`diverging`], the one comparison
/// `schedule code <checkout>` makes, and names each file that differs,
/// where a digest says only that one does -- and would be a program's to
/// make, coreutils' `sha256sum`, the driver linking no maker of one
/// (decision 0200).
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
            "{} a candidate is recorded, Rust {} (its manifest {}): cargo xtask ci candidate runs the tree under it",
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

/// This machine's jobs installed for the person: laid ([`laid`]) in
/// `~/.local/libexec/atomos` and `$XDG_CONFIG_HOME/systemd/user`, and their
/// timers started.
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
    let timers = laid(&libexec, &units, &libexec)?;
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
        libexec.join(INSTALLED).display()
    ));
    Ok(())
}

/// What the install writes, and nothing started: the running task program
/// and the toolchain snapshot's verifier copied to `libexec`, the schedule's
/// code the program was built from recorded beside them ([`record`]), each
/// job's units written to `units`, naming the program in `named` -- where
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
    // The timers enabled are the ones written, by their files' names.
    Ok(files
        .iter()
        .filter(|(path, _)| {
            path.extension()
                .is_some_and(|extension| extension == "timer")
        })
        .filter_map(|(path, _)| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect())
}

#[cfg(test)]
mod tests;
